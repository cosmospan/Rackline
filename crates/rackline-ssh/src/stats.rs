//! Live server stats for the dashboard, from a tiny read-only script.
//!
//! CPU and network are rates, so they come from the difference between two
//! samples taken a few seconds apart.

use crate::client::{Connection, SshError};

/// Read-only: only `cat` of `/proc` files, `df` and `nproc`.
pub const STATS: &str = "\
head -1 /proc/stat 2>/dev/null; \
echo load $(cat /proc/loadavg 2>/dev/null); \
grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null; \
echo disk $(df -P -B1 / 2>/dev/null | tail -1); \
echo uptime $(cat /proc/uptime 2>/dev/null); \
echo cores $(nproc 2>/dev/null); \
tail -n +3 /proc/net/dev 2>/dev/null";

/// One raw reading.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Sample {
    /// (busy, total) jiffies across all CPUs.
    pub cpu: Option<(u64, u64)>,
    pub load1: Option<f32>,
    pub mem_total: Option<u64>,
    pub mem_available: Option<u64>,
    pub swap_total: Option<u64>,
    pub swap_free: Option<u64>,
    pub disk_total: Option<u64>,
    pub disk_used: Option<u64>,
    pub uptime_secs: Option<u64>,
    pub cores: Option<u32>,
    /// Bytes received and sent on every interface except `lo`.
    pub net_rx: u64,
    pub net_tx: u64,
}

/// What the dashboard shows.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Stats {
    /// 0–100, needs two samples.
    pub cpu_pct: Option<f32>,
    pub load1: Option<f32>,
    pub cores: Option<u32>,
    pub mem_used: Option<u64>,
    pub mem_total: Option<u64>,
    pub disk_used: Option<u64>,
    pub disk_total: Option<u64>,
    pub uptime_secs: Option<u64>,
    /// Bytes per second, needs two samples.
    pub rx_per_s: Option<f64>,
    pub tx_per_s: Option<f64>,
}

impl Stats {
    pub fn mem_pct(&self) -> Option<f32> {
        pct(self.mem_used?, self.mem_total?)
    }
    pub fn disk_pct(&self) -> Option<f32> {
        pct(self.disk_used?, self.disk_total?)
    }
}

fn pct(used: u64, total: u64) -> Option<f32> {
    (total > 0).then(|| (used as f64 / total as f64 * 100.0) as f32)
}

pub fn parse_sample(text: &str) -> Sample {
    let mut s = Sample::default();
    for line in text.lines() {
        let mut w = line.split_whitespace();
        let Some(head) = w.next() else { continue };
        let nums = |w: std::str::SplitWhitespace| -> Vec<u64> {
            w.filter_map(|x| x.parse().ok()).collect()
        };
        match head {
            "cpu" => {
                let v = nums(w);
                if v.len() >= 4 {
                    // user nice system idle iowait irq softirq steal
                    let idle = v[3] + v.get(4).copied().unwrap_or(0);
                    let total: u64 = v.iter().take(8).sum();
                    s.cpu = Some((total.saturating_sub(idle), total));
                }
            }
            "load" => s.load1 = w.next().and_then(|x| x.parse().ok()),
            "MemTotal:" => {
                s.mem_total = w
                    .next()
                    .and_then(|x| x.parse::<u64>().ok())
                    .map(|k| k * 1024)
            }
            "MemAvailable:" => {
                s.mem_available = w
                    .next()
                    .and_then(|x| x.parse::<u64>().ok())
                    .map(|k| k * 1024)
            }
            "SwapTotal:" => {
                s.swap_total = w
                    .next()
                    .and_then(|x| x.parse::<u64>().ok())
                    .map(|k| k * 1024)
            }
            "SwapFree:" => {
                s.swap_free = w
                    .next()
                    .and_then(|x| x.parse::<u64>().ok())
                    .map(|k| k * 1024)
            }
            "disk" => {
                // filesystem size used avail use% mount
                let v: Vec<&str> = w.collect();
                if v.len() >= 3 {
                    s.disk_total = v[1].parse().ok();
                    s.disk_used = v[2].parse().ok();
                }
            }
            "uptime" => {
                s.uptime_secs = w
                    .next()
                    .and_then(|x| x.parse::<f64>().ok())
                    .map(|f| f as u64)
            }
            "cores" => s.cores = w.next().and_then(|x| x.parse().ok()),
            iface if iface.ends_with(':') || line.contains(':') => {
                // /proc/net/dev: "  eth0: rx_bytes rx_packets ... tx_bytes(8th after name) ..."
                let Some((name, rest)) = line.split_once(':') else {
                    continue;
                };
                if name.trim() == "lo" {
                    continue;
                }
                let v: Vec<u64> = rest
                    .split_whitespace()
                    .filter_map(|x| x.parse().ok())
                    .collect();
                if v.len() >= 9 {
                    s.net_rx += v[0];
                    s.net_tx += v[8];
                }
            }
            _ => {}
        }
    }
    s
}

/// Turn the newest sample (and the one before it, `secs` earlier) into stats.
pub fn stats(now: &Sample, prev: Option<&Sample>, secs: f64) -> Stats {
    let cpu_pct = match (now.cpu, prev.and_then(|p| p.cpu)) {
        (Some((b1, t1)), Some((b0, t0))) if t1 > t0 => {
            Some(((b1.saturating_sub(b0)) as f64 / (t1 - t0) as f64 * 100.0) as f32)
        }
        _ => None,
    };
    let rate = |a: u64, b: u64| (secs > 0.0 && a >= b).then(|| (a - b) as f64 / secs);
    Stats {
        cpu_pct,
        load1: now.load1,
        cores: now.cores,
        mem_used: match (now.mem_total, now.mem_available) {
            (Some(t), Some(a)) => Some(t.saturating_sub(a)),
            _ => None,
        },
        mem_total: now.mem_total,
        disk_used: now.disk_used,
        disk_total: now.disk_total,
        uptime_secs: now.uptime_secs,
        rx_per_s: prev.and_then(|p| rate(now.net_rx, p.net_rx)),
        tx_per_s: prev.and_then(|p| rate(now.net_tx, p.net_tx)),
    }
}

impl Connection {
    pub async fn sample(&self) -> Result<Sample, SshError> {
        Ok(parse_sample(&self.run(STATS).await?))
    }
}

/// `41d 6h`, `3h 12m`, `52m`.
pub fn human_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

/// `5.1 GB`, `812 MB`.
pub fn human_bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1000.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 || v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "\
cpu  1000 0 500 8000 500 0 0 0 0 0
load 0.42 0.30 0.21 1/180 9999
MemTotal:        8000000 kB
MemAvailable:    3000000 kB
SwapTotal:       0 kB
SwapFree:        0 kB
disk /dev/sda1 160000000000 142000000000 18000000000 89% /
uptime 3564000.12 7000000.00
cores 4
    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0
  eth0: 1000000 10 0 0 0 0 0 0 2000000 20 0 0 0 0 0 0
";
    const B: &str = "\
cpu  1300 0 600 8500 600 0 0 0 0 0
load 0.50 0.31 0.21 1/180 9999
MemTotal:        8000000 kB
MemAvailable:    2900000 kB
disk /dev/sda1 160000000000 142000000000 18000000000 89% /
uptime 3564005.12 7000000.00
cores 4
  eth0: 1500000 10 0 0 0 0 0 0 2100000 20 0 0 0 0 0 0
";

    #[test]
    fn parses_a_sample() {
        let s = parse_sample(A);
        assert_eq!(s.cpu, Some((1500, 10000)));
        assert_eq!(s.load1, Some(0.42));
        assert_eq!(s.mem_total, Some(8_192_000_000));
        assert_eq!(s.disk_used, Some(142_000_000_000));
        assert_eq!(s.cores, Some(4));
        assert_eq!(s.uptime_secs, Some(3_564_000));
        // loopback is ignored
        assert_eq!((s.net_rx, s.net_tx), (1_000_000, 2_000_000));
    }

    #[test]
    fn rates_need_two_samples() {
        let a = parse_sample(A);
        let b = parse_sample(B);
        assert_eq!(stats(&a, None, 5.0).cpu_pct, None);
        let s = stats(&b, Some(&a), 5.0);
        // busy 1500 -> 1900 (+400) of total 10000 -> 11000 (+1000)
        assert!((s.cpu_pct.unwrap() - 40.0).abs() < 0.01);
        assert_eq!(s.rx_per_s, Some(100_000.0));
        assert_eq!(s.tx_per_s, Some(20_000.0));
        assert!((s.mem_pct().unwrap() - 63.75).abs() < 0.01);
        assert!((s.disk_pct().unwrap() - 88.75).abs() < 0.01);
    }

    #[test]
    fn stats_script_is_read_only() {
        for bad in ["sudo", "rm ", ">", "tee", "chmod", "curl", "wget", "kill"] {
            let cleaned = STATS.replace("2>/dev/null", "");
            assert!(!cleaned.contains(bad), "STATS must not contain {bad:?}");
        }
    }

    #[test]
    fn humanize() {
        assert_eq!(human_uptime(3_564_000), "41d 6h");
        assert_eq!(human_uptime(11_520), "3h 12m");
        assert_eq!(human_bytes(5_476_083_302), "5.1 GB");
        assert_eq!(human_bytes(512), "512 B");
    }
}
