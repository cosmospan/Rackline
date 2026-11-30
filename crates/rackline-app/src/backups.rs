//! Would you survive a bad day? A read-only audit of every database and data
//! folder, what copies it where, and a restore check. "Protect" adds nightly
//! dumps, shown as commands first.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_ssh::backups::{self as bk, BackupReport, Dataset, Dest, Engine};

use crate::harden;
use crate::live::{rt, Link};
use crate::pins::{now, Job, JobState, Preview, AS_ROOT};
use crate::rack::c;
use crate::server::{glass, glow_button};
use crate::store::{Change, Drill};
use crate::theme::{Theme, MONO};
use crate::{icon, Rackline};

pub enum BackupScan {
    Loading,
    Ready(BackupReport),
    Failed(String),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Status {
    Unprotected,
    AtRisk,
    Safe,
    NotNeeded,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Night {
    Ran,
    Missed,
}

/// One dataset, judged.
#[derive(Clone, Debug)]
pub struct Row {
    pub ix: usize,
    pub ds: Dataset,
    pub tool: Option<&'static str>,
    pub at: Option<String>,
    pub dest: Option<Dest>,
    /// Newest dump file: unix time and path.
    pub last: Option<(i64, String)>,
    /// The last 14 nights, oldest first; empty when the job leaves no files.
    pub nights: Vec<Night>,
    pub status: Status,
    pub verdict: String,
    pub tested: Option<String>,
}

const DAY: i64 = 86_400;

fn human_bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024. && i < U.len() - 1 {
        v /= 1024.;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

/// `YYYY-MM-DD` for a unix time, in local time.
fn ymd(t: i64) -> String {
    jiff::Timestamp::from_second(t)
        .map(|ts| {
            ts.to_zoned_datetime(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%d")
                .to_string()
        })
        .unwrap_or_default()
}

fn hm(t: i64) -> String {
    jiff::Timestamp::from_second(t)
        .map(|ts| {
            ts.to_zoned_datetime(jiff::tz::TimeZone::system())
                .strftime("%H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

fn mon_day(ymd: &str) -> String {
    const M: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let p: Vec<&str> = ymd.split('-').collect();
    match (p.get(1).and_then(|m| m.parse::<usize>().ok()), p.get(2)) {
        (Some(m @ 1..=12), Some(d)) => format!("{} {}", M[m - 1], d.trim_start_matches('0')),
        _ => ymd.to_string(),
    }
}

/// Judge one dataset. `now` is a unix time; `server` and `provider` are for
/// the sentences; `public_port` is set when the database listens publicly.
#[allow(clippy::too_many_arguments)]
pub fn judge(
    ix: usize,
    r: &BackupReport,
    ds: &Dataset,
    now: i64,
    server: &str,
    provider: &str,
    public_port: Option<u16>,
    tested: Option<String>,
    root: bool,
) -> Row {
    let jobs = r.jobs_for(ds);
    let job = jobs.first();
    let tool = job.and_then(|j| bk::tool_of(&j.text));
    let at = job.and_then(|j| bk::cron_time(&j.text));
    let dest = job.map(|j| bk::dest_of(&j.text));
    let files = r.files_for(ds);
    let last = files.last().map(|f| (f.when, f.path.clone()));
    let writes_files = matches!(
        tool,
        Some("pg_dump" | "pg_dumpall" | "mysqldump" | "mariadb-dump" | "mongodump")
    );
    let nights: Vec<Night> = if writes_files || !files.is_empty() {
        // The last 14 nights, ending tonight when tonight's dump is there.
        let end = if files.iter().any(|f| ymd(f.when) == ymd(now)) {
            0
        } else {
            1
        };
        (0..14)
            .map(|k| {
                let day = ymd(now - (13 - k + end) * DAY);
                if files.iter().any(|f| ymd(f.when) == day) {
                    Night::Ran
                } else {
                    Night::Missed
                }
            })
            .collect()
    } else {
        vec![]
    };
    let size = ds.bytes.map(human_bytes);
    let (status, verdict) = match (ds.engine, job, dest) {
        (Engine::Redis, None, _) => (
            Status::NotNeeded,
            "in memory; back it up only if it holds data you need".into(),
        ),
        (_, None, _) => {
            let what = match (public_port, &size) {
                (Some(p), _) => format!("{} on public {p}", ds.engine.label()),
                (None, Some(s)) => format!("{s}, no copy anywhere"),
                (None, None) => "no copy anywhere".into(),
            };
            (Status::Unprotected, format!("{server} · {what}"))
        }
        _ if writes_files && last.is_none() => (
            Status::AtRisk,
            if root {
                "job is set, but no dump from the last 2 weeks".into()
            } else {
                "job is set; its dumps may only be readable by root".into()
            },
        ),
        _ if last.as_ref().is_some_and(|(t, _)| now - t > 2 * DAY) => {
            let since = last
                .as_ref()
                .map(|(t, _)| mon_day(&ymd(*t + DAY)))
                .unwrap_or_default();
            (
                Status::AtRisk,
                format!("job silently failing since {since}"),
            )
        }
        (_, Some(_), Some(Dest::SameBox)) => (
            Status::AtRisk,
            "copy is on the same disk: one dead disk takes both".into(),
        ),
        (_, Some(_), Some(Dest::SameAccount)) => {
            (Status::AtRisk, format!("{provider} lock = gone too"))
        }
        _ => (Status::Safe, "safe".into()),
    };
    Row {
        ix,
        ds: ds.clone(),
        tool,
        at,
        dest,
        last,
        nights,
        status,
        verdict,
        tested,
    }
}

/// The provider name from a server label such as `Hetzner · FRA1`.
fn provider_of(label: Option<&str>) -> String {
    label
        .and_then(|l| l.split('·').next())
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut c = p.to_lowercase().chars().collect::<Vec<_>>();
            if let Some(f) = c.first_mut() {
                *f = f.to_ascii_uppercase();
            }
            let s: String = c.into_iter().collect();
            if s.len() <= 3 {
                s.to_uppercase()
            } else {
                s
            }
        })
        .unwrap_or_else(|| "hosting".into())
}

/// Shell-safe database name.
fn safe_db(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Nightly dumps for these databases into `/var/backups/rackline-db`, kept
/// 14 days, plus one dump now. Existing lines in the cron file stay.
pub fn protect_script(dbs: &[(Engine, String)]) -> Option<String> {
    if dbs.is_empty() || !dbs.iter().all(|(_, n)| safe_db(n)) {
        return None;
    }
    let dir = "/var/backups/rackline-db";
    let mut s = format!(
        r#"set -eu
umask 077
D={dir}
F=/etc/cron.d/rackline-backup
mkdir -p "$D"; chmod 700 "$D"
T=$(mktemp /etc/cron.d/.rackline-backup.XXXXXX)
if [ -f "$F" ]; then cat "$F" > "$T"; else printf '%s\n' '# Written by Rackline: nightly database dumps, kept 14 days. Delete this file to stop.' 'SHELL=/bin/sh' 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' '40 3 * * * root find {dir} -type f -mtime +14 -delete' > "$T"; fi
"#
    );
    let mut now_cmds = String::new();
    for (i, (engine, name)) in dbs.iter().enumerate() {
        let (dump, ext) = match engine {
            // Names were checked by safe_db, so they need no quoting.
            Engine::Postgres => (format!("runuser -u postgres -- pg_dump -Fc {name}"), "dump"),
            Engine::Mysql => (
                format!("mysqldump --single-transaction --routines {name} | gzip"),
                "sql.gz",
            ),
            _ => return None,
        };
        let min = (12 + i * 7) % 60;
        // `%` means newline in crontab, so it is escaped there.
        let out_cron = format!("{dir}/{name}-$(date +\\%F).{ext}");
        let out_sh = format!("{dir}/{name}-$(date +%F).{ext}");
        s.push_str(&format!(
            "grep -qF '{dump} >' \"$T\" || echo '{min} 3 * * * root umask 077 && {dump} > {out_cron}.part && mv {out_cron}.part {out_cron}' >> \"$T\"\n"
        ));
        now_cmds.push_str(&format!(
            "{dump} > {out_sh}.part && mv {out_sh}.part {out_sh} && echo \"dumped={name} $(stat -c %s {out_sh})\"\n"
        ));
    }
    s.push_str("chmod 644 \"$T\"\nmv \"$T\" \"$F\"\necho cron=written\n# A first copy now, so tonight is not the first.\n");
    s.push_str(&now_cmds);
    s.push_str("echo applied=1\n");
    Some(s)
}

/// Read the latest dump back without restoring it anywhere: list its tables.
pub fn restore_check_script(path: &str) -> Option<String> {
    let ok = path.starts_with('/')
        && !path.contains("..")
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'));
    if !ok {
        return None;
    }
    let count = if path.ends_with(".dump") {
        format!("pg_restore --list '{path}' | grep -c 'TABLE DATA'")
    } else if path.ends_with(".sql.gz") {
        format!("gzip -t '{path}' && zcat '{path}' | grep -c '^CREATE TABLE'")
    } else if path.ends_with(".sql") {
        format!("grep -c '^CREATE TABLE' '{path}'")
    } else if path.ends_with(".gz") {
        format!("gzip -t '{path}' && echo 1")
    } else {
        format!("test -s '{path}' && echo 1")
    };
    Some(format!(
        "set -eu\nn=$({count})\necho \"tables=$n\"\necho \"bytes=$(stat -c %s '{path}')\"\n"
    ))
}

fn status_col(t: &Theme, s: Status) -> Hsla {
    match s {
        Status::Unprotected => t.danger,
        Status::AtRisk => t.warn,
        Status::Safe => t.ok,
        Status::NotNeeded => t.faint,
    }
}

fn tag(t: &Theme, col: Hsla, s: String) -> Div {
    div()
        .h(px(22.))
        .px(px(8.))
        .rounded(px(5.))
        .border_1()
        .border_color(col.opacity(0.45))
        .bg(col.opacity(0.08))
        .flex()
        .items_center()
        .font_family(MONO)
        .text_size(px(10.5))
        .text_color(col)
        .whitespace_nowrap()
        .child(s)
        .when(t.mode == crate::theme::Mode::Light, |d| {
            d.bg(col.opacity(0.06))
        })
}

/// The demo's backup picture, shaped like the design.
pub fn demo_rows(names: &[String], now: i64) -> Vec<Row> {
    let at = |n: &str| names.iter().position(|x| x == n).unwrap_or(0);
    let nights = |pat: &str| -> Vec<Night> {
        pat.chars()
            .map(|c| if c == 'x' { Night::Ran } else { Night::Missed })
            .collect()
    };
    let ds = |engine, name: &str, bytes| Dataset {
        engine,
        name: name.into(),
        bytes,
    };
    let row = |ix,
               d: Dataset,
               tool: Option<&'static str>,
               at_: Option<&str>,
               dest,
               last: Option<i64>,
               n: Vec<Night>,
               status,
               verdict: &str,
               tested: Option<&str>| {
        let d_name = d.name.clone();
        Row {
            ix,
            ds: d,
            tool,
            at: at_.map(str::to_string),
            dest,
            last: last.map(|l| (l, format!("/var/backups/db/{}.dump", d_name))),
            nights: n,
            status,
            verdict: verdict.into(),
            tested: tested.map(str::to_string),
        }
    };
    vec![
        row(
            at("staging-old"),
            ds(Engine::Mysql, "app_staging", Some(310 << 20)),
            None,
            None,
            None,
            None,
            vec![],
            Status::Unprotected,
            "staging-old · MySQL on public 3306",
            None,
        ),
        row(
            at("staging-old"),
            ds(Engine::Mysql, "wp_blog_old", Some(2_400 << 20)),
            None,
            None,
            None,
            None,
            vec![],
            Status::Unprotected,
            "staging-old · 2.4 GB, no copy anywhere",
            None,
        ),
        row(
            at("db-primary"),
            ds(Engine::Postgres, "analytics", Some(4_100 << 20)),
            None,
            None,
            None,
            None,
            vec![],
            Status::Unprotected,
            "db-primary · added 3 weeks ago, missed",
            None,
        ),
        row(
            at("db-primary"),
            ds(Engine::Postgres, "app_prod", Some(18_000 << 20)),
            Some("pg_dump"),
            Some("03:12"),
            Some(Dest::SameAccount),
            Some(now - 20_000),
            nights("xxxxxxxxxxxxxx"),
            Status::AtRisk,
            "Hetzner lock = gone too",
            None,
        ),
        row(
            at("prod-api-01"),
            ds(Engine::Files, "/var/uploads", Some(9_800 << 20)),
            Some("restic"),
            Some("01:00"),
            Some(Dest::OffSite("B2")),
            Some(now - 6 * DAY),
            nights("xxxxxxxx......"),
            Status::AtRisk,
            "job silently failing since Nov 22",
            None,
        ),
        row(
            at("db-primary"),
            ds(Engine::Postgres, "sessions", Some(600 << 20)),
            Some("pg_dump"),
            Some("03:12"),
            Some(Dest::OffSite("B2")),
            Some(now - 20_000),
            nights("xxxxxxxxxxxxxx"),
            Status::Safe,
            "safe",
            Some("2026-11-20"),
        ),
        row(
            at("indie-blog"),
            ds(Engine::Mysql, "ghost_blog", Some(220 << 20)),
            Some("restic"),
            Some("02:00"),
            Some(Dest::OffSite("B2")),
            Some(now - 22_000),
            nights("xxxxx.xxxxxxxx"),
            Status::Safe,
            "safe",
            Some("2026-11-12"),
        ),
        row(
            at("worker-queue"),
            ds(Engine::Redis, "redis · queue", None),
            None,
            None,
            None,
            None,
            vec![],
            Status::NotNeeded,
            "ephemeral, rebuilt on boot",
            None,
        ),
    ]
}

impl Rackline {
    pub fn scan_backups(&mut self, cx: &mut Context<Self>) {
        self.backups_at = Some(Instant::now());
        if self.fleet.iter().any(|u| u.is_demo()) {
            return;
        }
        let ep = self.epoch;
        for ix in 0..self.fleet.len() {
            let conn = self.live.get(&ix).and_then(|l| match l.link {
                Link::Up => l.conn.clone(),
                _ => None,
            });
            let Some(conn) = conn else {
                self.backups
                    .insert(ix, BackupScan::Failed("not connected".into()));
                continue;
            };
            self.backups.insert(ix, BackupScan::Loading);
            cx.spawn(async move |this, cx| {
                let res = rt()
                    .spawn(async move { conn.read(bk::BACKUPS).await })
                    .await;
                let scan = match res {
                    Ok(Ok(out)) => BackupScan::Ready(bk::parse_backups(&out)),
                    Ok(Err(e)) => BackupScan::Failed(e.to_string()),
                    Err(e) => BackupScan::Failed(e.to_string()),
                };
                let _ = this.update(cx, |this, cx| {
                    if this.epoch == ep {
                        this.backups.insert(ix, scan);
                        cx.notify();
                    }
                });
            })
            .detach();
        }
    }

    fn backup_rows(&self) -> Vec<Row> {
        let now = jiff::Timestamp::now().as_second();
        if self.fleet.iter().any(|u| u.is_demo()) {
            let names: Vec<String> = self.fleet.iter().map(|u| u.server.name.clone()).collect();
            return demo_rows(&names, now);
        }
        let mut rows = vec![];
        let mut ixs: Vec<&usize> = self.backups.keys().collect();
        ixs.sort();
        for ix in ixs {
            let BackupScan::Ready(r) = &self.backups[ix] else {
                continue;
            };
            let u = &self.fleet[*ix];
            let provider = provider_of(u.server.label.as_deref());
            for ds in &r.datasets {
                let port = match ds.engine {
                    Engine::Postgres => Some(5432),
                    Engine::Mysql => Some(3306),
                    _ => None,
                }
                .filter(|p| u.facts.open_ports.iter().any(|o| o.port == *p && o.public));
                let tested = self
                    .data
                    .drills
                    .iter()
                    .rev()
                    .find(|d| d.server == u.server.name && d.dataset == ds.name && d.ok)
                    .map(|d| d.when.clone());
                rows.push(judge(
                    *ix,
                    r,
                    ds,
                    now,
                    &u.server.name,
                    &provider,
                    port,
                    tested,
                    u.server.user == "root",
                ));
            }
        }
        rows.sort_by_key(|r| r.status);
        rows
    }

    /// Unprotected databases we can add a nightly dump for, per server.
    fn protect_plan(&self, rows: &[Row]) -> Vec<(usize, Vec<(Engine, String)>)> {
        let mut by: HashMap<usize, Vec<(Engine, String)>> = HashMap::new();
        for r in rows {
            if r.status == Status::Unprotected
                && matches!(r.ds.engine, Engine::Postgres | Engine::Mysql)
                && safe_db(&r.ds.name)
            {
                by.entry(r.ix)
                    .or_default()
                    .push((r.ds.engine, r.ds.name.clone()));
            }
        }
        let mut v: Vec<_> = by.into_iter().collect();
        v.sort_by_key(|x| x.0);
        v
    }

    fn preview_protect(&mut self, rows: &[Row], cx: &mut Context<Self>) {
        let mut body = String::new();
        for (ix, dbs) in self.protect_plan(rows) {
            if let Some(s) = protect_script(&dbs) {
                body.push_str(&format!("# {}\n{s}\n", self.fleet[ix].server.name));
            }
        }
        self.preview = Some(Preview {
            title: "What \"Protect\" runs".into(),
            body,
            run: None,
            note: AS_ROOT,
        });
        cx.notify();
    }

    fn protect(&mut self, rows: &[Row], cx: &mut Context<Self>) {
        if self.fleet.iter().any(|u| u.is_demo()) {
            self.toast = Some("Demo data: rack a real server to add backups.".into());
            cx.notify();
            return;
        }
        if self
            .job
            .as_ref()
            .is_some_and(|j| matches!(j.state, JobState::Running(_)))
        {
            return;
        }
        let plan: Vec<(usize, String, Arc<rackline_ssh::Connection>, usize)> = self
            .protect_plan(rows)
            .into_iter()
            .filter_map(|(ix, dbs)| {
                let s = protect_script(&dbs)?;
                let u = &self.fleet[ix];
                let conn = self.live.get(&ix)?.conn.clone()?;
                Some((ix, harden::as_root(&s, &u.server.user), conn, dbs.len()))
            })
            .collect();
        if plan.is_empty() {
            return;
        }
        let total: usize = plan.iter().map(|p| p.3).sum();
        self.job = Some(Job {
            ix: plan[0].0,
            title: format!(
                "Protecting {total} database{}",
                if total == 1 { "" } else { "s" }
            ),
            state: JobState::Running("Adding nightly dumps and taking a first copy"),
            started: Instant::now(),
        });
        let ep = self.epoch;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let mut done = vec![];
            let mut failed = vec![];
            for (ix, cmd, conn, _) in plan {
                let r = rt()
                    .spawn(async move { conn.exec(&cmd, Duration::from_secs(900)).await })
                    .await;
                match r {
                    Ok(Ok(o)) if harden::value(&o.stdout, "applied") == Some("1") => done.push((
                        ix,
                        o.stdout
                            .lines()
                            .filter(|l| l.starts_with("dumped="))
                            .count(),
                    )),
                    Ok(Ok(o)) => failed.push((
                        ix,
                        o.stderr
                            .lines()
                            .last()
                            .unwrap_or("failed")
                            .trim()
                            .to_string(),
                    )),
                    Ok(Err(e)) => failed.push((ix, e.to_string())),
                    Err(e) => failed.push((ix, e.to_string())),
                }
            }
            let _ = this.update(cx, |this, cx| {
                if this.epoch != ep {
                    return;
                }
                for (ix, _) in &done {
                    let name = this.fleet[*ix].server.name.clone();
                    this.data.changes.push(Change {
                        server: name,
                        when: now(),
                        what: "Added nightly database dumps (/etc/cron.d/rackline-backup)".into(),
                        backup: "/etc/cron.d/rackline-backup".into(),
                    });
                }
                this.save_vault();
                let dumped: usize = done.iter().map(|d| d.1).sum();
                let mut msg = format!(
                    "Nightly dumps added. {dumped} first cop{} taken.",
                    if dumped == 1 { "y" } else { "ies" }
                );
                for (ix, why) in &failed {
                    let why = if why.contains("password is required") {
                        "needs root or passwordless sudo".to_string()
                    } else {
                        why.clone()
                    };
                    msg.push_str(&format!(" {}: {why}.", this.fleet[*ix].server.name));
                }
                if let Some(j) = this.job.as_mut() {
                    j.state = JobState::Done {
                        ok: failed.is_empty(),
                        msg,
                    };
                }
                this.scan_backups(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// The dataset a restore check would read: the most valuable one that
    /// has a dump file.
    fn drill_target<'a>(&self, rows: &'a [Row]) -> Option<&'a Row> {
        rows.iter()
            .filter(|r| r.last.as_ref().is_some_and(|l| !l.1.is_empty()))
            .max_by_key(|r| (r.tested.is_none(), r.ds.bytes.unwrap_or(0)))
    }

    fn restore_check(&mut self, row: Row, cx: &mut Context<Self>) {
        let Some((_, path)) = row.last.clone() else {
            return;
        };
        let Some(script) = restore_check_script(&path) else {
            return;
        };
        let u = &self.fleet[row.ix];
        let Some(conn) = self.live.get(&row.ix).and_then(|l| l.conn.clone()) else {
            self.toast = Some(format!("{} is not connected.", u.server.name));
            cx.notify();
            return;
        };
        let cmd = harden::as_root(&script, &u.server.user);
        let server = u.server.name.clone();
        let ds = row.ds.name.clone();
        self.job = Some(Job {
            ix: row.ix,
            title: format!("Restore check: {ds} on {server}"),
            state: JobState::Running("Reading the latest dump back"),
            started: Instant::now(),
        });
        let ep = self.epoch;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let r = rt()
                .spawn(async move { conn.exec(&cmd, Duration::from_secs(300)).await })
                .await;
            let (ok, detail) = match r {
                Ok(Ok(o)) if o.ok() => {
                    let n = harden::value(&o.stdout, "tables")
                        .unwrap_or("0")
                        .to_string();
                    let b = harden::value(&o.stdout, "bytes")
                        .and_then(|b| b.parse().ok())
                        .map(human_bytes)
                        .unwrap_or_default();
                    let unit = if n == "1" { "table" } else { "tables" };
                    (n != "0", format!("{n} {unit} in {b}"))
                }
                Ok(Ok(o)) => (
                    false,
                    o.stderr
                        .lines()
                        .last()
                        .unwrap_or("failed")
                        .trim()
                        .to_string(),
                ),
                Ok(Err(e)) => (false, e.to_string()),
                Err(e) => (false, e.to_string()),
            };
            let _ = this.update(cx, |this, cx| {
                if this.epoch != ep {
                    return;
                }
                this.data.drills.push(Drill {
                    server: server.clone(),
                    dataset: ds.clone(),
                    when: jiff::ZonedDateTime::now().strftime("%Y-%m-%d").to_string(),
                    ok,
                    detail: detail.clone(),
                });
                this.save_vault();
                if let Some(j) = this.job.as_mut() {
                    j.state = JobState::Done {
                        ok,
                        msg: if ok {
                            format!("The latest dump reads back: {detail}.")
                        } else {
                            format!("The latest dump did not read back: {detail}")
                        },
                    };
                }
                cx.notify();
            });
        })
        .detach();
    }

    // ------------------------------------------------------------- screen

    pub fn backups_screen(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let real = self.fleet.iter().any(|u| !u.is_demo());
        if real && !self.any_up() {
            self.backups.clear();
            self.backups_at = None;
            return self.offline_state(
                "database",
                "Connect a server to audit its backups",
                "The audit reads databases, volumes and backup jobs over a read-only SSH \
                 session. None of your servers is signed in yet. Fix the ones below and the \
                 audit runs by itself.",
                cx,
            );
        }
        if self.backups_at.is_none() {
            self.scan_backups(cx);
        }
        let t = self.theme;
        let rows = self.backup_rows();
        let loading = self
            .backups
            .values()
            .any(|b| matches!(b, BackupScan::Loading));
        let count = |s: Status| rows.iter().filter(|r| r.status == s).count();
        let (unprot, risk, safe) = (
            count(Status::Unprotected),
            count(Status::AtRisk),
            count(Status::Safe),
        );
        let servers = {
            let mut v: Vec<usize> = rows.iter().map(|r| r.ix).collect();
            v.sort();
            v.dedup();
            v.len()
        };
        let ago = self
            .backups_at
            .map(|a| {
                let s = a.elapsed().as_secs();
                if s < 60 {
                    "just now".to_string()
                } else {
                    format!("{}m ago", s / 60)
                }
            })
            .unwrap_or_default();

        // Header.
        let header = div()
            .flex()
            .items_end()
            .gap(px(18.))
            .child(
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(icon("eye", 13., c(0x6CB4FF)))
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.muted)
                                    .child(crate::theme::caps(
                                        &t,
                                        "READ-ONLY AUDIT · NOTHING WAS CHANGED ON ANY SERVER",
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(40.))
                            .line_height(px(44.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child("Would you survive a bad day?"),
                    ),
            )
            .child(div().w(px(1.)).h(px(44.)).bg(t.glass_line))
            .child(
                div()
                    .h(px(34.))
                    .px(px(12.))
                    .rounded(px(9.))
                    .border_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .font_family(MONO)
                    .text_size(px(11.))
                    .text_color(t.muted)
                    .child(icon("server", 13., t.muted))
                    .child(format!(
                        "{servers} server{} · {} dataset{}",
                        if servers == 1 { "" } else { "s" },
                        rows.len(),
                        if rows.len() == 1 { "" } else { "s" }
                    )),
            )
            .child(
                div()
                    .id("bk-rescan")
                    .h(px(34.))
                    .px(px(12.))
                    .rounded(px(9.))
                    .border_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.scan_backups(cx);
                        cx.notify();
                    }))
                    .child(icon("refresh-cw", 13., t.muted))
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(t.ink)
                            .child(if loading { "Scanning…" } else { "Rescan" }),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.faint)
                            .child(ago),
                    ),
            );

        // Table.
        let cols = [150., 116., 82., 112., 96.];
        let th = |s: &'static str, w: Option<f32>| {
            div()
                .when(t.rack, |d| d.font_family(MONO))
                .text_size(px(if t.rack { 9.5 } else { 11. }))
                .font_weight(if t.rack {
                    FontWeight::NORMAL
                } else {
                    FontWeight::MEDIUM
                })
                .text_color(t.faint)
                .map(|d| match w {
                    Some(w) => d.w(px(w)).flex_none(),
                    None => d.flex_1(),
                })
                .child(crate::theme::caps(&t, s))
        };
        let dash = || div().text_color(t.faint).child("–");
        let dup = |r: &Row| rows.iter().filter(|o| o.ds.name == r.ds.name).count() > 1;
        let trs = rows.iter().enumerate().map(|(i, r)| {
            let server_tag = dup(r).then(|| self.fleet[r.ix].server.name.clone());
            let col = status_col(&t, r.status);
            let data_ic = if r.ds.engine == Engine::Files {
                "hard-drive"
            } else {
                "database"
            };
            let job: AnyElement = match (r.tool, r.status) {
                (_, Status::NotNeeded) => tag(&t, t.faint, "not needed".into()).into_any_element(),
                (None, _) => tag(&t, t.danger, "none".into()).into_any_element(),
                (Some(tool), _) => tag(
                    &t,
                    t.ok,
                    if r.at.is_some()
                        && tool.starts_with("pg_dump")
                        && r.dest == Some(Dest::SameAccount)
                    {
                        format!("{tool} · cron")
                    } else {
                        tool.to_string()
                    },
                )
                .into_any_element(),
            };
            let now_s = jiff::Timestamp::now().as_second();
            let last: AnyElement = match r.last {
                Some((t0, _)) if now_s - t0 > 2 * DAY => div()
                    .text_color(t.warn)
                    .child(format!("{} days ago", (now_s - t0) / DAY))
                    .into_any_element(),
                Some((t0, _)) => div()
                    .text_color(t.ink.opacity(0.85))
                    .child(format!("{} ✓", hm(t0)))
                    .into_any_element(),
                None => dash().into_any_element(),
            };
            let stored: AnyElement = match r.dest {
                Some(Dest::OffSite(w)) => {
                    tag(&t, t.ok, format!("{w} · off-site")).into_any_element()
                }
                Some(d) if r.tool.is_some() => tag(&t, t.warn, d.label()).into_any_element(),
                _ => dash().into_any_element(),
            };
            let tested: AnyElement = match (&r.tested, r.status) {
                (Some(d), _) => div()
                    .text_color(t.ok)
                    .child(format!("{} ✓", mon_day(d)))
                    .into_any_element(),
                (None, Status::NotNeeded) => dash().into_any_element(),
                (None, _) => div().text_color(t.muted).child("never").into_any_element(),
            };
            div()
                .flex()
                .items_center()
                .gap(px(10.))
                .px(px(16.))
                .min_h(px(44.))
                .py(px(5.))
                .border_t_1()
                .border_color(t.glass_line)
                .when(r.status == Status::Unprotected, |d| {
                    d.bg(linear_gradient(
                        90.,
                        linear_color_stop(t.danger.opacity(0.10), 0.),
                        linear_color_stop(t.danger.opacity(0.0), 1.),
                    ))
                })
                .when(i == 0, |d| d.border_t_0())
                .font_family(MONO)
                .text_size(px(11.))
                .child(
                    div()
                        .w(px(cols[0]))
                        .flex_none()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(icon(data_ic, 14., col))
                        .child(
                            div()
                                .font_family(crate::theme::SANS)
                                .text_size(px(13.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.ink)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(r.ds.name.clone()),
                        )
                        .children(server_tag.map(|n| {
                            div()
                                .text_size(px(9.5))
                                .text_color(t.faint)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(n)
                        })),
                )
                .child(div().w(px(cols[1])).flex_none().flex().child(job))
                .child(div().w(px(cols[2])).flex_none().child(last))
                .child(div().w(px(cols[3])).flex_none().flex().child(stored))
                .child(div().w(px(cols[4])).flex_none().child(tested))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_color(if r.status == Status::NotNeeded {
                            t.faint
                        } else {
                            col
                        })
                        .child(r.verdict.clone()),
                )
        });
        let trs: Vec<_> = trs.collect();

        // Last 14 nights.
        let night_rows: Vec<_> = rows
            .iter()
            .filter(|r| !r.nights.is_empty())
            .take(5)
            .map(|r| {
                let ran = r.nights.iter().filter(|n| **n == Night::Ran).count();
                let col = if ran == 14 {
                    t.muted
                } else if ran >= 12 {
                    t.warn
                } else {
                    t.danger
                };
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .h(px(22.))
                    .child(
                        div()
                            .w(px(cols[0]))
                            .flex_none()
                            .text_size(px(12.))
                            .text_color(t.ink)
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(r.ds.name.clone()),
                    )
                    .child(
                        div()
                            .w(px(cols[1] + 24.))
                            .flex_none()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.faint)
                            .child(format!(
                                "{} {}",
                                r.tool.unwrap_or("dump"),
                                r.at.clone().unwrap_or_default()
                            )),
                    )
                    .child(div().flex().gap(px(4.)).children(r.nights.iter().map(|n| {
                        let fill = match n {
                            Night::Ran => t.ok.opacity(0.75),
                            Night::Missed => t.danger.opacity(0.85),
                        };
                        div().w(px(16.)).h(px(12.)).rounded(px(3.)).bg(fill)
                    })))
                    .child(div().flex_1())
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .text_color(col)
                            .child(format!("{ran}/14")),
                    )
            })
            .collect();

        let plan = self.protect_plan(&rows);
        let n_protect: usize = plan.iter().map(|p| p.1.len()).sum();
        let rows_a = rows.clone();
        let rows_b = rows.clone();
        let legend = |col: Hsla, s: &'static str| {
            div()
                .flex()
                .items_center()
                .gap(px(5.))
                .child(div().size(px(8.)).rounded(px(2.)).bg(col))
                .child(s)
        };
        let unread: Vec<String> = self
            .backups
            .iter()
            .filter_map(|(ix, b)| match b {
                BackupScan::Failed(why) => {
                    Some(format!("{} ({why})", self.fleet.get(*ix)?.server.name))
                }
                _ => None,
            })
            .collect();
        // Database servers whose databases we could not list.
        let hints: Vec<String> = self
            .backups
            .iter()
            .filter_map(|(ix, b)| {
                let BackupScan::Ready(r) = b else { return None };
                let u = self.fleet.get(*ix)?;
                if u.server.user == "root" {
                    return None;
                }
                let eng: Vec<&str> = r
                    .services
                    .iter()
                    .filter_map(|s| match s.as_str() {
                        "postgres" => Some("PostgreSQL"),
                        "mysqld" | "mariadbd" => Some("MySQL"),
                        _ => None,
                    })
                    .collect();
                (!eng.is_empty()).then(|| {
                    format!(
                        "{} runs on {}. Databases with no backup job only show up when Rackline logs in as root.",
                        eng.join(" and "),
                        u.server.name
                    )
                })
            })
            .collect();
        let main = glass(&t)
            .flex_1()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .px(px(16.))
                    .pt(px(14.))
                    .pb(px(10.))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(10.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.muted)
                            .child(crate::theme::caps(&t, "EVERY DATABASE AND VOLUME WE FOUND")),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(10.))
                            .font_family(MONO)
                            .text_size(px(11.))
                            .child(div().text_color(t.danger).child(format!("{unprot} unprotected")))
                            .child(div().text_color(t.warn).child(format!("{risk} at risk")))
                            .child(div().text_color(t.ok).child(format!("{safe} safe"))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap(px(10.))
                    .px(px(16.))
                    .h(px(28.))
                    .items_center()
                    .border_b_1()
                    .border_color(t.glass_line)
                    .child(th("DATA", Some(cols[0])))
                    .child(th("BACKUP JOB", Some(cols[1])))
                    .child(th("LAST RUN", Some(cols[2])))
                    .child(th("STORED", Some(cols[3])))
                    .child(th("RESTORE TESTED", Some(cols[4])))
                    .child(th("VERDICT", None)),
            )
            .child(
                div()
                    .id("bk-rows")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .children(trs)
                    .children(hints.into_iter().map(|h| {
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .px(px(16.))
                            .py(px(10.))
                            .border_t_1()
                            .border_color(t.glass_line)
                            .child(icon("info", 13., t.muted))
                            .child(div().text_size(px(11.5)).text_color(t.muted).child(h))
                    }))
                    .when(rows.is_empty(), |d| {
                        d.child(
                            div()
                                .p(px(16.))
                                .text_size(px(12.5))
                                .text_color(t.muted)
                                .child(if loading {
                                    "Reading your servers…".to_string()
                                } else if unread.is_empty() {
                                    "No databases or data folders found.".to_string()
                                } else {
                                    format!(
                                        "Nothing read yet. {} not signed in; open them from the rack to sign in, then Rescan.",
                                        unread.join(", ")
                                    )
                                }),
                        )
                    }),
            )
            .when(!night_rows.is_empty(), |d| {
                d.child(
                    div()
                        .px(px(16.))
                        .py(px(10.))
                        .border_t_1()
                        .border_color(t.glass_line)
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .mb(px(4.))
                                .child(
                                    div()
                                        .flex_1()
                                        .text_size(px(10.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.muted)
                                        .child(crate::theme::caps(&t, "LAST 14 NIGHTS · READ FROM DUMP FILES")),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .gap(px(10.))
                                        .font_family(MONO)
                                        .text_size(px(10.))
                                        .text_color(t.faint)
                                        .child(legend(t.ok.opacity(0.75), "ran"))
                                        .child(legend(t.danger.opacity(0.85), "missed")),
                                ),
                        )
                        .children(night_rows),
                )
            })
            .child(
                div()
                    .px(px(16.))
                    .py(px(12.))
                    .border_t_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .gap(px(16.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.))
                            .line_height(px(17.))
                            .text_color(t.muted)
                            .child(if n_protect > 0 {
                                "Protect adds a nightly dump for each, kept 14 days, and takes a first copy now. It shows its exact commands first."
                            } else {
                                "Every database Rackline can see has a backup job. Off-site copies and restore checks are what make them count."
                            }),
                    )
                    .when(n_protect > 0, |d| {
                        d.child(
                            div()
                                .id("bk-view")
                                .text_size(px(12.5))
                                .text_color(t.ink.opacity(0.8))
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.preview_protect(&rows_a, cx)
                                }))
                                .child("View commands"),
                        )
                        .child(
                            glow_button(
                                "bk-protect",
                                format!(
                                    "Protect {n_protect} database{}",
                                    if n_protect == 1 { "" } else { "s" }
                                ),
                                "⌘↵",
                            )
                            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.protect(&rows_b, cx)
                            })),
                        )
                    }),
            );

        // Blast radius: the provider holding the most data.
        let mut per: HashMap<String, Vec<&Row>> = HashMap::new();
        for r in &rows {
            if r.status == Status::NotNeeded {
                continue;
            }
            let p = provider_of(self.fleet[r.ix].server.label.as_deref());
            per.entry(p).or_default().push(r);
        }
        let (prov, mine) = per
            .iter()
            .max_by_key(|(_, v)| v.len())
            .map(|(p, v)| (p.clone(), v.clone()))
            .unwrap_or_else(|| ("hosting".into(), vec![]));
        let survives = |r: &Row| matches!(r.dest, Some(Dest::OffSite(_)));
        let lost: Vec<&&Row> = mine.iter().filter(|r| !survives(r)).collect();
        let kept: Vec<&&Row> = mine.iter().filter(|r| survives(r)).collect();
        let prov_servers = {
            let mut v: Vec<usize> = self
                .fleet
                .iter()
                .enumerate()
                .filter(|(_, u)| provider_of(u.server.label.as_deref()) == prov)
                .map(|(i, _)| i)
                .collect();
            v.dedup();
            v.len()
        };
        let names = |v: &[&&Row]| {
            let mut n: Vec<String> = v.iter().map(|r| r.ds.name.clone()).collect();
            n.dedup();
            n.sort();
            n.dedup();
            n.join(", ")
        };
        let line = |ic: &'static str, col: Hsla, left: String, right: String, rcol: Hsla| {
            div()
                .flex()
                .items_center()
                .gap(px(9.))
                .h(px(28.))
                .border_t_1()
                .border_color(t.glass_line)
                .child(icon(ic, 14., col))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.5))
                        .text_color(t.ink)
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(left),
                )
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(10.5))
                        .text_color(rcol)
                        .child(right),
                )
        };
        let off_name: String = kept
            .iter()
            .find_map(|r| match r.dest {
                Some(Dest::OffSite(w)) => Some(w.to_string()),
                _ => None,
            })
            .unwrap_or_else(|| "off-site".into());
        let stale: Vec<&&Row> = kept
            .iter()
            .filter(|r| r.status == Status::AtRisk)
            .copied()
            .collect();
        let fine: Vec<&&Row> = kept
            .iter()
            .filter(|r| r.status == Status::Safe)
            .copied()
            .collect();
        let box_rows: Vec<AnyElement> = lost
            .iter()
            .take(4)
            .map(|r| {
                let has_copy = r.tool.is_some();
                div()
                    .px(px(10.))
                    .py(px(7.))
                    .rounded(px(7.))
                    .border_1()
                    .border_color(if has_copy {
                        t.danger.opacity(0.55)
                    } else {
                        t.glass_line
                    })
                    .when(has_copy, |d| d.bg(t.danger.opacity(0.08)))
                    .font_family(MONO)
                    .text_size(px(10.))
                    .text_color(if has_copy { t.danger } else { t.faint })
                    .child(if has_copy {
                        format!(
                            "{} backups · {}",
                            r.ds.name,
                            r.dest.map(|d| d.label()).unwrap_or_default()
                        )
                    } else {
                        format!("{} · {}", r.ds.name, self.fleet[r.ix].server.name)
                    })
                    .into_any_element()
            })
            .collect();
        let blast = glass(&t)
            .p(px(16.))
            .flex()
            .flex_col()
            .gap(px(10.))
            .child(
                div()
                    .text_size(px(10.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(t.muted)
                    .child(crate::theme::caps(&t, "BLAST RADIUS")),
            )
            .child(
                div()
                    .text_size(px(15.))
                    .line_height(px(20.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.ink)
                    .child(format!("If your {prov} account gets locked tomorrow")),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .p(px(10.))
                            .rounded(px(10.))
                            .border_1()
                            .border_color(t.danger.opacity(0.45))
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .child(
                                div()
                                    .font_family(MONO)
                                    .text_size(px(9.5))
                                    .text_color(t.danger)
                                    .child(format!("{} ACCOUNT · LOCKED", prov.to_uppercase())),
                            )
                            .children(box_rows)
                            .when(lost.is_empty(), |d| {
                                d.child(
                                    div()
                                        .font_family(MONO)
                                        .text_size(px(10.))
                                        .text_color(t.ok)
                                        .child("nothing here only lives on it"),
                                )
                            }),
                    )
                    .child(div().w(px(16.)).h(px(1.)).bg(t.ok.opacity(0.6)))
                    .child(
                        div()
                            .w(px(66.))
                            .py(px(14.))
                            .rounded(px(10.))
                            .border_1()
                            .border_color(t.ok.opacity(0.5))
                            .bg(t.ok.opacity(0.06))
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap(px(4.))
                            .child(icon("cloud", 18., t.ok))
                            .child(
                                div()
                                    .font_family(MONO)
                                    .text_size(px(10.))
                                    .text_color(t.ok)
                                    .child(off_name),
                            )
                            .child(
                                div()
                                    .font_family(MONO)
                                    .text_size(px(9.5))
                                    .text_color(t.muted)
                                    .child(format!("{} survive", kept.len())),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .when(!fine.is_empty(), |d| {
                        d.child(line(
                            "circle-check",
                            t.ok,
                            names(&fine),
                            "off-site".into(),
                            t.ok,
                        ))
                    })
                    .when(!stale.is_empty(), |d| {
                        d.child(line(
                            "circle-alert",
                            t.warn,
                            names(&stale),
                            "stale".into(),
                            t.warn,
                        ))
                    })
                    .when(!lost.is_empty(), |d| {
                        d.child(line(
                            "circle-x",
                            t.danger,
                            names(&lost),
                            "lost".into(),
                            t.danger,
                        ))
                    })
                    .when(!mine.is_empty(), |d| {
                        d.child(line(
                            "activity",
                            t.muted,
                            format!(
                                "Rebuild {prov_servers} server{}",
                                if prov_servers == 1 { "" } else { "s" }
                            ),
                            format!("~{} h by hand", prov_servers * 2),
                            t.muted,
                        ))
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap(px(10.))
                    .pt(px(4.))
                    .child(
                        div()
                            .text_size(px(34.))
                            .line_height(px(36.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(if mine.is_empty() {
                                t.faint
                            } else if lost.is_empty() {
                                t.ok
                            } else {
                                t.danger
                            })
                            .child(if mine.is_empty() {
                                "--".to_string()
                            } else {
                                format!("{} of {}", lost.len(), mine.len())
                            }),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.))
                            .line_height(px(16.))
                            .text_color(t.muted)
                            .child(if mine.is_empty() {
                                "nothing audited yet, so nothing to count.".to_string()
                            } else if prov == "hosting" {
                                "datasets would be gone for good.".to_string()
                            } else {
                                format!("{prov} datasets would be gone for good.")
                            }),
                    ),
            );

        let drill = self.drill_target(&rows).cloned();
        let drill_card = glass(&t)
            .id("bk-drill")
            .p(px(14.))
            .flex()
            .items_center()
            .gap(px(12.))
            .when(drill.is_some(), |d| d.cursor_pointer())
            .child(
                div()
                    .size(px(34.))
                    .flex_none()
                    .rounded(px(9.))
                    .border_1()
                    .border_color(c(0x6CB4FF).opacity(0.4))
                    .bg(c(0x6CB4FF).opacity(0.08))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(icon("flask-conical", 16., c(0x6CB4FF))),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.ink)
                            .child("Run a restore check"),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.muted)
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(match &drill {
                                Some(r) => format!(
                                    "{} · reads the latest dump back · read-only",
                                    r.ds.name
                                ),
                                None => "needs a dump file to read".into(),
                            }),
                    ),
            )
            .child(icon("chevron-right", 14., t.faint))
            .when_some(drill, |d, row| {
                d.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    if this.fleet.iter().any(|u| u.is_demo()) {
                        this.toast =
                            Some("Demo data: rack a real server to run a restore check.".into());
                        cx.notify();
                        return;
                    }
                    this.restore_check(row.clone(), cx)
                }))
            });

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap(px(18.))
            .child(header)
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .gap(px(16.))
                    .child(main)
                    .child(
                        div()
                            .w(px(330.))
                            .flex_none()
                            .flex()
                            .flex_col()
                            .gap(px(14.))
                            .child(blast)
                            .child(drill_card),
                    ),
            )
            .children(self.preview_modal(cx))
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{judge, protect_script, provider_of, restore_check_script, Night, Status, DAY};
    use rackline_ssh::backups::{parse_backups, Engine};

    #[test]
    fn judges_like_the_design() {
        let now = 1_795_700_000;
        let out = format!(
            "svc=postgres\ndb=postgres app_prod|100\ndb=postgres analytics|100\n\
             cron=12 3 * * * root pg_dump -Fc app_prod > /var/backups/db/app_prod-x.dump\n\
             file={}|10|/var/backups/db/app_prod-a.dump\n",
            now - 6 * DAY
        );
        let r = parse_backups(&out);
        let app = judge(
            0,
            &r,
            &r.datasets[0],
            now,
            "db-primary",
            "Hetzner",
            None,
            None,
            true,
        );
        assert_eq!(app.status, Status::AtRisk);
        assert!(app.verdict.starts_with("job silently failing since"));
        assert_eq!(app.nights.len(), 14);
        assert_eq!(app.nights.iter().filter(|n| **n == Night::Ran).count(), 1);
        let an = judge(
            0,
            &r,
            &r.datasets[1],
            now,
            "db-primary",
            "Hetzner",
            Some(5432),
            None,
            true,
        );
        assert_eq!(an.status, Status::Unprotected);
        assert_eq!(an.verdict, "db-primary · PostgreSQL on public 5432");
    }

    #[test]
    fn scripts_refuse_odd_names_and_escape_cron() {
        assert!(protect_script(&[(Engine::Postgres, "x'; rm -rf /".into())]).is_none());
        let s = protect_script(&[(Engine::Postgres, "app_prod".into())]).unwrap();
        assert!(s.contains("$(date +\\%F)"), "cron line escapes %");
        assert!(s.contains(
            "pg_dump -Fc app_prod > /var/backups/rackline-db/app_prod-$(date +%F).dump.part"
        ));
        assert!(s.contains("grep -qF 'runuser -u postgres -- pg_dump -Fc app_prod >'"));
        assert!(restore_check_script("/var/backups/a'b.dump").is_none());
        assert!(restore_check_script("/var/backups/db/a.dump")
            .unwrap()
            .contains("pg_restore --list"));
        assert_eq!(provider_of(Some("HETZNER · FRA1")), "Hetzner");
        assert_eq!(provider_of(Some("DO · NYC1")), "DO");
        assert_eq!(provider_of(None), "hosting");
    }
}
