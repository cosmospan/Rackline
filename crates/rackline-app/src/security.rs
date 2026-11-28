//! Design 07: the threat radar. Every finding from every server's read-only
//! scan, plotted by how bad it is, with the fix next to it.

use std::f32::consts::PI;

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_core::{checks, Finding, Kind, Severity};
use rackline_ssh::HostKeyError;

use crate::fleet::{Scan, Unit};
use crate::harden;
use crate::pins::Preview;
use crate::rack::c;
use crate::server::{glass, glow_button, side_panel};
use crate::theme::{Mode, Theme, MONO};
use crate::{icon, Rackline, Screen};

/// Second line on a Security sidebar blade.
pub fn risk_line(u: &Unit) -> String {
    match &u.scan {
        Scan::Pending => return "scanning…".into(),
        Scan::Failed(w) if w.to_lowercase().contains("changed") => {
            return "host key changed".into()
        }
        Scan::Failed(_) => return "not reachable".into(),
        _ => {}
    }
    let f = &u.assessment.findings;
    let crit = f
        .iter()
        .filter(|x| x.severity == Severity::Critical)
        .count();
    let warn = f.iter().filter(|x| x.severity == Severity::Warning).count();
    if crit > 0 {
        return if warn > 0 {
            format!("{crit} critical · {warn} warn")
        } else {
            format!("{crit} critical")
        };
    }
    match f.first().map(|x| &x.kind) {
        None => "all checks pass".into(),
        Some(Kind::PublicPort(p)) => format!("port {p} exposed"),
        Some(Kind::SecurityUpdates) => {
            format!("{} updates pending", u.facts.security_updates.unwrap_or(0))
        }
        Some(_) => f[0].lcd.to_lowercase(),
    }
}

/// A finding in the design's words: title and the mono detail line.
pub fn words(f: &Finding, u: &Unit) -> (String, String) {
    let facts = &u.facts;
    match &f.kind {
        Kind::RootLogin => (
            "Root can log in over SSH".into(),
            "PermitRootLogin yes".into(),
        ),
        Kind::PasswordAuth => (
            "Password login is enabled".into(),
            "PasswordAuthentication yes".into(),
        ),
        Kind::Firewall => (
            "No firewall".into(),
            "inbound traffic is not filtered".into(),
        ),
        Kind::Fail2ban => match facts.failed_logins_24h {
            Some(n) if n > 0 => (
                format!("{n} failed SSH logins in 24h"),
                "no fail2ban".into(),
            ),
            _ => ("Nothing bans repeated logins".into(), "no fail2ban".into()),
        },
        Kind::AutoUpdates => (
            "Security updates are manual".into(),
            "unattended-upgrades off".into(),
        ),
        Kind::PublicPort(p) => {
            let who = facts
                .open_ports
                .iter()
                .find(|o| o.port == *p)
                .and_then(|o| o.process.clone())
                .unwrap_or_else(|| format!("Port {p}"));
            (
                format!("{who} open to the internet"),
                format!("0.0.0.0:{p}"),
            )
        }
        Kind::Cert => match facts.cert_days_left {
            Some(d) if d < 0 => (
                "TLS certificate expired".into(),
                format!("expired {} days ago", -d),
            ),
            Some(d) => (
                "TLS certificate expires soon".into(),
                format!("{d} days left"),
            ),
            None => ("TLS certificate".into(), String::new()),
        },
        Kind::Backups => (
            "Databases without an off-site backup".into(),
            f.detail.to_lowercase(),
        ),
        Kind::SecurityUpdates => (
            format!(
                "{} security updates pending",
                facts.security_updates.unwrap_or(0)
            ),
            format!("{} updates in all", facts.updates_pending.unwrap_or(0)),
        ),
        Kind::FailedUnit(n) => (format!("{n} has failed"), "systemd unit".into()),
        Kind::Disk => (
            format!("Disk {}% full", facts.disk_used_pct.unwrap_or(0)),
            "/".into(),
        ),
        Kind::Memory => (
            format!("Memory {}% used", facts.mem_used_pct.unwrap_or(0)),
            "RAM".into(),
        ),
        Kind::RecentRootLogin => {
            let l = facts.last_login.as_ref();
            (
                "root logged in recently".into(),
                l.map(|l| format!("from {}", l.from)).unwrap_or_default(),
            )
        }
    }
}

/// The action offered for a finding: button label.
fn action(f: &Finding, u: &Unit) -> Option<&'static str> {
    if f.kind.is_pin() || matches!(f.kind, Kind::PublicPort(_)) {
        return Some(if f.kind == Kind::Fail2ban {
            "Install"
        } else {
            "Fix"
        });
    }
    if let Some(o) = harden::one_off(&f.kind, &u.facts) {
        return Some(o.label);
    }
    match f.kind {
        Kind::Backups => Some("Review"),
        Kind::Disk | Kind::Memory | Kind::RecentRootLogin => Some("Open"),
        _ => None,
    }
}

/// A stable pseudo-random angle for a blip, so the radar does not jump.
fn angle_of(seed: &str) -> f32 {
    let mut h: u32 = 2166136261;
    for b in seed.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    (h % 3600) as f32 / 3600. * 2. * PI
}

impl Rackline {
    pub fn record_score(&mut self) {
        let real: Vec<&Unit> = self.fleet.iter().filter(|u| u.scan == Scan::Done).collect();
        if real.is_empty() {
            return;
        }
        let avg = real.iter().map(|u| u.assessment.score as u32).sum::<u32>() / real.len() as u32;
        self.data.log_score(avg as u8);
    }

    /// Rescan every real server now.
    pub fn scan_fleet(&mut self, cx: &mut Context<Self>) {
        for ix in 0..self.fleet.len() {
            if !self.fleet[ix].is_demo() {
                self.reconnect(ix, cx);
            }
        }
        cx.notify();
    }

    /// Write a plain-text report next to your downloads.
    fn export_report(&mut self, cx: &mut Context<Self>) {
        let mut out = String::from("# Rackline security report\n\n");
        out.push_str(&format!(
            "{}\n\n",
            jiff::ZonedDateTime::now().strftime("%Y-%m-%d %H:%M")
        ));
        for u in &self.fleet {
            out.push_str(&format!(
                "## {} ({}) score {}\n\n",
                u.server.name, u.server.host, u.assessment.score
            ));
            if u.assessment.findings.is_empty() {
                out.push_str("All checks pass.\n\n");
            }
            for f in &u.assessment.findings {
                out.push_str(&format!("- [{:?}] {}\n", f.severity, f.detail));
            }
            out.push('\n');
        }
        let dir = crate::store::home()
            .map(|h| h.join("Downloads"))
            .filter(|d| d.is_dir())
            .or_else(crate::store::home);
        let name = format!(
            "rackline-security-{}.md",
            jiff::ZonedDateTime::now().strftime("%Y%m%d-%H%M")
        );
        self.toast = Some(match dir.map(|d| d.join(name)) {
            Some(p) => match std::fs::write(&p, out) {
                Ok(()) => format!("Report saved to {}", p.display()),
                Err(e) => format!("Could not save the report: {e}"),
            },
            None => "No home folder to save the report in.".into(),
        });
        cx.notify();
    }

    fn fix(&mut self, ix: usize, kind: Kind, window: &mut Window, cx: &mut Context<Self>) {
        self.selected = ix;
        let u = &self.fleet[ix];
        if kind.is_pin() || matches!(kind, Kind::PublicPort(_)) {
            self.pin_for = None;
            self.screen = Screen::Pins;
        } else if let Some(o) = harden::one_off(&kind, &u.facts) {
            self.preview = Some(Preview {
                title: format!("{} on {}", o.title, u.server.name),
                body: o.script.clone(),
                run: Some((ix, o)),
                note: crate::pins::AS_ROOT,
            });
        } else if kind == Kind::Backups {
            self.screen = Screen::Backups;
        } else if kind == Kind::Disk {
            self.go(Screen::Terminal, window, cx);
        } else {
            self.go(Screen::Dashboard, window, cx);
        }
        cx.notify();
    }

    pub fn security_sidebar(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let mut order: Vec<usize> = (0..self.fleet.len()).collect();
        order.sort_by_key(|&i| self.fleet[i].assessment.score);
        let (risk, ok): (Vec<usize>, Vec<usize>) = order
            .into_iter()
            .partition(|&i| self.fleet[i].status() != Severity::Info);
        let head = |label: &'static str, n: usize, col: Hsla| {
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .pt(px(16.))
                .pb(px(8.))
                .px(px(4.))
                .child(
                    div()
                        .text_size(px(9.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(col)
                        .child(label),
                )
                .child(div().flex_1().h(px(1.)).bg(t.glass_line))
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(9.5))
                        .text_color(t.faint)
                        .child(n.to_string()),
                )
        };
        let log = &self.data.score_log;
        let now = log.last().map(|x| x.1).unwrap_or_else(|| {
            let n = self.fleet.len().max(1) as u32;
            (self
                .fleet
                .iter()
                .map(|u| u.assessment.score as u32)
                .sum::<u32>()
                / n) as u8
        });
        let week = log.iter().rev().nth(7).map(|x| now as i32 - x.1 as i32);
        let pts: Vec<f32> = if log.len() >= 2 {
            log.iter().map(|x| x.1 as f32).collect()
        } else {
            vec![now as f32, now as f32]
        };
        let ok_col = t.ok;
        side_panel(&t)
            .child(
                div()
                    .flex()
                    .items_center()
                    .mb(px(2.))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child("Rack"),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.faint)
                            .child("sorted by risk"),
                    ),
            )
            .child(
                div()
                    .id("sec-list")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .when(!risk.is_empty(), |d| {
                        d.child(head("AT RISK", risk.len(), t.danger)).child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(6.))
                                .children(risk.iter().map(|&i| self.blade(i, cx))),
                        )
                    })
                    .when(!ok.is_empty(), |d| {
                        d.child(head("HARDENED", ok.len(), t.ok)).child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(6.))
                                .children(ok.iter().map(|&i| self.blade(i, cx))),
                        )
                    }),
            )
            .child(
                glass(&t)
                    .mt(px(10.))
                    .p(px(14.))
                    .flex()
                    .flex_col()
                    .gap(px(10.))
                    .child(
                        div()
                            .flex()
                            .items_end()
                            .gap(px(8.))
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(10.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.muted)
                                    .child("FLEET SCORE"),
                            )
                            .child(
                                div()
                                    .text_size(px(24.))
                                    .line_height(px(24.))
                                    .text_color(t.ink)
                                    .child(now.to_string()),
                            )
                            .children(week.map(|d| {
                                div()
                                    .font_family(MONO)
                                    .text_size(px(10.))
                                    .text_color(if d >= 0 { t.ok } else { t.danger })
                                    .child(format!("{d:+} this week"))
                            })),
                    )
                    .child(
                        div().h(px(26.)).child(
                            canvas(
                                |_, _, _| (),
                                move |b, _, w, _| {
                                    let n = pts.len().max(2) as f32 - 1.;
                                    let (lo, hi) = pts
                                        .iter()
                                        .fold((100f32, 0f32), |(a, z), v| (a.min(*v), z.max(*v)));
                                    let span = (hi - lo).max(10.);
                                    let mut p = PathBuilder::stroke(px(1.5));
                                    for (i, v) in pts.iter().enumerate() {
                                        let x = f32::from(b.origin.x)
                                            + f32::from(b.size.width) * i as f32 / n;
                                        let y = f32::from(b.origin.y)
                                            + f32::from(b.size.height)
                                                * (1. - (v - lo) / span)
                                                * 0.9;
                                        if i == 0 {
                                            p.move_to(point(px(x), px(y)));
                                        } else {
                                            p.line_to(point(px(x), px(y)));
                                        }
                                    }
                                    if let Ok(p) = p.build() {
                                        w.paint_path(p, ok_col);
                                    }
                                },
                            )
                            .size_full(),
                        ),
                    ),
            )
            .into_any_element()
    }

    pub fn security_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let n = self.fleet.len();
        let mut crit = 0;
        let mut warn = 0;
        let mut passed = 0;
        let mut total = 0;
        for u in &self.fleet {
            for f in &u.assessment.findings {
                match f.severity {
                    Severity::Critical => crit += 1,
                    _ => warn += 1,
                }
            }
            let (p, tt) = checks(&u.facts);
            passed += p;
            total += tt;
        }
        let pending = self.fleet.iter().any(|u| u.scan == Scan::Pending);
        let ago = match self.last_scan {
            Some(at) if at.elapsed().as_secs() < 60 => "JUST NOW".to_string(),
            Some(at) => format!("{} MIN AGO", at.elapsed().as_secs() / 60),
            None if self.fleet.iter().all(|u| u.is_demo()) => "DEMO DATA".into(),
            None => "SCANNING".into(),
        };
        if t.glow > 0. {
            window.request_animation_frame();
        }

        // Blips: (radius 0..1 from the centre, angle, colour, label).
        let mut blips: Vec<(f32, f32, Hsla, Option<String>)> = Vec::new();
        for (i, u) in self.fleet.iter().enumerate() {
            if let Some(hk) = self.live.get(&i).and_then(|l| l.host_key.as_ref()) {
                if matches!(hk, HostKeyError::Changed { .. }) {
                    blips.push((
                        0.22,
                        angle_of(&format!("{}hk", u.server.name)),
                        t.danger,
                        Some("host key changed".into()),
                    ));
                }
            }
            for f in &u.assessment.findings {
                let a = angle_of(&format!("{}{:?}", u.server.name, f.kind));
                match f.severity {
                    Severity::Critical => {
                        let label =
                            (f.kind == Kind::PasswordAuth).then(|| "password login".to_string());
                        blips.push((0.12 + 0.2 * ((a * 7.).sin().abs()), a, t.danger, label));
                    }
                    _ => blips.push((0.42 + 0.18 * ((a * 5.).sin().abs()), a, c(0xFFB224), None)),
                }
            }
        }
        let greens = passed.min(24);
        for k in 0..greens {
            let a = angle_of(&format!("ok{k}"));
            blips.push((
                0.82 + 0.16 * ((a * 3.).sin().abs()),
                a,
                t.ok.opacity(0.75),
                None,
            ));
        }
        let glow = t.glow;
        let line = t.glass_line;
        let radar = div()
            .relative()
            .flex_1()
            .min_h(px(300.))
            .child(
                canvas(
                    |_, _, _| (),
                    move |b, _, w, _| {
                        let cxp = f32::from(b.origin.x) + f32::from(b.size.width) / 2.;
                        let cyp = f32::from(b.origin.y) + f32::from(b.size.height) / 2.;
                        let r = (f32::from(b.size.width).min(f32::from(b.size.height)) / 2. - 12.)
                            .max(40.);
                        let circle = |w: &mut Window, rr: f32, col: Hsla, fillc: Option<Hsla>| {
                            let bb = Bounds::new(
                                point(px(cxp - rr), px(cyp - rr)),
                                size(px(rr * 2.), px(rr * 2.)),
                            );
                            let mut q = fill(bb, fillc.unwrap_or(hsla(0., 0., 0., 0.)))
                                .corner_radii(px(rr));
                            q = q.border_widths(px(1.)).border_color(col);
                            w.paint_quad(q);
                        };
                        circle(w, r, line, None);
                        circle(w, r * 0.66, line, None);
                        circle(
                            w,
                            r * 0.33,
                            c(0xFF6369).opacity(0.3),
                            Some(c(0xFF6369).opacity(0.05)),
                        );
                        let mut cross = PathBuilder::stroke(px(1.));
                        cross.move_to(point(px(cxp - r - 8.), px(cyp)));
                        cross.line_to(point(px(cxp + r + 8.), px(cyp)));
                        cross.move_to(point(px(cxp), px(cyp - r - 8.)));
                        cross.line_to(point(px(cxp), px(cyp + r + 8.)));
                        if let Ok(p) = cross.build() {
                            w.paint_path(p, line);
                        }
                        // The sweep: a wedge that fades behind the arm.
                        let t0 = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs_f32() % 2.4)
                            .unwrap_or(0.);
                        let arm = if glow > 0. {
                            t0 / 2.4 * 2. * PI - PI / 2.
                        } else {
                            -PI / 4.
                        };
                        for k in 0..18 {
                            let a0 = arm - (k as f32 + 1.) * 0.05;
                            let a1 = arm - k as f32 * 0.05;
                            let mut wedge = PathBuilder::fill();
                            wedge.move_to(point(px(cxp), px(cyp)));
                            wedge.line_to(point(px(cxp + r * a0.cos()), px(cyp + r * a0.sin())));
                            wedge.line_to(point(px(cxp + r * a1.cos()), px(cyp + r * a1.sin())));
                            wedge.close();
                            if let Ok(p) = wedge.build() {
                                w.paint_path(
                                    p,
                                    c(0xFFB224)
                                        .opacity(0.10 * (1. - k as f32 / 18.) * glow.max(0.4)),
                                );
                            }
                        }
                        let mut a = PathBuilder::stroke(px(1.5));
                        a.move_to(point(px(cxp), px(cyp)));
                        a.line_to(point(px(cxp + r * arm.cos()), px(cyp + r * arm.sin())));
                        if let Ok(p) = a.build() {
                            w.paint_path(p, c(0xFFB224).opacity(0.9));
                        }
                        for (rr, ang, col, _) in &blips {
                            let x = cxp + r * rr * ang.cos();
                            let y = cyp + r * rr * ang.sin();
                            let big = *rr < 0.8;
                            let s = if big { 9. } else { 3.5 };
                            if big {
                                let halo = Bounds::new(
                                    point(px(x - 14.), px(y - 14.)),
                                    size(px(28.), px(28.)),
                                );
                                w.paint_quad(fill(halo, col.opacity(0.12)).corner_radii(px(14.)));
                            }
                            let bb = Bounds::new(
                                point(px(x - s / 2.), px(y - s / 2.)),
                                size(px(s), px(s)),
                            );
                            let mut q = fill(bb, *col).corner_radii(px(s / 2.));
                            if big {
                                q = q.border_widths(px(2.)).border_color(c(0x0B0D0F));
                            }
                            w.paint_quad(q);
                        }
                        let dot =
                            Bounds::new(point(px(cxp - 4.), px(cyp - 4.)), size(px(8.), px(8.)));
                        w.paint_quad(fill(dot, c(0xFFD27A)).corner_radii(px(4.)));
                    },
                )
                .size_full(),
            )
            .child(
                div()
                    .absolute()
                    .top(px(4.))
                    .left_0()
                    .right_0()
                    .flex()
                    .justify_center()
                    .font_family(MONO)
                    .text_size(px(9.))
                    .text_color(t.faint)
                    .child("PASSED · WARNING · CRITICAL ⟶ centre"),
            );

        let stat = |n: usize, label: &'static str, col: Hsla| {
            div()
                .flex_1()
                .p(px(12.))
                .rounded(px(10.))
                .border_1()
                .border_color(col.opacity(0.35))
                .bg(col.opacity(0.05))
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(
                    div()
                        .text_size(px(24.))
                        .line_height(px(26.))
                        .text_color(col)
                        .child(n.to_string()),
                )
                .child(div().text_size(px(11.5)).text_color(t.muted).child(label))
        };

        let left = glass(&t)
            .w(px(380.))
            .flex_none()
            .p(px(18.))
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(
                div()
                    .flex()
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(10.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.muted)
                            .child(format!("{total} CHECKS · {n} SERVERS")),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.accent)
                            .child(if pending { "sweeping…" } else { "read-only" }),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap(px(8.))
                    .child(stat(crit, "critical", t.danger))
                    .child(stat(warn, "warnings", c(0xFFB224)))
                    .child(stat(passed, "passed", t.ok)),
            )
            .child(radar)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(icon("radar", 12., t.faint))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(11.5))
                            .text_color(t.muted)
                            .child("Closer to the centre means worse"),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.faint)
                            .child("sweep 2.4 s"),
                    ),
            );

        // Host key alert: the first racked server refused over its key.
        let alert = self.fleet.iter().enumerate().find_map(|(i, u)| {
            if self.hk_dismissed.contains(&i) {
                return None;
            }
            self.live
                .get(&i)
                .and_then(|l| l.host_key.clone())
                .map(|h| (i, u.server.name.clone(), h))
        });
        let alert_el =
            match alert {
                Some((ix, name, hk)) => self.host_key_card(ix, name, hk, cx).into_any_element(),
                None => glass(&t)
                    .p(px(16.))
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(
                        div()
                            .size(px(34.))
                            .rounded(px(9.))
                            .border_1()
                            .border_color(t.ok.opacity(0.4))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon("fingerprint", 16., t.ok)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.ink)
                                    .child("Every host key checks out"),
                            )
                            .child(div().text_size(px(12.)).text_color(t.muted).child(
                                "A changed key would block the connection and show up here.",
                            )),
                    )
                    .into_any_element(),
            };

        // Findings, worst first across the fleet.
        let mut rows: Vec<(usize, Finding)> = Vec::new();
        for (i, u) in self.fleet.iter().enumerate() {
            for f in &u.assessment.findings {
                rows.push((i, f.clone()));
            }
        }
        rows.sort_by(|a, b| {
            b.1.severity
                .cmp(&a.1.severity)
                .then(b.1.cost.cmp(&a.1.cost))
        });
        let row_els: Vec<AnyElement> = rows
            .iter()
            .enumerate()
            .map(|(k, (ix, f))| {
                let u = &self.fleet[*ix];
                let (title, detail) = words(f, u);
                let col = if f.severity == Severity::Critical {
                    t.danger
                } else {
                    c(0xFFB224)
                };
                let act = action(f, u);
                let kind = f.kind.clone();
                let ix = *ix;
                div()
                    .relative()
                    .min_h(px(58.))
                    .pl(px(20.))
                    .pr(px(14.))
                    .py(px(10.))
                    .border_t_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(
                        div()
                            .absolute()
                            .left_0()
                            .top(px(8.))
                            .bottom(px(8.))
                            .w(px(3.))
                            .rounded_r(px(2.))
                            .bg(col),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .child(
                                div()
                                    .text_size(px(13.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.ink)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(10.))
                                    .font_family(MONO)
                                    .text_size(px(11.))
                                    .child(
                                        div()
                                            .text_color(t.ink.opacity(0.75))
                                            .child(u.server.name.clone()),
                                    )
                                    .child(div().text_color(t.faint).child(detail)),
                            ),
                    )
                    .children(act.map(|label| {
                        div()
                            .id(SharedString::from(format!("fix-{k}")))
                            .h(px(26.))
                            .px(px(11.))
                            .rounded(px(6.))
                            .border_1()
                            .border_color(c(0xFFB224).opacity(0.45))
                            .flex()
                            .items_center()
                            .text_size(px(12.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c(0xFFC24D))
                            .cursor_pointer()
                            .hover(|d| d.bg(c(0xFFB224).opacity(0.08)))
                            .child(label)
                            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                this.fix(ix, kind.clone(), window, cx)
                            }))
                    }))
                    .into_any_element()
            })
            .collect();
        let empty = row_els.is_empty();
        let findings = glass(&t)
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(
                div()
                    .h(px(46.))
                    .px(px(16.))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(10.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.muted)
                            .child("FINDINGS"),
                    )
                    .child(pill(&t, t.danger, format!("{crit} critical")))
                    .child(pill(&t, c(0xFFB224), format!("{warn} warnings"))),
            )
            .child(
                div()
                    .id("findings")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .children(row_els)
                    .when(empty, |d| {
                        d.child(
                            div()
                                .p(px(18.))
                                .text_size(px(12.5))
                                .text_color(t.muted)
                                .child(if pending {
                                    "Scanning, read-only…"
                                } else {
                                    "Nothing to fix. Every check passed."
                                }),
                        )
                    }),
            )
            .child(
                div()
                    .h(px(44.))
                    .px(px(16.))
                    .border_t_1()
                    .border_color(t.glass_line)
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(icon("circle-check", 14., t.ok))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(12.5))
                            .text_color(t.ink.opacity(0.85))
                            .child(format!("{passed} checks passed across {n} servers")),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.5))
                            .text_color(t.faint)
                            .child("rescan any time"),
                    ),
            );

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap(px(16.))
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap(px(10.))
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap(px(4.))
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.muted)
                                    .child(format!("SECURITY · SCANNED {ago}")),
                            )
                            .child(
                                div()
                                    .text_size(px(42.))
                                    .line_height(px(46.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.ink)
                                    .child("Threat radar"),
                            ),
                    )
                    .child(
                        div()
                            .id("export")
                            .h(px(34.))
                            .px(px(14.))
                            .rounded(px(8.))
                            .bg(if dark { c(0x15191C) } else { c(0xFFFFFF) })
                            .border_1()
                            .border_color(t.glass_line)
                            .flex()
                            .items_center()
                            .text_size(px(12.5))
                            .text_color(t.ink)
                            .cursor_pointer()
                            .child("Export report")
                            .on_click(
                                cx.listener(|this, _: &ClickEvent, _, cx| this.export_report(cx)),
                            ),
                    )
                    .child(
                        glow_button("scan-fleet", "Scan fleet", "⌘R").on_click(
                            cx.listener(|this, _: &ClickEvent, _, cx| this.scan_fleet(cx)),
                        ),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .gap(px(16.))
                    .child(left)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(16.))
                            .child(alert_el)
                            .child(findings),
                    ),
            )
            .children(self.preview_modal(cx))
            .into_any_element()
    }

    pub(crate) fn host_key_card(
        &self,
        ix: usize,
        name: String,
        hk: HostKeyError,
        cx: &mut Context<Self>,
    ) -> Div {
        let t = self.theme;
        let server = &self.fleet[ix].server;
        let addr = rackline_ssh::known_name(&server.host, server.port);
        let (title, body, trusted, presented, key) = match &hk {
            HostKeyError::Changed {
                fingerprint,
                trusted,
                key,
                ..
            } => (
                format!("Connection to {name} blocked"),
                "Its host key changed since you trusted it. That is normal after a rebuild or a \
                 reinstall, and it is also exactly what someone intercepting the connection \
                 would look like. Compare the new fingerprint with the server's own console \
                 before trusting it.",
                Some(trusted.clone()),
                fingerprint.clone(),
                key.clone(),
            ),
            HostKeyError::Unknown {
                fingerprint, key, ..
            } => (
                format!("{name} is not verified yet"),
                "Rackline has never seen this server's key. Compare it with your provider \
                 console before trusting it.",
                None,
                fingerprint.clone(),
                key.clone(),
            ),
            HostKeyError::Revoked { .. } => (
                format!("{name}'s key is revoked"),
                "known_hosts marks this key as revoked. Rackline will not connect.",
                None,
                String::new(),
                String::new(),
            ),
        };
        let ty = key
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string();
        // Where the old key came from, so you know what to clean up.
        let source = match &trusted {
            Some(tr) if self.data.pins.iter().any(|p| &p.fingerprint == tr) => {
                "pinned in Rackline".to_string()
            }
            Some(_) => "from ~/.ssh/known_hosts".to_string(),
            None => String::new(),
        };
        let pub_file = match ty.as_str() {
            "ssh-ed25519" => "ssh_host_ed25519_key.pub",
            "ssh-rsa" => "ssh_host_rsa_key.pub",
            t if t.starts_with("ecdsa") => "ssh_host_ecdsa_key.pub",
            _ => "ssh_host_*_key.pub",
        };
        let key_box = |label: String, sub: String, v: String, good: bool| {
            let col = if good { t.ok } else { t.danger };
            div()
                .flex_1()
                .min_w_0()
                .p(px(11.))
                .rounded(px(9.))
                .border_1()
                .border_color(col.opacity(0.35))
                .bg(col.opacity(0.05))
                .flex()
                .flex_col()
                .gap(px(5.))
                .child(
                    div()
                        .flex()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_size(px(9.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(col)
                                .child(label),
                        )
                        .child(div().text_size(px(9.5)).text_color(t.faint).child(sub)),
                )
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(11.5))
                        .text_color(col)
                        .whitespace_normal()
                        .child(v),
                )
        };
        let revoked = matches!(hk, HostKeyError::Revoked { .. });
        let confirming = self.hk_confirm == Some(ix);
        let tail = presented
            .chars()
            .rev()
            .take(6)
            .collect::<String>()
            .chars()
            .rev()
            .collect::<String>();
        glass(&t)
            .border_color(t.danger.opacity(0.35))
            .bg(linear_gradient(
                180.,
                linear_color_stop(t.danger.opacity(0.07), 0.),
                linear_color_stop(t.danger.opacity(0.02), 1.),
            ))
            .p(px(18.))
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(
                div()
                    .flex()
                    .gap(px(14.))
                    .child(
                        div()
                            .flex_none()
                            .size(px(40.))
                            .rounded(px(10.))
                            .border_1()
                            .border_color(t.danger.opacity(0.5))
                            .bg(t.danger.opacity(0.08))
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon("shield-alert", 18., t.danger)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .child(
                                div()
                                    .text_size(px(17.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.ink)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(t.muted)
                                    .whitespace_normal()
                                    .child(body),
                            ),
                    ),
            )
            .when(!presented.is_empty(), |d| {
                d.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(12.))
                        .children(
                            trusted.clone().map(|tr| {
                                key_box("TRUSTED BEFORE".into(), source.clone(), tr, true)
                            }),
                        )
                        .when(trusted.is_some(), |d| {
                            d.child(icon("arrow-right", 16., t.danger))
                        })
                        .child(key_box(
                            "PRESENTED NOW".into(),
                            format!("{ty} · {addr}"),
                            presented.clone(),
                            false,
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(t.muted)
                                .whitespace_normal()
                                .child(
                                    "To check, open the server's console in your provider's \
                                     dashboard (not over SSH) and run:",
                                ),
                        )
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(11.))
                                .text_color(t.ink)
                                .child(format!("ssh-keygen -lf /etc/ssh/{pub_file}")),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(t.muted)
                                .whitespace_normal()
                                .child(
                                    "Trust it only if the SHA256 line matches PRESENTED NOW \
                                     exactly. If you already fixed known_hosts yourself, \
                                     press Try again.",
                                ),
                        ),
                )
            })
            .when(!revoked, |d| {
                d.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(10.))
                        .child(div().flex_1())
                        .child(
                            div()
                                .id("hk-retry")
                                .h(px(28.))
                                .px(px(11.))
                                .rounded(px(6.))
                                .border_1()
                                .border_color(t.glass_line)
                                .flex()
                                .items_center()
                                .text_size(px(12.))
                                .text_color(t.ink)
                                .cursor_pointer()
                                .child("Try again")
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.hk_confirm = None;
                                    this.reconnect(ix, cx);
                                    cx.notify();
                                })),
                        )
                        .child(
                            div()
                                .id("trust-new")
                                .h(px(28.))
                                .px(px(11.))
                                .rounded(px(6.))
                                .border_1()
                                .border_color(t.danger.opacity(0.5))
                                .bg(t.danger.opacity(if confirming { 0.16 } else { 0.06 }))
                                .flex()
                                .items_center()
                                .text_size(px(12.))
                                .text_color(t.danger)
                                .cursor_pointer()
                                .child(if confirming {
                                    format!("It matches …{tail}. Trust it")
                                } else {
                                    "Trust new key…".to_string()
                                })
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    if this.hk_confirm == Some(ix) {
                                        this.hk_confirm = None;
                                        this.trust_key(ix, cx);
                                    } else {
                                        this.hk_confirm = Some(ix);
                                        cx.notify();
                                    }
                                })),
                        )
                        .child(glow_button("keep-blocked", "Keep blocked", "esc").on_click(
                            cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.hk_confirm = None;
                                this.hk_dismissed.insert(ix);
                                cx.notify();
                            }),
                        )),
                )
            })
    }
}

fn pill(t: &Theme, col: Hsla, s: String) -> Div {
    div()
        .h(px(22.))
        .px(px(9.))
        .rounded_full()
        .bg(col.opacity(0.1))
        .border_1()
        .border_color(col.opacity(0.25))
        .flex()
        .items_center()
        .gap(px(6.))
        .text_size(px(11.))
        .text_color(col)
        .child(div().size(px(6.)).rounded_full().bg(col))
        .child(s)
        .when(t.mode == Mode::Light, |d| d.bg(col.opacity(0.08)))
}

#[cfg(test)]
mod tests {
    use super::{angle_of, risk_line, Scan, Unit, PI};
    use rackline_core::{assess, Facts, Server};

    #[test]
    fn angles_are_stable_and_spread() {
        assert_eq!(angle_of("a"), angle_of("a"));
        assert_ne!(angle_of("a"), angle_of("b"));
        assert!((0. ..=2. * PI).contains(&angle_of("x")));
    }

    #[test]
    fn risk_lines_read_like_the_design() {
        let facts = Facts {
            root_login: Some(false),
            password_auth: Some(false),
            security_updates: Some(7),
            ..Default::default()
        };
        let u = Unit {
            server: Server::new("prod-api-01", "203.0.113.1"),
            assessment: assess(&facts),
            facts,
            height_u: 1,
            scan: Scan::Done,
            cpu_pct: None,
            model: None,
            drives: 2,
            slot_vent: false,
        };
        assert_eq!(risk_line(&u), "7 updates pending");
    }
}
