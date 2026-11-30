//! Who can get in: every `authorized_keys` line across the rack, grouped by
//! key, and revoking a key everywhere with a backup and a second-login check.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::prelude::*;
use gpui_kit::*;
use rackline_ssh::keys::{self as sk, AuthorizedKey, KeyReport};

use crate::live::{rt, Link};
use crate::pins::{now, Job, JobState, Preview};
use crate::rack::c;
use crate::server::{glass, side_panel};
use crate::store::{self, Change};
use crate::theme::{Mode, Theme, MONO};
use crate::{icon, Rackline};

pub enum KeyScan {
    Loading,
    Ready(KeyReport),
    Failed(String),
}

/// One key, wherever it is installed.
#[derive(Clone)]
pub struct KeyGroup {
    pub fp: String,
    pub label: String,
    pub kind: String,
    pub weak: bool,
    pub restricted: bool,
    /// `Some(hardware)` when the private half is on this computer.
    pub mine: Option<bool>,
    /// Server, account and the line's blob.
    pub on: Vec<(usize, String, String)>,
}

impl KeyGroup {
    fn boxes(&self) -> usize {
        let mut s: Vec<usize> = self.on.iter().map(|o| o.0).collect();
        s.dedup();
        s.len()
    }
}

/// What revoking does on one server.
#[derive(Clone)]
struct Target {
    ix: usize,
    account: String,
    /// The script, or why this server is skipped.
    plan: Result<String, String>,
    /// The account Rackline logs in as, so a second login is checked.
    is_login: bool,
}

/// `2026-10-29` → `Oct 29`; anything else as it is.
fn short_date(when: &str) -> String {
    const M: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let p: Vec<&str> = when.split('-').collect();
    match (
        p.first(),
        p.get(1).and_then(|m| m.parse::<usize>().ok()),
        p.get(2),
    ) {
        (Some(_), Some(m @ 1..=12), Some(d)) => {
            format!("{} {}", M[m - 1], d.trim_start_matches('0'))
        }
        _ => when.to_string(),
    }
}

/// `SHA256:9xQf…Lr2k`
fn short_fp(fp: &str) -> String {
    let h = fp.trim_start_matches("SHA256:");
    if h.len() <= 10 {
        return fp.to_string();
    }
    format!("SHA256:{}…{}", &h[..4], &h[h.len() - 4..])
}

/// Mask the last two parts of an IPv4 address: `81.2.x.x`.
fn mask_ip(ip: &str) -> String {
    let p: Vec<&str> = ip.split('.').collect();
    if p.len() == 4 {
        format!("{}.{}.x.x", p[0], p[1])
    } else {
        ip.to_string()
    }
}

fn key_icon(g: &KeyGroup) -> &'static str {
    let l = g.label.to_lowercase();
    match g.mine {
        Some(true) => "usb",
        Some(false) => "laptop-minimal",
        None if g.label.is_empty() => "circle-help",
        None if l.contains("github") || l.contains("deploy") || l.contains("ci") => "git-branch",
        None if l.contains("bot") || l.contains("backup") => "bot",
        None if g.weak => "user-x",
        None => "user",
    }
}

/// The demo's keys, shaped like the design.
pub fn demo_reports(names: &[String]) -> HashMap<usize, KeyScan> {
    #[allow(clippy::type_complexity)]
    let keys: &[(
        &str,
        &str,
        Option<usize>,
        &str,
        bool,
        &[(&str, &str, Option<(&str, &str)>)],
    )] = &[
        (
            "YubiKey 5C",
            "sk-ssh-ed25519@openssh.com",
            None,
            "SHA256:Yk5CmQ2v8nT0dP4sLr7wXe1aZb9cHg3uJf6kNo2yDem1",
            false,
            &[
                ("prod-api-01", "deploy", Some(("2026-11-28", "92.40.1.7"))),
                ("prod-api-02", "deploy", Some(("2026-11-27", "92.40.1.7"))),
                ("db-primary", "deploy", Some(("2026-11-25", "92.40.1.7"))),
                ("staging-old", "root", Some(("2026-11-28", "92.40.1.7"))),
                ("worker-queue", "deploy", Some(("2026-11-20", "92.40.1.7"))),
                ("indie-blog", "deploy", Some(("2026-11-02", "92.40.1.7"))),
            ],
        ),
        (
            "anish@mbp",
            "ssh-ed25519",
            None,
            "SHA256:An1sHmBp4eD25519kEyQ0wErTyUiOpAsDfGhJkLzDem2",
            false,
            &[
                ("prod-api-01", "deploy", Some(("2026-11-12", "92.40.1.7"))),
                ("prod-api-02", "deploy", None),
                ("db-primary", "deploy", None),
                ("indie-blog", "deploy", Some(("2026-10-01", "92.40.1.7"))),
            ],
        ),
        (
            "contractor@laptop",
            "ssh-rsa",
            Some(2048),
            "SHA256:9xQfV3c0nTrAcT0rLaPt0pK3yStIlLwOrKsL7mNqLr2k",
            false,
            &[
                ("prod-api-01", "deploy", Some(("2026-10-29", "81.2.44.10"))),
                ("staging-old", "root", Some(("2026-10-12", "81.2.44.10"))),
                ("prod-api-02", "deploy", Some(("2026-10-03", "81.2.44.10"))),
                ("db-primary", "deploy", Some(("2026-09-18", "81.2.44.10"))),
                ("worker-queue", "deploy", None),
            ],
        ),
        (
            "github-actions",
            "ssh-ed25519",
            None,
            "SHA256:GhAcT1oNsDePl0yOnLyKeY4cIpIpElInE0x2b3c4d5Dem3",
            true,
            &[
                ("prod-api-01", "deploy", Some(("2026-11-28", "140.82.1.1"))),
                ("prod-api-02", "deploy", Some(("2026-11-28", "140.82.1.1"))),
                ("worker-queue", "deploy", Some(("2026-11-26", "140.82.1.1"))),
            ],
        ),
        (
            "sam@work",
            "ssh-ed25519",
            None,
            "SHA256:SaMwOrKeD25519pUbLiCkEy0a1b2c3d4e5f6g7h8Dem4",
            false,
            &[
                ("prod-api-01", "deploy", Some(("2026-11-21", "85.1.2.3"))),
                ("db-primary", "deploy", Some(("2026-11-02", "85.1.2.3"))),
            ],
        ),
        (
            "backup-bot",
            "ssh-ed25519",
            None,
            "SHA256:BaCkUpB0tReStIcOnLy0a1b2c3d4e5f6g7h8i9jDem5",
            true,
            &[("db-primary", "deploy", Some(("2026-11-28", "10.0.0.9")))],
        ),
        (
            "",
            "ssh-rsa",
            Some(4096),
            "SHA256:Nc0mMeNtRsA4096kEyNoBoDyCl4iMsTh1sOnEDem6",
            false,
            &[("staging-old", "root", Some(("2026-08-14", "45.12.9.9")))],
        ),
    ];
    let mut out: HashMap<usize, KeyReport> = HashMap::new();
    for (label, kind, bits, fp, restricted, on) in keys {
        for (name, account, used) in on.iter() {
            let Some(ix) = names.iter().position(|n| n == name) else {
                continue;
            };
            let r = out.entry(ix).or_default();
            let mine = matches!(*label, "YubiKey 5C" | "anish@mbp");
            r.keys.push(AuthorizedKey {
                account: account.to_string(),
                kind: kind.to_string(),
                blob: format!(
                    "{}{}",
                    if mine { "DEMOMINE" } else { "DEMO" },
                    fp.trim_start_matches("SHA256:")
                ),
                comment: label.to_string(),
                restricted: *restricted,
                fingerprint: fp.to_string(),
                bits: *bits,
            });
            if let Some((when, from)) = used {
                r.used.push(sk::KeyUse {
                    when: when.to_string(),
                    account: account.to_string(),
                    from: from.to_string(),
                    fingerprint: fp.to_string(),
                });
            }
        }
    }
    out.into_iter()
        .map(|(ix, mut r)| {
            r.used.sort_by(|a, b| a.when.cmp(&b.when));
            (ix, KeyScan::Ready(r))
        })
        .collect()
}

fn group_keys(reports: &HashMap<usize, KeyScan>, local: &[store::LocalKey]) -> Vec<KeyGroup> {
    let mut by: Vec<KeyGroup> = Vec::new();
    let mut ixs: Vec<&usize> = reports.keys().collect();
    ixs.sort();
    for ix in ixs {
        let KeyScan::Ready(r) = &reports[ix] else {
            continue;
        };
        for k in &r.keys {
            let pos = by.iter().position(|g| g.fp == k.fingerprint);
            let g = match pos {
                Some(p) => &mut by[p],
                None => {
                    let me = local.iter().find(|l| l.blob == k.blob);
                    let mine = me.map(|l| l.hardware).or_else(|| {
                        k.blob
                            .starts_with("DEMOMINE")
                            .then(|| k.kind.starts_with("sk-"))
                    });
                    // Your own key keeps the name it has on this computer.
                    let label = match me {
                        Some(l) if k.comment.is_empty() && !l.comment.is_empty() => {
                            l.comment.clone()
                        }
                        Some(l) if k.comment.is_empty() => l.file.clone(),
                        _ => k.comment.clone(),
                    };
                    by.push(KeyGroup {
                        fp: k.fingerprint.clone(),
                        label,
                        kind: k.short_kind(),
                        weak: k.weak(),
                        restricted: k.restricted,
                        mine,
                        on: vec![],
                    });
                    by.last_mut().expect("just pushed")
                }
            };
            g.on.push((*ix, k.account.clone(), k.blob.clone()));
        }
    }
    // Yours first (hardware keys on top), then the rest by reach, then keys
    // nobody put a name on.
    by.sort_by_key(|g| {
        (
            match (g.mine, g.label.is_empty()) {
                (Some(true), _) => 0,
                (Some(false), _) => 1,
                (None, false) => 2,
                (None, true) => 3,
            },
            usize::MAX - g.boxes(),
        )
    });
    by
}

fn danger_button(t: &Theme, id: &'static str, label: String) -> Stateful<Div> {
    div()
        .id(id)
        .h(px(34.))
        .px(px(14.))
        .rounded(px(8.))
        .border_1()
        .border_color(t.danger.opacity(0.55))
        .bg(t.danger.opacity(0.12))
        .flex()
        .items_center()
        .text_size(px(12.5))
        .font_weight(FontWeight::MEDIUM)
        .text_color(t.danger)
        .cursor_pointer()
        .child(label)
}

impl Rackline {
    /// Read every server's keys, read-only.
    pub fn scan_keys(&mut self, cx: &mut Context<Self>) {
        if self.fleet.iter().any(|u| u.is_demo()) {
            let names: Vec<String> = self.fleet.iter().map(|u| u.server.name.clone()).collect();
            self.keys = demo_reports(&names);
            return;
        }
        let ep = self.epoch;
        for ix in 0..self.fleet.len() {
            let conn = self.live.get(&ix).and_then(|l| match l.link {
                Link::Up => l.conn.clone(),
                _ => None,
            });
            let Some(conn) = conn else {
                self.keys
                    .insert(ix, KeyScan::Failed("not connected".into()));
                continue;
            };
            self.keys.insert(ix, KeyScan::Loading);
            cx.spawn(async move |this, cx| {
                let res = rt().spawn(async move { conn.read(sk::KEYS).await }).await;
                let scan = match res {
                    Ok(Ok(out)) => KeyScan::Ready(sk::parse_keys(&out)),
                    Ok(Err(e)) => KeyScan::Failed(e.to_string()),
                    Err(e) => KeyScan::Failed(e.to_string()),
                };
                let _ = this.update(cx, |this, cx| {
                    if this.epoch == ep {
                        this.keys.insert(ix, scan);
                        cx.notify();
                    }
                });
            })
            .detach();
        }
    }

    fn key_groups(&self) -> Vec<KeyGroup> {
        group_keys(&self.keys, &store::local_keys())
    }

    fn selected_group(&self, groups: &[KeyGroup]) -> Option<KeyGroup> {
        let sel = self.key_sel.as_ref();
        sel.and_then(|fp| groups.iter().find(|g| &g.fp == fp))
            // Default to the riskiest key that is not yours.
            .or_else(|| {
                groups
                    .iter()
                    .filter(|g| g.mine.is_none())
                    .max_by_key(|g| (g.weak, g.label.is_empty(), g.boxes()))
            })
            .or(groups.first())
            .cloned()
    }

    fn targets(&self, g: &KeyGroup) -> Vec<Target> {
        let local = store::local_keys();
        g.on.iter()
            .map(|(ix, account, blob)| {
                let login = &self.fleet[*ix].server.user;
                let is_login = account == login;
                let plan = if g.mine.is_some() {
                    Err("your key · stays".into())
                } else if !is_login && login != "root" {
                    Err(format!("needs root to edit {account}'s keys"))
                } else {
                    // Your own keys in this account must survive.
                    let keep: Vec<String> = match &self.keys.get(ix) {
                        Some(KeyScan::Ready(r)) if is_login => r
                            .keys
                            .iter()
                            .filter(|k| &k.account == account && &k.blob != blob)
                            .filter(|k| local.iter().any(|l| l.blob == k.blob))
                            .map(|k| k.blob.clone())
                            .collect(),
                        _ => vec![],
                    };
                    sk::revoke_script(account, blob, &keep)
                        .ok_or_else(|| "unusual account name, skipped".to_string())
                };
                Target {
                    ix: *ix,
                    account: account.clone(),
                    plan,
                    is_login,
                }
            })
            .collect()
    }

    fn preview_revoke(&mut self, g: &KeyGroup, cx: &mut Context<Self>) {
        let mut body = String::new();
        for t in self.targets(g) {
            if let Ok(s) = &t.plan {
                body.push_str(&format!(
                    "# {} · {}\n{}\n",
                    self.fleet[t.ix].server.name, t.account, s
                ));
            }
        }
        self.preview = Some(Preview {
            title: format!("What \"Revoke\" runs for {}", label_of(g)),
            body,
            run: None,
            note: "Runs as the account you log in with; root only edits other accounts' keys. No sudo. Nothing runs until you press Revoke.",
        });
        cx.notify();
    }

    /// Remove the key from every server we may edit. Each server keeps a
    /// backup, and when it is the account Rackline logs in as, a second
    /// login must work or the file goes back at once.
    fn revoke(&mut self, g: KeyGroup, cx: &mut Context<Self>) {
        if self.fleet.iter().any(|u| u.is_demo()) {
            self.toast = Some("Demo data: rack a real server to revoke keys.".into());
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
        let plan: Vec<(
            Target,
            String,
            Arc<rackline_ssh::Connection>,
            rackline_core::Server,
        )> = self
            .targets(&g)
            .into_iter()
            .filter_map(|t| {
                let script = t.plan.clone().ok()?;
                let conn = self.live.get(&t.ix)?.conn.clone()?;
                let server = self.fleet[t.ix].server.clone();
                Some((t, script, conn, server))
            })
            .collect();
        if plan.is_empty() {
            return;
        }
        let label = label_of(&g);
        let n = plan.len();
        self.job = Some(Job {
            ix: plan[0].0.ix,
            title: format!(
                "Revoking {label} from {n} box{}",
                if n == 1 { "" } else { "es" }
            ),
            state: JobState::Running("Backing up and removing"),
            started: Instant::now(),
        });
        let known = self.trusted_keys();
        let ep = self.epoch;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let mut done: Vec<(usize, String, String)> = vec![];
            let mut failed: Vec<String> = vec![];
            for (t, script, conn, server) in plan {
                let c = conn.clone();
                let out = rt()
                    .spawn(async move { c.exec(&script, Duration::from_secs(60)).await })
                    .await;
                let out = match out {
                    Ok(Ok(o)) if o.ok() => o,
                    Ok(Ok(o)) => {
                        failed.push(format!(
                            "{}: {}",
                            server.name,
                            o.stderr.lines().last().unwrap_or("failed").trim()
                        ));
                        continue;
                    }
                    Ok(Err(e)) => {
                        failed.push(format!("{}: {e}", server.name));
                        continue;
                    }
                    Err(e) => {
                        failed.push(format!("{}: {e}", server.name));
                        continue;
                    }
                };
                let Some(backup) = crate::harden::value(&out.stdout, "backup").map(str::to_string)
                else {
                    continue;
                };
                if crate::harden::value(&out.stdout, "removed") == Some("0") {
                    // Already gone here (or the same machine twice).
                    continue;
                }
                if t.is_login {
                    // A fresh login must still work, or put the file back.
                    let s2 = server.clone();
                    let k = known.clone();
                    let ok = rt()
                        .spawn(async move {
                            for _ in 0..3 {
                                if let Ok(c2) = rackline_ssh::connect(&s2, k.clone()).await {
                                    let r = c2.exec("echo ok", Duration::from_secs(15)).await;
                                    c2.close().await;
                                    return matches!(r, Ok(ref o) if o.stdout.trim() == "ok");
                                }
                                tokio::time::sleep(Duration::from_secs(2)).await;
                            }
                            false
                        })
                        .await
                        .unwrap_or(false);
                    if !ok {
                        if let Some(r) = sk::restore_script(&backup) {
                            let c = conn.clone();
                            let _ = rt()
                                .spawn(async move { c.exec(&r, Duration::from_secs(30)).await })
                                .await;
                        }
                        failed.push(format!(
                            "{}: a second login failed, so the file was put back",
                            server.name
                        ));
                        continue;
                    }
                }
                done.push((t.ix, t.account, backup));
            }
            let _ = this.update(cx, |this, cx| {
                if this.epoch != ep {
                    return;
                }
                for (ix, account, backup) in &done {
                    let name = this.fleet[*ix].server.name.clone();
                    this.data.changes.push(Change {
                        server: name,
                        when: now(),
                        what: format!("Revoked {label} from {account}'s authorized_keys"),
                        backup: backup.clone(),
                    });
                }
                this.revoked = done.iter().map(|(ix, _, b)| (*ix, b.clone())).collect();
                this.save_vault();
                let msg = match (done.len(), failed.is_empty()) {
                    (0, true) => "Nothing to remove: the key was already gone.".to_string(),
                    (d, true) => format!(
                        "Removed from {d} box{}. Backups kept for 30 days.",
                        if d == 1 { "" } else { "es" }
                    ),
                    (d, false) => format!("Removed from {d}. Not changed: {}", failed.join("; ")),
                };
                if let Some(j) = this.job.as_mut() {
                    j.state = JobState::Done {
                        ok: failed.is_empty(),
                        msg,
                    };
                }
                this.scan_keys(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Put back every file the last revoke changed.
    fn undo_revoke(&mut self, cx: &mut Context<Self>) {
        let todo = std::mem::take(&mut self.revoked);
        let ep = self.epoch;
        // Newest first, so two entries for the same machine end on the
        // oldest copy.
        let jobs: Vec<(Arc<rackline_ssh::Connection>, String)> = todo
            .iter()
            .rev()
            .filter_map(|(ix, b)| Some((self.live.get(ix)?.conn.clone()?, sk::restore_script(b)?)))
            .collect();
        if jobs.is_empty() {
            return;
        }
        self.job = Some(Job {
            ix: todo[0].0,
            title: "Undoing the revoke".into(),
            state: JobState::Running("Restoring authorized_keys"),
            started: Instant::now(),
        });
        cx.spawn(async move |this, cx| {
            let mut ok = 0;
            for (c, s) in jobs {
                if let Ok(Ok(o)) = rt()
                    .spawn(async move { c.exec(&s, Duration::from_secs(30)).await })
                    .await
                {
                    if crate::harden::value(&o.stdout, "restored") == Some("1") {
                        ok += 1;
                    }
                }
            }
            let _ = this.update(cx, |this, cx| {
                if this.epoch != ep {
                    return;
                }
                if let Some(j) = this.job.as_mut() {
                    j.state = JobState::Done {
                        ok: ok == todo.len(),
                        msg: format!("Put back on {ok} of {}.", todo.len()),
                    };
                }
                this.scan_keys(cx);
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    // ------------------------------------------------------------- sidebar

    pub fn keys_sidebar(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let groups = self.key_groups();
        let sel = self.selected_group(&groups).map(|g| g.fp);
        let boxes = self
            .keys
            .values()
            .filter(|k| matches!(k, KeyScan::Ready(_)))
            .count();
        let head = |label: &'static str, col: Hsla| {
            div()
                .pt(px(16.))
                .pb(px(6.))
                .px(px(4.))
                .text_size(px(if t.rack { 9.5 } else { 11.5 }))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(col)
                .child(crate::theme::caps(&t, label))
        };
        let row = |g: &KeyGroup, cx: &mut Context<Self>| {
            let on = sel.as_deref() == Some(g.fp.as_str());
            let unknown = g.label.is_empty();
            let n = g.boxes();
            let alert = on && g.mine.is_none();
            let col = if unknown {
                t.warn
            } else if alert {
                t.danger
            } else {
                t.muted
            };
            let sub = if g.mine.is_some() {
                format!("{} · {n} of {boxes} boxes", g.kind)
            } else if unknown && n == 1 {
                let (ix, acc, _) = &g.on[0];
                format!("{} · {} · {acc}", g.kind, self.fleet[*ix].server.name)
            } else if g.restricted {
                format!("restricted · {n} box{}", if n == 1 { "" } else { "es" })
            } else {
                format!("{} · {n} box{}", g.kind, if n == 1 { "" } else { "es" })
            };
            let fp = g.fp.clone();
            div()
                .id(SharedString::from(format!("key-{}", g.fp)))
                .flex()
                .items_center()
                .gap(px(10.))
                .px(px(10.))
                .py(px(8.))
                .rounded(px(10.))
                .border_1()
                .border_color(if alert {
                    t.danger.opacity(0.55)
                } else {
                    gpui_kit::transparent_black()
                })
                .when(alert, |d| d.bg(t.danger.opacity(0.07)))
                .when(on && !alert, |d| d.bg(t.accent_soft))
                .cursor_pointer()
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.key_sel = Some(fp.clone());
                    this.preview = None;
                    cx.notify();
                }))
                .child(
                    div()
                        .size(px(30.))
                        .flex_none()
                        .rounded(px(8.))
                        .border_1()
                        .border_color(if alert || unknown {
                            col.opacity(0.4)
                        } else {
                            t.glass_line
                        })
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(
                            key_icon(g),
                            14.,
                            match g.mine {
                                Some(true) => t.ok,
                                _ if alert || unknown => col,
                                _ if g.restricted => c(0x6CB4FF),
                                _ => t.muted,
                            },
                        )),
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
                                .text_color(if unknown { t.warn } else { t.ink })
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(label_of(g)),
                        )
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(10.))
                                .text_color(if alert { t.danger } else { t.faint })
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(sub),
                        ),
                )
        };
        let mine: Vec<&KeyGroup> = groups.iter().filter(|g| g.mine.is_some()).collect();
        let others: Vec<&KeyGroup> = groups
            .iter()
            .filter(|g| g.mine.is_none() && !g.label.is_empty())
            .collect();
        let unknown: Vec<&KeyGroup> = groups
            .iter()
            .filter(|g| g.mine.is_none() && g.label.is_empty())
            .collect();
        let mine_rows: Vec<_> = mine.iter().map(|g| row(g, cx)).collect();
        let other_rows: Vec<_> = others.iter().map(|g| row(g, cx)).collect();
        let unknown_rows: Vec<_> = unknown.iter().map(|g| row(g, cx)).collect();
        let weak = groups.iter().filter(|g| g.weak).count();
        let strong = groups.len() - weak;
        let total = groups.len().max(1) as f32;
        let loading = self.keys.values().any(|k| matches!(k, KeyScan::Loading));
        let mut unread: Vec<String> = self
            .keys
            .iter()
            .filter_map(|(ix, k)| match k {
                KeyScan::Failed(why) => {
                    Some(format!("{} ({why})", self.fleet.get(*ix)?.server.name))
                }
                _ => None,
            })
            .collect();
        unread.sort();

        side_panel(&t)
            .child(
                div()
                    .flex()
                    .items_center()
                    .mb(px(2.))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child("Who can get in"),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.faint)
                            .child(if loading {
                                "reading…".to_string()
                            } else {
                                format!("{} keys · {boxes} boxes", groups.len())
                            }),
                    ),
            )
            .child(
                div()
                    .id("keys-list")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .when(!mine_rows.is_empty(), |d| {
                        d.child(head("YOU", t.muted)).children(mine_rows)
                    })
                    .when(!other_rows.is_empty(), |d| {
                        d.child(head("OTHERS", t.muted)).children(other_rows)
                    })
                    .when(!unknown_rows.is_empty(), |d| {
                        d.child(head("UNKNOWN", t.warn)).children(unknown_rows)
                    })
                    .when(groups.is_empty() && !loading, |d| {
                        d.child(
                            div()
                                .pt(px(16.))
                                .text_size(px(12.))
                                .text_color(t.muted)
                                .child("No keys read yet. Servers need to be connected."),
                        )
                    }),
            )
            .when(!groups.is_empty(), |d| {
                d.child(
                glass(&t)
                    .mt(px(10.))
                    .p(px(14.))
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(10.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.muted)
                                    .child("KEY STRENGTH"),
                            )
                            .child(
                                div()
                                    .font_family(MONO)
                                    .text_size(px(10.))
                                    .text_color(if weak > 0 { t.warn } else { t.ok })
                                    .child(if weak > 0 {
                                        format!("{weak} weak")
                                    } else {
                                        "all strong".into()
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(3.))
                            .h(px(5.))
                            .child(
                                div()
                                    .h_full()
                                    .rounded(px(3.))
                                    .bg(t.ok)
                                    .w(relative(strong as f32 / total)),
                            )
                            .when(weak > 0, |d| {
                                d.child(
                                    div()
                                        .h_full()
                                        .rounded(px(3.))
                                        .bg(t.warn)
                                        .w(relative(weak as f32 / total)),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .font_family(MONO)
                            .text_size(px(10.))
                            .text_color(t.faint)
                            .child(div().flex_1().child(format!("{strong} modern")))
                            .when(weak > 0, |d| d.child(format!("{weak} rsa · rotate"))),
                    ),
                )
            })
            .child(
                glass(&t)
                    .mt(px(10.))
                    .p(px(14.))
                    .text_size(px(12.))
                    .line_height(px(18.))
                    .text_color(t.muted)
                    .child(
                        "Rackline reads every authorized_keys file it can see over SSH. It never copies your private keys anywhere.",
                    )
                    .when(!unread.is_empty(), |d| {
                        d.child(
                            div()
                                .mt(px(6.))
                                .font_family(MONO)
                                .text_size(px(10.))
                                .text_color(t.warn)
                                .child(if unread.len() > 2 {
                                    format!(
                                        "Not read yet: {}, {} and {} more",
                                        unread[0],
                                        unread[1],
                                        unread.len() - 2
                                    )
                                } else {
                                    format!("Not read yet: {}", unread.join(", "))
                                }),
                        )
                    }),
            )
            .into_any_element()
    }

    // ------------------------------------------------------------- screen

    pub fn keys_screen(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let real = self.fleet.iter().any(|u| !u.is_demo());
        if real && !self.any_up() {
            // Read again once something signs in, instead of keeping "not connected".
            self.keys.clear();
            return self.offline_state(
                "key-round",
                "Connect a server to see its keys",
                "Rackline reads each server's authorized_keys over SSH to show who can get in. \
                 None of your servers is signed in yet. Fix the ones below and this fills in.",
                cx,
            );
        }
        if self.keys.is_empty() {
            self.scan_keys(cx);
        }
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let groups = self.key_groups();
        let Some(g) = self.selected_group(&groups) else {
            let loading = self.keys.values().any(|k| matches!(k, KeyScan::Loading));
            return div()
                .flex_1()
                .flex()
                .flex_col()
                .gap(px(8.))
                .pt(px(40.))
                .child(
                    div()
                        .text_size(px(30.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.ink)
                        .child(if loading {
                            "Reading authorized_keys…"
                        } else {
                            "No keys to show."
                        }),
                )
                .child(div().text_size(px(13.)).text_color(t.muted).child(
                    "Rackline lists every key that can log in, once your servers are connected.",
                ))
                .into_any_element();
        };
        let targets = self.targets(&g);
        let n_box = g.boxes();
        let revocable = targets.iter().filter(|x| x.plan.is_ok()).count();
        let mine = g.mine.is_some();
        let label = label_of(&g);

        // Header.
        let last = targets
            .iter()
            .filter_map(|x| match self.keys.get(&x.ix) {
                Some(KeyScan::Ready(r)) => r.last_use(&g.fp, &x.account).cloned(),
                _ => None,
            })
            .max_by(|a, b| a.when.cmp(&b.when));
        let (eyebrow, eye_col) = if mine {
            (
                format!("YOUR KEY · ON {n_box} OF {} BOXES", self.fleet.len()),
                t.ok,
            )
        } else if g.label.is_empty() {
            ("NO COMMENT · NOBODY HAS CLAIMED THIS KEY".into(), t.warn)
        } else if g.weak {
            (
                format!(
                    "NOT YOUR KEY · WEAK {} · STILL WORKS",
                    g.kind.to_uppercase()
                ),
                t.danger,
            )
        } else {
            ("NOT YOUR KEY · STILL WORKS".into(), t.danger)
        };
        let title = if mine {
            format!("{label} gets you into {n_box} boxes.")
        } else {
            format!(
                "{label} can still get into {n_box} box{}.",
                if n_box == 1 { "" } else { "es" }
            )
        };
        let mut sub = vec![short_fp(&g.fp), g.kind.clone()];
        if g.restricted {
            sub.push("restricted options".into());
        }
        if let Some(l) = &last {
            sub.push(format!(
                "last used {} from {}",
                short_date(&l.when),
                mask_ip(&l.from)
            ));
        }
        let sub = sub.join(" · ");

        // Your keys on each affected account.
        let mine_on: Vec<bool> = targets
            .iter()
            .map(|x| {
                groups.iter().any(|o| {
                    o.mine.is_some()
                        && o.fp != g.fp
                        && o.on.iter().any(|(i, a, _)| *i == x.ix && *a == x.account)
                })
            })
            .collect();
        let my_label = groups
            .iter()
            .find(|o| o.mine.is_some())
            .map(label_of)
            .unwrap_or_else(|| "your key".into());
        let kept = mine_on.iter().filter(|b| **b).count();

        // Graph rows: servers with the key, then a few without.
        let present: Vec<(usize, String, bool)> = targets
            .iter()
            .map(|x| (x.ix, x.account.clone(), x.account == "root"))
            .collect();
        let absent: Vec<usize> = (0..self.fleet.len())
            .filter(|i| !present.iter().any(|p| p.0 == *i))
            .take(2)
            .collect();
        let rows = present.len() + absent.len();
        let graph_h = (rows as f32 * 36. + 28.).max(120.);
        let line_col = if mine { t.ok } else { t.danger };
        let present_n = present.len();
        let absent_n = absent.len();
        let graph = {
            let chips = present.iter().enumerate().map(|(i, (ix, acc, root))| {
                let y = 14. + i as f32 * 36.;
                div()
                    .absolute()
                    .top(px(y))
                    .right(px(150.))
                    .w(px(200.))
                    .h(px(26.))
                    .px(px(11.))
                    .rounded(px(7.))
                    .border_1()
                    .border_color(if *root && !mine {
                        t.danger.opacity(0.6)
                    } else {
                        t.glass_line
                    })
                    .bg(if *root && !mine {
                        t.danger.opacity(0.12)
                    } else if dark {
                        hsla(0., 0., 0., 0.35)
                    } else {
                        hsla(0., 0., 1., 0.7)
                    })
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .font_family(MONO)
                    .text_size(px(11.))
                    .child(
                        div()
                            .text_color(if *root && !mine { t.danger } else { t.ink })
                            .child(self.fleet[*ix].server.name.clone()),
                    )
                    .child(div().text_color(t.faint).child("·"))
                    .child(
                        div()
                            .text_color(if *root && !mine { t.danger } else { t.muted })
                            .child(acc.clone()),
                    )
            });
            let gone = absent.iter().enumerate().map(|(i, ix)| {
                let y = 14. + (present_n + i) as f32 * 36.;
                div()
                    .absolute()
                    .top(px(y + 4.))
                    .right(px(150.))
                    .w(px(200.))
                    .px(px(11.))
                    .font_family(MONO)
                    .text_size(px(10.5))
                    .text_color(t.faint)
                    .child(format!("{} · not present", self.fleet[*ix].server.name))
            });
            glass(&t)
                .h(px(graph_h))
                .overflow_hidden()
                .child(
                    canvas(
                        |_, _, _| (),
                        move |b, _, w, _| {
                            let ox = f32::from(b.origin.x);
                            let oy = f32::from(b.origin.y);
                            let wd = f32::from(b.size.width);
                            let h = f32::from(b.size.height);
                            let sy = oy + 14. + ((present_n.max(1)) as f32 * 36. - 10.) / 2.;
                            let sx = ox + 172.;
                            let cx_end = ox + wd - 350.;
                            let xmark = cx_end - 80.;
                            // Glow behind the node.
                            for k in 0..14 {
                                let r = 96. - k as f32 * 5.;
                                let a = 0.012;
                                let gb = Bounds::new(
                                    point(px(ox + 122. - r), px(sy - r)),
                                    size(px(r * 2.), px(r * 2.)),
                                );
                                w.paint_quad(fill(gb, line_col.opacity(a)).corner_radii(px(r)));
                            }
                            for i in 0..(present_n + absent_n) {
                                let ty = oy + 14. + i as f32 * 36. + 13.;
                                let mut p = PathBuilder::stroke(px(1.6));
                                p.move_to(point(px(sx), px(sy)));
                                p.cubic_bezier_to(
                                    point(px(cx_end), px(ty)),
                                    point(px(sx + (cx_end - sx) * 0.5), px(sy)),
                                    point(px(sx + (cx_end - sx) * 0.55), px(ty)),
                                );
                                if let Ok(path) = p.build() {
                                    let col = if i < present_n {
                                        line_col.opacity(0.9)
                                    } else {
                                        line_col.opacity(0.18)
                                    };
                                    w.paint_path(path, col);
                                }
                                if i < present_n && !mine {
                                    let mut x = PathBuilder::stroke(px(2.4));
                                    x.move_to(point(px(xmark - 7.), px(ty - 8.)));
                                    x.line_to(point(px(xmark + 7.), px(ty + 8.)));
                                    x.move_to(point(px(xmark + 7.), px(ty - 8.)));
                                    x.line_to(point(px(xmark - 7.), px(ty + 8.)));
                                    if let Ok(path) = x.build() {
                                        w.paint_path(path, rgb(0xFFD9DA));
                                    }
                                }
                            }
                            let _ = h;
                        },
                    )
                    .absolute()
                    .inset_0()
                    .size_full(),
                )
                .child(
                    div()
                        .absolute()
                        .left(px(74.))
                        .top(px(14. + (present_n.max(1) as f32 * 36. - 10.) / 2. - 32.))
                        .w(px(98.))
                        .h(px(64.))
                        .rounded(px(12.))
                        .border_1()
                        .border_color(line_col.opacity(0.6))
                        .bg(line_col.opacity(0.08))
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .gap(px(6.))
                        .child(icon("key", 20., line_col))
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(10.))
                                .text_color(t.ink)
                                .child(if mine { "your key" } else { "their key" }),
                        ),
                )
                .children(chips)
                .children(gone)
                .child(
                    div()
                        .absolute()
                        .right(px(18.))
                        .top(px(14. + (present_n.max(1) as f32 * 36. - 10.) / 2. - 16.))
                        .w(px(120.))
                        .font_family(MONO)
                        .text_size(px(10.))
                        .line_height(px(15.))
                        .text_color(if mine || kept == targets.len() {
                            t.ok
                        } else {
                            t.warn
                        })
                        .child(if mine {
                            "you can revoke it from a server's terminal".to_string()
                        } else if kept == targets.len() {
                            format!("your {my_label} stays on all {} ✓", targets.len())
                        } else {
                            format!("your key is missing on {}", targets.len() - kept)
                        }),
                )
        };

        // Table.
        let th = |s: &'static str| {
            div()
                .when(t.rack, |d| d.font_family(MONO))
                .text_size(px(if t.rack { 9.5 } else { 11. }))
                .font_weight(if t.rack {
                    FontWeight::NORMAL
                } else {
                    FontWeight::MEDIUM
                })
                .text_color(t.faint)
                .child(crate::theme::caps(&t, s))
        };
        let cols = [150., 100., 110.];
        let table_rows = targets.iter().enumerate().map(|(i, x)| {
            let r = match self.keys.get(&x.ix) {
                Some(KeyScan::Ready(r)) => Some(r),
                _ => None,
            };
            let used = match r {
                Some(r) => match r.last_use(&g.fp, &x.account) {
                    Some(u) => (short_date(&u.when), t.ink.opacity(0.85)),
                    None if r.used.is_empty() => ("no log access".into(), t.faint),
                    None => ("never".into(), t.faint),
                },
                None => ("…".into(), t.faint),
            };
            let (what, what_col, fallback) = match &x.plan {
                Ok(_) if x.account == "root" => (
                    "remove line · root login stays on: see \"Set the pins\"".to_string(),
                    t.ink.opacity(0.85),
                    Some("backup kept"),
                ),
                Ok(_) => (
                    "remove 1 line from authorized_keys".into(),
                    t.ink.opacity(0.85),
                    Some("backup kept"),
                ),
                Err(e) => (e.clone(), t.faint, None),
            };
            div()
                .flex()
                .items_center()
                .gap(px(12.))
                .px(px(16.))
                .min_h(px(38.))
                .py(px(6.))
                .when(i > 0, |d| d.border_t_1().border_color(t.glass_line))
                .font_family(MONO)
                .text_size(px(11.))
                .child(
                    div()
                        .w(px(cols[0]))
                        .text_color(t.ink)
                        .child(self.fleet[x.ix].server.name.clone()),
                )
                .child(
                    div()
                        .w(px(cols[1]))
                        .text_color(if x.account == "root" {
                            t.danger
                        } else {
                            t.muted
                        })
                        .child(x.account.clone()),
                )
                .child(div().w(px(cols[2])).text_color(used.1).child(used.0))
                .child(div().flex_1().min_w_0().text_color(what_col).child(what))
                .child(div().w(px(96.)).flex().children(fallback.map(|f| {
                    div()
                        .px(px(8.))
                        .h(px(22.))
                        .flex()
                        .items_center()
                        .rounded(px(5.))
                        .border_1()
                        .border_color(t.ok.opacity(0.4))
                        .bg(t.ok.opacity(0.08))
                        .text_size(px(10.))
                        .text_color(t.ok)
                        .child(f)
                })))
        });
        let table = glass(&t)
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .gap(px(12.))
                    .px(px(16.))
                    .h(px(32.))
                    .items_center()
                    .border_b_1()
                    .border_color(t.glass_line)
                    .child(th("SERVER").w(px(cols[0])))
                    .child(th("ACCOUNT").w(px(cols[1])))
                    .child(th("LAST USED").w(px(cols[2])))
                    .child(th("WHAT HAPPENS").flex_1())
                    .child(th("FALLBACK").w(px(96.))),
            )
            .children(table_rows);

        // Cards.
        let open: usize = targets
            .iter()
            .filter_map(|x| match self.keys.get(&x.ix) {
                Some(KeyScan::Ready(r)) => Some(r.open.iter().filter(|a| **a == x.account).count()),
                _ => None,
            })
            .sum();
        let card = |ic: &'static str, col: Hsla, title: String, sub: String| {
            glass(&t)
                .flex_1()
                .min_w_0()
                .h(px(58.))
                .px(px(14.))
                .flex()
                .items_center()
                .gap(px(12.))
                .child(
                    div()
                        .size(px(32.))
                        .flex_none()
                        .rounded(px(8.))
                        .border_1()
                        .border_color(col.opacity(0.35))
                        .bg(col.opacity(0.08))
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(ic, 15., col)),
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
                                .child(title),
                        )
                        .child(
                            div()
                                .font_family(MONO)
                                .text_size(px(10.))
                                .text_color(t.muted)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(sub),
                        ),
                )
        };
        let undo_n = self.revoked.len();
        let undo_card = card(
            "undo-2",
            t.muted,
            "One-click undo".into(),
            "authorized_keys backup · 30 days".into(),
        )
        .id("keys-undo")
        .when(undo_n > 0, |d| {
            d.cursor_pointer()
                .border_color(t.accent.opacity(0.4))
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.undo_revoke(cx)))
        });
        let cards = div()
            .flex()
            .gap(px(14.))
            .child(card(
                "shield",
                t.ok,
                "You keep access".into(),
                if mine {
                    format!("{label} on {n_box} of {} · checked live", self.fleet.len())
                } else if targets.is_empty() {
                    "nothing to change".into()
                } else if kept == targets.len() {
                    format!("{my_label} on {kept} of {} · checked live", targets.len())
                } else {
                    "a second login is checked, or the file goes back".into()
                },
            ))
            .child(card(
                "plug-zap",
                if open > 0 { t.warn } else { t.muted },
                if open == 0 {
                    "No open sessions".into()
                } else {
                    format!("{open} open session{}", if open == 1 { "" } else { "s" })
                },
                "on these accounts right now".into(),
            ))
            .child(undo_card.child(if undo_n > 0 {
                div()
                    .text_size(px(11.))
                    .text_color(t.accent)
                    .child("Undo")
                    .into_any_element()
            } else {
                div().into_any_element()
            }));

        let busy = self
            .job
            .as_ref()
            .is_some_and(|j| matches!(j.state, JobState::Running(_)));
        let g_prev = g.clone();
        let g_run = g.clone();
        let footer = div()
            .mt_auto()
            .pt(px(14.))
            .border_t_1()
            .border_color(t.glass_line)
            .flex()
            .items_center()
            .gap(px(16.))
            .child(icon("scroll-text", 15., t.ok))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(12.5))
                    .text_color(t.muted)
                    .child("Written to the change log in your vault with time, servers and the backup of each file."),
            )
            .when(!mine && revocable > 0, |d| {
                d.child(
                    div()
                        .id("keys-preview")
                        .text_size(px(12.5))
                        .text_color(t.ink.opacity(0.8))
                        .cursor_pointer()
                        .child(format!(
                            "Preview the {revocable} command{}",
                            if revocable == 1 { "" } else { "s" }
                        ))
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.preview_revoke(&g_prev, cx)
                        })),
                )
                .child(
                    danger_button(
                        &t,
                        "keys-revoke",
                        if busy {
                            "Revoking…".into()
                        } else {
                            format!(
                                "Revoke from {revocable} box{}",
                                if revocable == 1 { "" } else { "es" }
                            )
                        },
                    )
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.revoke(g_run.clone(), cx)
                    })),
                )
            });

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(div().size(px(6.)).rounded_full().bg(eye_col))
                    .child(
                        div()
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(eye_col)
                            .child(eyebrow),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_size(px(36.))
                            .line_height(px(40.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.ink)
                            .child(title),
                    )
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(11.))
                            .text_color(t.muted)
                            .child(sub),
                    ),
            )
            .child(
                div()
                    .id("keys-body")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .child(graph)
                    .child(table)
                    .child(cards),
            )
            .child(footer)
            .children(self.preview_modal(cx))
            .into_any_element()
    }
}

fn label_of(g: &KeyGroup) -> String {
    if g.label.is_empty() {
        "no comment".into()
    } else {
        g.label.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::{demo_reports, group_keys, mask_ip, short_date, short_fp, KeyScan};

    #[test]
    fn formats() {
        assert_eq!(short_date("2026-10-09"), "Oct 9");
        assert_eq!(short_date("Oct 30"), "Oct 30");
        assert_eq!(mask_ip("81.2.44.10"), "81.2.x.x");
        assert_eq!(short_fp("SHA256:9xQfV3c0nTrAcLr2k"), "SHA256:9xQf…Lr2k");
    }

    #[test]
    fn demo_groups_like_the_design() {
        let names: Vec<String> = [
            "staging-old",
            "prod-api-01",
            "db-primary",
            "prod-api-02",
            "worker-queue",
            "indie-blog",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let r = demo_reports(&names);
        assert!(r.values().all(|k| matches!(k, KeyScan::Ready(_))));
        let g = group_keys(&r, &[]);
        assert_eq!(g.len(), 7);
        assert_eq!(g[0].label, "YubiKey 5C");
        assert_eq!(g[0].mine, Some(true));
        assert_eq!(g[0].boxes(), 6);
        let c = g.iter().find(|x| x.label == "contractor@laptop").unwrap();
        assert_eq!(c.boxes(), 5);
        assert!(c.weak);
        assert_eq!(g.last().unwrap().label, "");
    }
}
