//! Live connections: one SSH connection per server, shared by the scan, the
//! dashboard's stats, the terminal and the file browser.
//!
//! SSH runs on a tokio runtime in the background; results come back to the UI
//! through GPUI tasks, so the window never blocks on the network.

use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use gpui_kit::*;
use rackline_import::KnownHost;
use rackline_ssh::sftp::{Entry, Files};
use rackline_ssh::stats::{self, Sample, Stats};
use rackline_ssh::{Connection, ShellEvent, ShellInput};
use tokio::sync::mpsc;

use crate::fleet::Scan;
use crate::term::TermModel;
use crate::Rackline;

/// Points kept for the pulse chart (one every [`STATS_EVERY`]).
pub const HISTORY: usize = 90;
pub const STATS_EVERY: Duration = Duration::from_secs(3);

pub fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("rackline-ssh")
            .build()
            .expect("tokio runtime")
    })
}

/// Every known_hosts file OpenSSH reads by default: yours, and the system's.
pub fn known_hosts() -> Vec<KnownHost> {
    let mut files = vec![];
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let ssh = std::path::Path::new(&home).join(".ssh");
        files.push(ssh.join("known_hosts"));
        files.push(ssh.join("known_hosts2"));
    }
    #[cfg(unix)]
    files.push("/etc/ssh/ssh_known_hosts".into());
    files
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .flat_map(|t| rackline_import::parse_known_hosts(&t))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    Connecting,
    Up,
    Failed(String),
}

pub struct ShellIo {
    pub input: mpsc::UnboundedSender<ShellInput>,
    pub model: TermModel,
    /// `Some(status)` once the remote shell has ended.
    pub ended: Option<Option<u32>>,
}

pub struct FilesState {
    pub files: Arc<Files>,
    pub cwd: String,
    pub entries: Vec<Entry>,
    pub selected: Option<usize>,
    pub busy: bool,
    /// Last result, shown under the list ("Downloaded to …").
    pub note: Option<(bool, String)>,
}

pub struct Live {
    pub link: Link,
    pub conn: Option<Arc<Connection>>,
    pub stats: Option<Stats>,
    /// CPU % and network bytes/s, oldest first.
    pub history: VecDeque<(f32, f64)>,
    pub shell: Option<ShellIo>,
    pub files: Option<FilesState>,
    /// What happened on this server in this session, newest last: local
    /// time and a plain sentence. Shown as the dashboard's live audit.
    pub events: Vec<(String, String)>,
    /// Set when the connection was refused over the host key.
    pub host_key: Option<rackline_ssh::HostKeyError>,
    /// Set when signing in failed: what was tried, so the app can ask.
    pub auth: Option<rackline_ssh::AuthFailure>,
    /// Why the file browser could not open; the shell still works.
    pub files_err: Option<String>,
    /// Unique per connection attempt, so tasks of a replaced one stop.
    pub id: u64,
}

impl Live {
    pub fn log(&mut self, what: impl Into<String>) {
        let at = jiff::ZonedDateTime::now().strftime("%H:%M").to_string();
        self.events.push((at, what.into()));
    }

    fn new() -> Self {
        Self {
            link: Link::Connecting,
            conn: None,
            stats: None,
            history: VecDeque::with_capacity(HISTORY),
            shell: None,
            files: None,
            events: Vec::new(),
            host_key: None,
            auth: None,
            files_err: None,
            id: 0,
        }
    }
}

impl Rackline {
    /// `~/.ssh/known_hosts` (read again now, so a fix you made in your own
    /// terminal counts on the next try) plus the keys you pinned in the vault.
    pub fn trusted_keys(&self) -> Vec<KnownHost> {
        let mut v = known_hosts();
        for p in &self.data.pins {
            let mut it = p.key.split_whitespace();
            if let (Some(ty), Some(b64)) = (it.next(), it.next()) {
                v.push(KnownHost {
                    hosts: vec![p.host.clone()],
                    hashed: false,
                    key_type: ty.to_string(),
                    key_b64: b64.to_string(),
                    revoked: false,
                });
            }
        }
        v
    }

    /// Forget a server's connection so the next look reconnects.
    pub fn reconnect(&mut self, ix: usize, cx: &mut Context<Self>) {
        if let Some(l) = self.live.remove(&ix) {
            if let Some(c) = l.conn {
                rt().spawn(async move { c.close().await });
            }
        }
        if let Some(u) = self.fleet.get_mut(ix) {
            if !u.is_demo() {
                u.scan = Scan::Pending;
            }
        }
        self.ensure_live(ix, cx);
    }

    /// Make sure unit `ix` has a connection (or one on the way). Demo units
    /// never connect: their hosts are documentation addresses.
    pub fn ensure_live(&mut self, ix: usize, cx: &mut Context<Self>) {
        if self.fleet[ix].is_demo() || self.live.contains_key(&ix) {
            return;
        }
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let lid = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut l = Live::new();
        l.id = lid;
        self.live.insert(ix, l);
        // Locking the vault bumps the epoch; tasks from before then stop.
        let ep = self.epoch;
        let server = self.fleet[ix].server.clone();
        let known = self.trusted_keys();
        let creds = self.creds.get(&ix).cloned().unwrap_or_default();
        cx.spawn(async move |this, cx| {
            let res = rt()
                .spawn(async move { rackline_ssh::connect_with(&server, known, &creds).await })
                .await;
            let conn = match res {
                Ok(Ok(c)) => Arc::new(c),
                Ok(Err(e)) => {
                    let msg = e.to_string();
                    let hk = match &e {
                        rackline_ssh::SshError::HostKey(h) => Some(h.clone()),
                        _ => None,
                    };
                    let auth = match &e {
                        rackline_ssh::SshError::Auth(a) => Some(a.clone()),
                        _ => None,
                    };
                    let _ = this.update(cx, |this, cx| {
                        if this.epoch != ep || this.live.get(&ix).map(|l| l.id) != Some(lid) {
                            return;
                        }
                        if let Some(l) = this.live.get_mut(&ix) {
                            l.link = Link::Failed(msg.clone());
                            l.host_key = hk;
                            l.auth = auth.clone();
                        }
                        if let Some(u) = this.fleet.get_mut(ix) {
                            u.scan = Scan::Failed(msg);
                        }
                        // A typed password or passphrase that failed is dropped.
                        if auth.as_ref().is_some_and(|a| a.typed_wrong.is_some()) {
                            this.creds.remove(&ix);
                        }
                        cx.notify();
                    });
                    return;
                }
                Err(e) => {
                    let _ = this.update(cx, |this, cx| {
                        if this.epoch != ep || this.live.get(&ix).map(|l| l.id) != Some(lid) {
                            return;
                        }
                        if let Some(l) = this.live.get_mut(&ix) {
                            l.link = Link::Failed(e.to_string());
                        }
                        cx.notify();
                    });
                    return;
                }
            };
            let current = this.update(cx, |this, cx| {
                if this.epoch != ep || this.live.get(&ix).map(|l| l.id) != Some(lid) {
                    return false;
                }
                if let Some(l) = this.live.get_mut(&ix) {
                    l.link = Link::Up;
                    l.conn = Some(conn.clone());
                    l.log("Signed in · host key verified");
                }
                this.on_connected(ix, cx);
                cx.notify();
                true
            });
            if !matches!(current, Ok(true)) {
                let c = conn.clone();
                rt().spawn(async move { c.close().await });
                return;
            }

            // The read-only scan, then stats every few seconds.
            let c = conn.clone();
            let probed = rt().spawn(async move { c.probe().await }).await;
            if !matches!(probed, Ok(Ok(_))) {
                let why = match &probed {
                    Ok(Err(e)) => format!("signed in, but the read-only scan failed: {e}"),
                    _ => "signed in, but the read-only scan stopped".into(),
                };
                let _ = this.update(cx, |this, cx| {
                    if this.epoch != ep || this.live.get(&ix).map(|l| l.id) != Some(lid) {
                        return;
                    }
                    if let Some(l) = this.live.get_mut(&ix) {
                        l.log(why.clone());
                    }
                    if let Some(u) = this.fleet.get_mut(ix) {
                        if u.scan == Scan::Pending {
                            u.scan = Scan::Failed(why);
                        }
                    }
                    cx.notify();
                });
            }
            if let Ok(Ok(facts)) = probed {
                let _ = this.update(cx, |this, cx| {
                    if this.epoch != ep || this.live.get(&ix).map(|l| l.id) != Some(lid) {
                        return;
                    }
                    let Some(u) = this.fleet.get_mut(ix) else {
                        return;
                    };
                    u.scanned(facts);
                    let n = u.assessment.findings.len();
                    this.last_scan = Some(Instant::now());
                    this.record_score();
                    this.save_vault();
                    if let Some(l) = this.live.get_mut(&ix) {
                        l.log(format!("Read-only scan · {n} to review"));
                    }
                    cx.notify();
                });
            }
            let (tx, mut rx) = mpsc::unbounded_channel::<(Sample, Instant)>();
            let c = conn.clone();
            rt().spawn(async move {
                loop {
                    match c.sample().await {
                        Ok(s) => {
                            if tx.send((s, Instant::now())).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                    tokio::time::sleep(STATS_EVERY).await;
                }
            });
            let mut prev: Option<(Sample, Instant)> = None;
            while let Some((s, at)) = rx.recv().await {
                let secs = prev.as_ref().map_or(0.0, |(_, t)| (at - *t).as_secs_f64());
                let st = stats::stats(&s, prev.as_ref().map(|(p, _)| p), secs);
                prev = Some((s, at));
                let alive = this
                    .update(cx, |this, cx| {
                        if this.epoch != ep || this.live.get(&ix).map(|l| l.id) != Some(lid) {
                            return false;
                        }
                        let Some(l) = this.live.get_mut(&ix) else {
                            return false;
                        };
                        if let Some(cpu) = st.cpu_pct {
                            if l.history.len() == HISTORY {
                                l.history.pop_front();
                            }
                            let net = st.rx_per_s.unwrap_or(0.0) + st.tx_per_s.unwrap_or(0.0);
                            l.history.push_back((cpu, net));
                        }
                        if let Some(u) = this.fleet.get_mut(ix) {
                            u.cpu_pct = st.cpu_pct.map(|c| c.round().clamp(0., 100.) as u8);
                        }
                        let Some(l) = this.live.get_mut(&ix) else {
                            return false;
                        };
                        l.stats = Some(st);
                        cx.notify();
                        true
                    })
                    .unwrap_or(false);
                if !alive {
                    break;
                }
            }
        })
        .detach();
        cx.notify();
    }

    fn on_connected(&mut self, ix: usize, cx: &mut Context<Self>) {
        match self.screen {
            crate::Screen::Terminal if self.selected == ix => {
                self.open_shell(ix, cx);
                self.open_files(ix, cx);
            }
            crate::Screen::Files if self.selected == ix => self.open_files(ix, cx),
            _ => {}
        }
    }

    /// Start a shell on `ix` if it is connected and has none running.
    pub fn open_shell(&mut self, ix: usize, cx: &mut Context<Self>) {
        let (cols, rows) = self.term_size;
        let Some(live) = self.live.get_mut(&ix) else {
            return self.ensure_live(ix, cx);
        };
        let Some(conn) = live.conn.clone() else {
            return;
        };
        if live.shell.as_ref().is_some_and(|s| s.ended.is_none()) {
            return;
        }
        live.shell = None;
        cx.spawn(async move |this, cx| {
            let c = conn.clone();
            let shell = match rt()
                .spawn(async move { c.open_shell(cols as u16, rows as u16).await })
                .await
            {
                Ok(Ok(s)) => s,
                _ => return,
            };
            let mut output = shell.output;
            let input = shell.input;
            let _ = this.update(cx, |this, cx| {
                if let Some(l) = this.live.get_mut(&ix) {
                    l.log("Opened a shell");
                    l.shell = Some(ShellIo {
                        input: input.clone(),
                        model: TermModel::new(cols, rows),
                        ended: None,
                    });
                }
                cx.notify();
            });
            while let Some(ev) = output.recv().await {
                // Coalesce whatever else is already waiting into one repaint.
                let mut batch = vec![ev];
                while let Ok(more) = output.try_recv() {
                    batch.push(more);
                }
                let alive = this
                    .update(cx, |this, cx| {
                        let Some(sh) = this.live.get_mut(&ix).and_then(|l| l.shell.as_mut()) else {
                            return false;
                        };
                        for ev in batch {
                            match ev {
                                ShellEvent::Data(d) => {
                                    let reply = sh.model.feed(&d);
                                    if !reply.is_empty() {
                                        let _ = sh.input.send(ShellInput::Bytes(reply));
                                    }
                                }
                                ShellEvent::Exit(code) => sh.ended = Some(code),
                            }
                        }
                        cx.notify();
                        true
                    })
                    .unwrap_or(false);
                if !alive {
                    break;
                }
            }
        })
        .detach();
    }

    pub fn open_files(&mut self, ix: usize, cx: &mut Context<Self>) {
        let Some(live) = self.live.get_mut(&ix) else {
            return self.ensure_live(ix, cx);
        };
        let Some(conn) = live.conn.clone() else {
            return;
        };
        if live.files.is_some() {
            return;
        }
        live.files_err = None;
        cx.spawn(async move |this, cx| {
            let res = rt()
                .spawn(async move {
                    // A server without the sftp subsystem never answers; don't wait forever.
                    tokio::time::timeout(std::time::Duration::from_secs(15), async {
                        let f = conn.files().await?;
                        let home = f.home().await?;
                        let list = f.list(&home).await?;
                        Ok::<_, rackline_ssh::SshError>((f, home, list))
                    })
                    .await
                    .unwrap_or(Err(rackline_ssh::SshError::Timeout))
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                let Some(l) = this.live.get_mut(&ix) else {
                    return;
                };
                match res {
                    Ok(Ok((f, home, list))) => {
                        l.files = Some(FilesState {
                            files: Arc::new(f),
                            cwd: home,
                            entries: list,
                            selected: None,
                            busy: false,
                            note: None,
                        });
                    }
                    Ok(Err(e)) => l.files_err = Some(e.to_string()),
                    Err(e) => l.files_err = Some(e.to_string()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// List `dir` in the file browser of `ix`.
    pub fn browse(&mut self, ix: usize, dir: String, cx: &mut Context<Self>) {
        let Some(fs) = self.live.get_mut(&ix).and_then(|l| l.files.as_mut()) else {
            return;
        };
        fs.busy = true;
        let files = fs.files.clone();
        cx.spawn(async move |this, cx| {
            let d = dir.clone();
            let res = rt().spawn(async move { files.list(&d).await }).await;
            let _ = this.update(cx, |this, cx| {
                let Some(fs) = this.live.get_mut(&ix).and_then(|l| l.files.as_mut()) else {
                    return;
                };
                fs.busy = false;
                match res {
                    Ok(Ok(list)) => {
                        fs.cwd = dir;
                        fs.entries = list;
                        fs.selected = None;
                        fs.note = None;
                    }
                    Ok(Err(e)) => fs.note = Some((false, e.to_string())),
                    Err(e) => fs.note = Some((false, e.to_string())),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Download the selected file into the user's Downloads folder.
    pub fn download_selected(&mut self, ix: usize, cx: &mut Context<Self>) {
        let Some(fs) = self.live.get_mut(&ix).and_then(|l| l.files.as_mut()) else {
            return;
        };
        let Some(e) = fs.selected.and_then(|i| fs.entries.get(i)).cloned() else {
            return;
        };
        if e.is_dir {
            return;
        }
        let Some(dir) = downloads_dir() else {
            fs.note = Some((false, "No Downloads folder found".into()));
            return;
        };
        fs.busy = true;
        let files = fs.files.clone();
        let remote = rackline_ssh::sftp::remote_join(&fs.cwd, &e.name);
        cx.spawn(async move |this, cx| {
            let name = e.name.clone();
            let res = rt()
                .spawn(async move { files.download(&remote, &dir, &name).await })
                .await;
            let _ = this.update(cx, |this, cx| {
                if let (Some(l), Ok(Ok(p))) = (this.live.get_mut(&ix), &res) {
                    let name = p.file_name().map(|n| n.to_string_lossy().to_string());
                    l.log(format!("Downloaded {}", name.unwrap_or_default()));
                }
                let Some(fs) = this.live.get_mut(&ix).and_then(|l| l.files.as_mut()) else {
                    return;
                };
                fs.busy = false;
                fs.note = Some(match res {
                    Ok(Ok(p)) => (true, format!("Saved to {} (owner-only)", p.display())),
                    Ok(Err(e)) => (false, e.to_string()),
                    Err(e) => (false, e.to_string()),
                });
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Ask for local files and upload them into the current folder. Existing
    /// files are never overwritten.
    pub fn upload_into_cwd(&mut self, ix: usize, cx: &mut Context<Self>) {
        let Some(fs) = self.live.get(&ix).and_then(|l| l.files.as_ref()) else {
            return;
        };
        let files = fs.files.clone();
        let cwd = fs.cwd.clone();
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Upload".into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = picked.await else {
                return;
            };
            let _ = this.update(cx, |this, cx| {
                if let Some(fs) = this.live.get_mut(&ix).and_then(|l| l.files.as_mut()) {
                    fs.busy = true;
                }
                cx.notify();
            });
            let n = paths.len();
            let dir = cwd.clone();
            let res = rt()
                .spawn(async move {
                    let mut done = 0;
                    for p in paths {
                        files.upload(&p, &dir, false).await?;
                        done += 1;
                    }
                    Ok::<_, rackline_ssh::SshError>(done)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if let (Some(l), Ok(Ok(k))) = (this.live.get_mut(&ix), &res) {
                    l.log(format!(
                        "Uploaded {k} file{} to {cwd}",
                        if *k == 1 { "" } else { "s" }
                    ));
                }
                if let Some(fs) = this.live.get_mut(&ix).and_then(|l| l.files.as_mut()) {
                    fs.busy = false;
                    fs.note = Some(match res {
                        Ok(Ok(k)) => (true, format!("Uploaded {k} of {n} to {cwd}")),
                        Ok(Err(e)) => (false, e.to_string()),
                        Err(e) => (false, e.to_string()),
                    });
                }
                this.browse(ix, cwd, cx);
            });
        })
        .detach();
    }
}

fn downloads_dir() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    let home = std::path::PathBuf::from(home);
    let d = home.join("Downloads");
    if d.is_dir() {
        Some(d)
    } else {
        Some(home)
    }
}
