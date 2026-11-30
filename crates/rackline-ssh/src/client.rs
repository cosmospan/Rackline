use std::sync::{Arc, Mutex};
use std::time::Duration;

use rackline_core::{Facts, Server};
use rackline_import::KnownHost;
use russh::client::{self, Handle};
use russh::keys::{self, HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::ChannelMsg;

use crate::probe::{parse_probe, PROBE};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostKeyError {
    #[error(
        "{host} is not in known_hosts. Verify its fingerprint {fingerprint} before trusting it."
    )]
    Unknown {
        host: String,
        fingerprint: String,
        /// The presented key as `type base64`, so it can be pinned once verified.
        key: String,
    },
    #[error("The host key of {host} changed since you trusted it. Rackline will not connect until you compare the two.")]
    Changed {
        host: String,
        fingerprint: String,
        /// Fingerprint of the key that was trusted before.
        trusted: String,
        key: String,
    },
    #[error("the host key for {host} is revoked in known_hosts")]
    Revoked { host: String },
}

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error(transparent)]
    HostKey(#[from] HostKeyError),
    #[error("{0}")]
    Auth(AuthFailure),
    #[error("ssh: {0}")]
    Ssh(#[from] russh::Error),
    #[error("key: {0}")]
    Key(#[from] keys::Error),
    #[error("timed out")]
    Timeout,
    #[error("sftp: {0}")]
    Sftp(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Refused(String),
}

/// Kept for milestone-1 callers.
pub type ProbeError = SshError;

/// Strict host key policy: the key must already be in `known_hosts`.
pub(crate) struct Strict {
    host: String,
    port: u16,
    known: Vec<KnownHost>,
    /// Why the key was refused, shared so the caller can explain it.
    verdict: Arc<Mutex<Option<HostKeyError>>>,
}

impl Strict {
    fn check(&self, key: &PublicKey) -> Result<(), HostKeyError> {
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let ours = key.to_openssh().unwrap_or_default();
        let mut ours = ours.split_whitespace();
        let (ty, b64) = (
            ours.next().unwrap_or_default(),
            ours.next().unwrap_or_default(),
        );
        let name = known_name(&self.host, self.port);
        let mut same_host_other_key: Option<String> = None;
        for k in &self.known {
            if !k.hosts.iter().any(|h| host_matches(h, &name)) {
                continue;
            }
            if k.key_type == ty && k.key_b64 == b64 {
                if k.revoked {
                    return Err(HostKeyError::Revoked {
                        host: self.host.clone(),
                    });
                }
                return Ok(());
            }
            if k.key_type == ty && same_host_other_key.is_none() {
                same_host_other_key = Some(
                    keys::parse_public_key_base64(&k.key_b64)
                        .map(|p| p.fingerprint(HashAlg::Sha256).to_string())
                        .unwrap_or_else(|_| "unreadable".into()),
                );
            }
        }
        let key = format!("{ty} {b64}");
        match same_host_other_key {
            Some(trusted) => Err(HostKeyError::Changed {
                host: self.host.clone(),
                fingerprint,
                trusted,
                key,
            }),
            None => Err(HostKeyError::Unknown {
                host: self.host.clone(),
                fingerprint,
                key,
            }),
        }
    }
}

impl client::Handler for Strict {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            // Host certificates need a CA in known_hosts; not supported yet, so refuse.
            return Ok(false);
        };
        match self.check(key) {
            Ok(()) => Ok(true),
            Err(e) => {
                *self.verdict.lock().expect("verdict lock") = Some(e);
                Ok(false)
            }
        }
    }
}

/// How OpenSSH names a host in known_hosts: port 22 bare, others `[host]:port`.
pub fn known_name(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    }
}

/// The known_hosts key type an algorithm proves, e.g. `rsa-sha2-512` → `ssh-rsa`.
fn key_type(a: &keys::Algorithm) -> &'static str {
    use keys::{Algorithm, EcdsaCurve};
    match a {
        Algorithm::Ed25519 => "ssh-ed25519",
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        } => "ecdsa-sha2-nistp256",
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        } => "ecdsa-sha2-nistp384",
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        } => "ecdsa-sha2-nistp521",
        Algorithm::Rsa { .. } => "ssh-rsa",
        _ => "",
    }
}

/// Host key algorithms in russh's order, but with the types already in
/// known_hosts for this host first. OpenSSH does the same, so a server with
/// several keys proves itself with the one you trusted instead of being
/// reported as unknown or changed.
fn host_key_order(known: &[KnownHost], name: &str) -> Vec<keys::Algorithm> {
    let types: Vec<&str> = known
        .iter()
        .filter(|k| !k.revoked && k.hosts.iter().any(|h| host_matches(h, name)))
        .map(|k| k.key_type.as_str())
        .collect();
    let mut order = client::Config::default().preferred.key.to_vec();
    order.sort_by_key(|a| !types.contains(&key_type(a)));
    order
}

/// Does a known_hosts host entry name `name`? Handles hashed `|1|salt|hash`
/// entries (the default on Debian and Ubuntu) as well as plain names.
fn host_matches(entry: &str, name: &str) -> bool {
    use base64::Engine as _;
    use hmac::Mac as _;
    let Some(rest) = entry.strip_prefix("|1|") else {
        return entry == name;
    };
    let Some((salt, hash)) = rest.split_once('|') else {
        return false;
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    let (Ok(salt), Ok(hash)) = (b64.decode(salt), b64.decode(hash)) else {
        return false;
    };
    let Ok(mut mac) = hmac::Hmac::<sha1::Sha1>::new_from_slice(&salt) else {
        return false;
    };
    mac.update(name.as_bytes());
    mac.verify_slice(&hash).is_ok()
}

/// What you typed when Rackline asked how to sign in. Lives only in memory
/// for this connection attempt; nothing here is saved.
#[derive(Clone, Default)]
pub struct Creds {
    /// A private key file to use instead of, or before, the defaults.
    pub key: Option<String>,
    pub passphrase: Option<zeroize::Zeroizing<String>>,
    pub password: Option<zeroize::Zeroizing<String>>,
}

/// Why signing in failed, with what was tried, so the app can ask the
/// right next question instead of showing a bare error.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthFailure {
    pub user: String,
    /// Plain lines: "ssh-agent: 2 keys, none accepted", "~/.ssh/id_rsa: not accepted".
    pub tried: Vec<String>,
    /// Key files that need a passphrase before they can be tried.
    pub locked: Vec<String>,
    /// The server accepts passwords for this user.
    pub password_allowed: bool,
    /// The passphrase or password you typed was wrong.
    pub typed_wrong: Option<String>,
    /// The server hung up during sign-in, usually after too many keys.
    pub closed_early: bool,
}

/// russh reports a server that closed the connection as a failed send.
fn hung_up(e: &russh::Error) -> bool {
    matches!(
        e,
        russh::Error::SendError | russh::Error::Disconnect | russh::Error::HUP
    ) || e.to_string().to_lowercase().contains("send error")
}

impl std::fmt::Display for AuthFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "could not sign in as {}", self.user)?;
        if let Some(w) = &self.typed_wrong {
            write!(f, ": {w}")?;
        } else if self.closed_early {
            write!(f, ": the server hung up after too many keys")?;
        } else if !self.locked.is_empty() {
            write!(f, ": {} needs its passphrase", self.locked.join(", "))?;
        }
        Ok(())
    }
}

fn note_methods(r: &client::AuthResult, fail: &mut AuthFailure) {
    if let client::AuthResult::Failure {
        remaining_methods, ..
    } = r
    {
        fail.password_allowed = remaining_methods
            .iter()
            .any(|m| matches!(m, russh::MethodKind::Password));
    }
}

/// Try one private key file. `Ok(true)` signed in, `Ok(false)` refused.
async fn try_key_file(
    session: &mut Handle<Strict>,
    server: &Server,
    path: &str,
    passphrase: Option<&str>,
    fail: &mut AuthFailure,
) -> Result<bool, SshError> {
    let full = expand_home(path);
    if !std::path::Path::new(&full).is_file() {
        return Ok(false);
    }
    let key = match keys::load_secret_key(&full, passphrase) {
        Ok(k) => k,
        Err(keys::Error::KeyIsEncrypted) => {
            fail.locked.push(path.to_string());
            return Ok(false);
        }
        Err(_) if passphrase.is_some() => {
            fail.typed_wrong = Some(format!("that passphrase does not unlock {path}"));
            return Ok(false);
        }
        Err(e) => {
            fail.tried.push(format!("{path}: unreadable ({e})"));
            return Ok(false);
        }
    };
    let hash = session.best_supported_rsa_hash().await?.flatten();
    let r = session
        .authenticate_publickey(
            &server.user,
            PrivateKeyWithHashAlg::new(Arc::new(key), hash),
        )
        .await?;
    if r.success() {
        return Ok(true);
    }
    note_methods(&r, fail);
    fail.tried
        .push(format!("{path}: not accepted by the server"));
    Ok(false)
}

async fn authenticate(
    session: &mut Handle<Strict>,
    server: &Server,
    creds: &Creds,
) -> Result<(), SshError> {
    let mut fail = AuthFailure {
        user: server.user.clone(),
        ..Default::default()
    };
    // 0. What you just typed, first.
    if let Some(pw) = &creds.password {
        let r = session
            .authenticate_password(&server.user, pw.as_str())
            .await?;
        if r.success() {
            return Ok(());
        }
        note_methods(&r, &mut fail);
        fail.typed_wrong = Some("the server did not accept that password".into());
        return Err(SshError::Auth(fail));
    }
    if let Some(path) = &creds.key {
        match try_key_file(
            session,
            server,
            path,
            creds.passphrase.as_deref().map(|s| s.as_str()),
            &mut fail,
        )
        .await
        {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(SshError::Ssh(e)) if hung_up(&e) => {
                fail.closed_early = true;
                return Err(SshError::Auth(fail));
            }
            Err(e) => return Err(e),
        }
        if fail.typed_wrong.is_some() || fail.locked.contains(path) {
            return Err(SshError::Auth(fail));
        }
    }
    // Key files in the order OpenSSH uses: IdentityFile, else the defaults.
    let files: Vec<String> = match &server.identity_file {
        Some(p) => vec![p.clone()],
        None => ["id_ed25519", "id_ecdsa", "id_rsa"]
            .iter()
            .map(|n| format!("~/.ssh/{n}"))
            .collect(),
    };
    // Their public halves, read from the .pub files (no passphrase needed).
    #[cfg_attr(not(unix), allow(unused_variables))]
    let wanted: Vec<PublicKey> = creds
        .key
        .iter()
        .chain(files.iter())
        .filter_map(|p| std::fs::read_to_string(format!("{}.pub", expand_home(p))).ok())
        .filter_map(|t| {
            let b64 = t.split_whitespace().nth(1)?.to_string();
            keys::parse_public_key_base64(&b64).ok()
        })
        .collect();
    // A server allows only a few keys per login (MaxAuthTries, 6 by default)
    // and then hangs up. Keep one try spare and stop before that.
    let mut budget = 5usize;

    // The order OpenSSH effectively ends up with, and the one that survives a
    // crowded agent: (1) agent keys that match your key files, (2) the key
    // files themselves, (3) any other agent keys while tries remain.
    #[cfg(unix)]
    let mut agent = {
        let sock = std::env::var("SSH_AUTH_SOCK").unwrap_or_default();
        if sock.is_empty() {
            None
        } else {
            keys::agent::client::AgentClient::connect_env().await.ok()
        }
    };
    #[cfg(unix)]
    let (matched, others): (Vec<PublicKey>, Vec<PublicKey>) = match agent.as_mut() {
        Some(a) => a
            .request_identities()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|id| match id {
                keys::agent::AgentIdentity::PublicKey { key, .. } => Some(key),
                _ => None,
            })
            .partition(|k| wanted.iter().any(|w| w.key_data() == k.key_data())),
        None => (vec![], vec![]),
    };
    #[cfg(not(unix))]
    let (matched, others): (Vec<PublicKey>, Vec<PublicKey>) = (vec![], vec![]);
    #[cfg_attr(not(unix), allow(unused_variables))]
    let agent_total = matched.len() + others.len();
    #[cfg_attr(not(unix), allow(unused_variables, unused_mut))]
    let mut agent_offered = 0usize;

    macro_rules! give_up {
        ($closed:expr) => {{
            fail.closed_early = $closed;
            #[cfg(unix)]
            fail.tried.insert(
                0,
                match (agent.is_some(), agent_total, agent_offered) {
                    (false, ..) => "ssh-agent: not running".into(),
                    (true, 0, _) => {
                        "ssh-agent: running, but holds no keys (ssh-add adds one)".into()
                    }
                    (true, n, o) if o < n => {
                        format!("ssh-agent: offered {o} of its {n} keys, none accepted")
                    }
                    (true, n, _) => format!("ssh-agent: {n} key(s), none accepted"),
                },
            );
            if fail.tried.is_empty() && fail.locked.is_empty() {
                fail.tried
                    .push("no keys found in ssh-agent or ~/.ssh".into());
            }
            return Err(SshError::Auth(fail));
        }};
    }

    macro_rules! via_agent {
        ($keys:expr) => {
            #[cfg(unix)]
            if let Some(ag) = agent.as_mut() {
                for key in $keys {
                    if budget <= 1 {
                        break;
                    }
                    budget -= 1;
                    agent_offered += 1;
                    let hash = match session.best_supported_rsa_hash().await {
                        Ok(h) => h.flatten(),
                        Err(e) if hung_up(&e) => give_up!(true),
                        Err(e) => return Err(e.into()),
                    };
                    match session
                        .authenticate_publickey_with(&server.user, key, hash, ag)
                        .await
                    {
                        Ok(r) if r.success() => return Ok(()),
                        Ok(r) => note_methods(&r, &mut fail),
                        Err(e) => {
                            let m = e.to_string().to_lowercase();
                            if m.contains("send")
                                || m.contains("disconnect")
                                || m.contains("closed")
                            {
                                give_up!(true);
                            }
                        }
                    }
                }
            }
        };
    }

    // 1. Agent keys that match the key files (or the key you picked).
    via_agent!(matched);
    // 2. The key files themselves; locked ones are listed so the app can ask.
    if creds.key.is_none() {
        for path in &files {
            if budget == 0 {
                break;
            }
            match try_key_file(session, server, path, None, &mut fail).await {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    if fail
                        .tried
                        .last()
                        .is_some_and(|t| t.ends_with("not accepted by the server"))
                    {
                        budget = budget.saturating_sub(1);
                    }
                }
                Err(SshError::Ssh(e)) if hung_up(&e) => give_up!(true),
                Err(e) => return Err(e),
            }
        }
        // 3. Whatever else the agent holds, while tries remain.
        via_agent!(others);
    }
    give_up!(false)
}

fn expand_home(p: &str) -> String {
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"));
    match (p.strip_prefix("~/"), home) {
        (Some(rest), Ok(home)) => format!("{home}/{rest}"),
        _ => p.to_string(),
    }
}

/// What a command printed and how it exited.
#[derive(Debug, Clone, Default)]
pub struct Exec {
    pub stdout: String,
    pub stderr: String,
    pub status: Option<u32>,
}

impl Exec {
    pub fn ok(&self) -> bool {
        self.status == Some(0)
    }
}

/// An authenticated SSH connection whose host key passed the strict check.
/// Shells, SFTP and stats all open their own channel on it.
pub struct Connection {
    pub(crate) handle: Handle<Strict>,
    pub(crate) server: Server,
}

/// Connect, verify the host key strictly against `known_hosts`, authenticate.
pub async fn connect(server: &Server, known_hosts: Vec<KnownHost>) -> Result<Connection, SshError> {
    connect_with(server, known_hosts, &Creds::default()).await
}

/// [`connect`], trying what you typed (a key, its passphrase, a password) first.
pub async fn connect_with(
    server: &Server,
    known_hosts: Vec<KnownHost>,
    creds: &Creds,
) -> Result<Connection, SshError> {
    let mut preferred = client::Config::default().preferred;
    preferred.key = host_key_order(&known_hosts, &known_name(&server.host, server.port)).into();
    let config = Arc::new(client::Config {
        // Interactive sessions sit idle; keepalives detect a dead link instead.
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
        preferred,
        ..Default::default()
    });
    let verdict = Arc::new(Mutex::new(None));
    let handler = Strict {
        host: server.host.clone(),
        port: server.port,
        known: known_hosts,
        verdict: verdict.clone(),
    };
    let addr = (server.host.as_str(), server.port);

    let connect = client::connect(config, addr, handler);
    let mut handle = match tokio::time::timeout(Duration::from_secs(15), connect).await {
        Err(_) => return Err(SshError::Timeout),
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            // Prefer the plain-language host key verdict over russh's generic error.
            if let Some(v) = verdict.lock().expect("verdict lock").take() {
                return Err(v.into());
            }
            return Err(e.into());
        }
    };
    authenticate(&mut handle, server, creds).await?;
    Ok(Connection {
        handle,
        server: server.clone(),
    })
}

impl Connection {
    pub fn server(&self) -> &Server {
        &self.server
    }

    /// Run a command and collect its stdout. Only used with Rackline's own
    /// read-only scripts.
    pub(crate) async fn run(&self, script: &str) -> Result<String, SshError> {
        let mut ch = self.handle.channel_open_session().await?;
        ch.exec(true, script).await?;
        let mut out = Vec::new();
        let read = async {
            while let Some(msg) = ch.wait().await {
                if let ChannelMsg::Data { data } = msg {
                    out.extend_from_slice(&data);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(30), read)
            .await
            .map_err(|_| SshError::Timeout)?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Run a command that may change the server, and report how it went.
    /// Callers show the exact command to the user before calling this.
    pub async fn exec(&self, command: &str, timeout: Duration) -> Result<Exec, SshError> {
        let mut ch = self.handle.channel_open_session().await?;
        ch.exec(true, command).await?;
        let mut out = Exec::default();
        let read = async {
            while let Some(msg) = ch.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        out.stdout.push_str(&String::from_utf8_lossy(&data))
                    }
                    ChannelMsg::ExtendedData { data, .. } => {
                        out.stderr.push_str(&String::from_utf8_lossy(&data))
                    }
                    ChannelMsg::ExitStatus { exit_status } => out.status = Some(exit_status),
                    _ => {}
                }
            }
        };
        tokio::time::timeout(timeout, read)
            .await
            .map_err(|_| SshError::Timeout)?;
        Ok(out)
    }

    /// Run one of Rackline's read-only scripts and return stdout.
    pub async fn read(&self, script: &str) -> Result<String, SshError> {
        self.run(script).await
    }

    /// The read-only security probe.
    pub async fn probe(&self) -> Result<Facts, SshError> {
        Ok(parse_probe(&self.run(PROBE).await?))
    }

    /// Forward a port on this computer to `host:port` as seen from the
    /// server (`ssh -L`). Listens on 127.0.0.1 only, never on the network.
    /// `local` 0 picks a free port. Returns the port and the listener task;
    /// abort the task to close the tunnel.
    pub async fn forward_local(
        self: &Arc<Self>,
        local: u16,
        host: String,
        port: u16,
    ) -> Result<(u16, tokio::task::JoinHandle<()>), SshError> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", local)).await?;
        let bound = listener.local_addr()?.port();
        let me = self.clone();
        let task = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                let Ok((mut tcp, peer)) = listener.accept().await else {
                    break;
                };
                let me = me.clone();
                let host = host.clone();
                conns.spawn(async move {
                    let Ok(ch) = me
                        .handle
                        .channel_open_direct_tcpip(
                            host,
                            port as u32,
                            "127.0.0.1",
                            peer.port() as u32,
                        )
                        .await
                    else {
                        return;
                    };
                    let mut stream = ch.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
                });
                while conns.try_join_next().is_some() {}
            }
        });
        Ok((bound, task))
    }

    pub async fn close(&self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
    }
}

/// Connect, verify the host key strictly, run the read-only probe, disconnect.
pub async fn probe_server(server: &Server, known_hosts: Vec<KnownHost>) -> Result<Facts, SshError> {
    let conn = connect(server, known_hosts).await?;
    let facts = conn.probe().await;
    conn.close().await;
    facts
}

#[cfg(test)]
mod tests {
    use super::*;
    use rackline_import::parse_known_hosts;

    fn key(seed: u8) -> PublicKey {
        let sk = keys::PrivateKey::from(keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[seed; 32],
        ));
        sk.public_key().clone()
    }

    fn line(host: &str, k: &PublicKey) -> String {
        format!("{host} {}", k.to_openssh().unwrap())
    }

    fn strict(host: &str, kh: &str) -> Strict {
        strict_port(host, 22, kh)
    }

    fn strict_port(host: &str, port: u16, kh: &str) -> Strict {
        Strict {
            host: host.into(),
            port,
            known: parse_known_hosts(kh),
            verdict: Default::default(),
        }
    }

    #[test]
    fn known_key_passes() {
        let k = key(1);
        assert_eq!(
            strict("10.0.0.5", &line("10.0.0.5,db", &k)).check(&k),
            Ok(())
        );
    }

    #[test]
    fn unknown_host_is_refused_with_fingerprint() {
        let err = strict("10.0.0.9", &line("10.0.0.5", &key(1)))
            .check(&key(2))
            .unwrap_err();
        assert!(
            matches!(&err, HostKeyError::Unknown { fingerprint, .. } if fingerprint.starts_with("SHA256:"))
        );
    }

    #[test]
    fn changed_key_is_refused_loudly() {
        let err = strict("10.0.0.5", &line("10.0.0.5", &key(1)))
            .check(&key(2))
            .unwrap_err();
        assert!(matches!(err, HostKeyError::Changed { .. }));
    }

    #[test]
    fn hashed_known_hosts_entries_match() {
        use base64::Engine as _;
        use hmac::Mac as _;
        let k = key(5);
        let salt = [7u8; 20];
        let mut mac = hmac::Hmac::<sha1::Sha1>::new_from_slice(&salt).unwrap();
        mac.update(b"203.0.113.42");
        let b64 = base64::engine::general_purpose::STANDARD;
        let field = format!(
            "|1|{}|{}",
            b64.encode(salt),
            b64.encode(mac.finalize().into_bytes())
        );
        let kh = line(&field, &k);
        assert_eq!(strict("203.0.113.42", &kh).check(&k), Ok(()));
        assert!(strict("203.0.113.43", &kh).check(&k).is_err());
    }

    #[test]
    fn revoked_key_is_refused() {
        let k = key(3);
        let kh = format!("@revoked {}", line("10.0.0.5", &k));
        assert!(matches!(
            strict("10.0.0.5", &kh).check(&k),
            Err(HostKeyError::Revoked { .. })
        ));
    }

    #[test]
    fn non_standard_port_entries_match_only_their_port() {
        let k = key(4);
        let kh = line("[10.0.0.5]:2222", &k);
        assert_eq!(strict_port("10.0.0.5", 2222, &kh).check(&k), Ok(()));
        // The same key recorded for port 2222 must not vouch for port 22 or 2200.
        assert!(strict("10.0.0.5", &kh).check(&k).is_err());
        assert!(strict_port("10.0.0.5", 2200, &kh).check(&k).is_err());
    }

    #[test]
    fn known_key_types_are_asked_for_first() {
        // Trusted only as RSA: ask the server for its RSA key before ed25519,
        // so it is checked against the key you have instead of called unknown.
        let kh = "10.0.0.5 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC0\n\
                  10.0.0.9 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY=";
        let known = parse_known_hosts(kh);
        let order = host_key_order(&known, "10.0.0.5");
        assert_eq!(key_type(&order[0]), "ssh-rsa");
        assert_eq!(order.len(), client::Config::default().preferred.key.len());
        // Another host's entries change nothing.
        assert_eq!(
            key_type(&host_key_order(&known, "10.0.0.7")[0]),
            "ssh-ed25519"
        );
        let order = host_key_order(&known, "10.0.0.9");
        assert_eq!(key_type(&order[0]), "ecdsa-sha2-nistp256");
    }
}
