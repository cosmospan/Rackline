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
    #[error("the host key for {host} CHANGED (now {fingerprint}). This can be an attack. Rackline will not connect.")]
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
    #[error("could not authenticate as {0}. Load your key into ssh-agent or set IdentityFile.")]
    Auth(String),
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
        // OpenSSH writes port-22 hosts bare and other ports as `[host]:port`.
        let name = if self.port == 22 {
            self.host.clone()
        } else {
            format!("[{}]:{}", self.host, self.port)
        };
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

async fn authenticate(session: &mut Handle<Strict>, server: &Server) -> Result<(), SshError> {
    // 1. ssh-agent (covers YubiKey / FIDO keys and 1Password-style agents).
    #[cfg(unix)]
    if let Ok(mut agent) = keys::agent::client::AgentClient::connect_env().await {
        if let Ok(ids) = agent.request_identities().await {
            for id in ids {
                let keys::agent::AgentIdentity::PublicKey { key, .. } = id else {
                    continue;
                };
                let hash = session.best_supported_rsa_hash().await?.flatten();
                if let Ok(r) = session
                    .authenticate_publickey_with(&server.user, key, hash, &mut agent)
                    .await
                {
                    if r.success() {
                        return Ok(());
                    }
                }
            }
        }
    }
    // 2. IdentityFile from ssh config (unencrypted keys only; encrypted ones go through the agent).
    if let Some(path) = &server.identity_file {
        let path = expand_home(path);
        let key = keys::load_secret_key(path, None)?;
        let hash = session.best_supported_rsa_hash().await?.flatten();
        let r = session
            .authenticate_publickey(
                &server.user,
                PrivateKeyWithHashAlg::new(Arc::new(key), hash),
            )
            .await?;
        if r.success() {
            return Ok(());
        }
    }
    Err(SshError::Auth(server.user.clone()))
}

fn expand_home(p: &str) -> String {
    match (p.strip_prefix("~/"), std::env::var("HOME")) {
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
    let config = Arc::new(client::Config {
        // Interactive sessions sit idle; keepalives detect a dead link instead.
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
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
    authenticate(&mut handle, server).await?;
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
}
