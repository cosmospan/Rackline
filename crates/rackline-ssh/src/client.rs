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
    Unknown { host: String, fingerprint: String },
    #[error("the host key for {host} CHANGED (now {fingerprint}). This can be an attack. Rackline will not connect.")]
    Changed { host: String, fingerprint: String },
    #[error("the host key for {host} is revoked in known_hosts")]
    Revoked { host: String },
}

#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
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
}

/// Strict host key policy: the key must already be in `known_hosts`.
struct Strict {
    host: String,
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
        let names = [self.host.clone(), format!("[{}]", self.host)];
        let mut same_host_other_key = false;
        for k in &self.known {
            if !k.hosts.iter().any(|h| {
                names
                    .iter()
                    .any(|n| h == n || h.starts_with(&format!("{n}:")))
            }) {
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
            if k.key_type == ty {
                same_host_other_key = true;
            }
        }
        if same_host_other_key {
            Err(HostKeyError::Changed {
                host: self.host.clone(),
                fingerprint,
            })
        } else {
            Err(HostKeyError::Unknown {
                host: self.host.clone(),
                fingerprint,
            })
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

async fn authenticate(session: &mut Handle<Strict>, server: &Server) -> Result<(), ProbeError> {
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
    Err(ProbeError::Auth(server.user.clone()))
}

fn expand_home(p: &str) -> String {
    match (p.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) => format!("{home}/{rest}"),
        _ => p.to_string(),
    }
}

/// Connect, verify the host key strictly, run the read-only probe, disconnect.
pub async fn probe_server(
    server: &Server,
    known_hosts: Vec<KnownHost>,
) -> Result<Facts, ProbeError> {
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(20)),
        ..Default::default()
    });
    let verdict = Arc::new(Mutex::new(None));
    let handler = Strict {
        host: server.host.clone(),
        known: known_hosts,
        verdict: verdict.clone(),
    };
    let addr = (server.host.as_str(), server.port);

    let connect = client::connect(config, addr, handler);
    let mut session = match tokio::time::timeout(Duration::from_secs(15), connect).await {
        Err(_) => return Err(ProbeError::Timeout),
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            // Prefer the plain-language host key verdict over russh's generic error.
            if let Some(v) = verdict.lock().expect("verdict lock").take() {
                return Err(v.into());
            }
            return Err(e.into());
        }
    };
    authenticate(&mut session, server).await?;

    let mut ch = session.channel_open_session().await?;
    ch.exec(true, PROBE).await?;
    let mut out = Vec::new();
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::Data { data } => out.extend_from_slice(&data),
            ChannelMsg::ExitStatus { .. } | ChannelMsg::Eof | ChannelMsg::Close => {}
            _ => {}
        }
    }
    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    Ok(parse_probe(&String::from_utf8_lossy(&out)))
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
        Strict {
            host: host.into(),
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
    fn revoked_key_is_refused() {
        let k = key(3);
        let kh = format!("@revoked {}", line("10.0.0.5", &k));
        assert!(matches!(
            strict("10.0.0.5", &kh).check(&k),
            Err(HostKeyError::Revoked { .. })
        ));
    }

    #[test]
    fn non_standard_port_entries_match() {
        let k = key(4);
        assert_eq!(
            strict("10.0.0.5", &line("[10.0.0.5]:2222", &k)).check(&k),
            Ok(())
        );
    }
}
