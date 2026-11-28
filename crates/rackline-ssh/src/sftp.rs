//! File browsing and transfer over SFTP.
//!
//! Names come from the server, so they are treated as untrusted: a name that
//! could escape the folder it is saved into (`..`, `/`, `\`, NUL) is refused.

use std::path::{Path, PathBuf};

use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::client::{Connection, SshError};

/// One entry in a remote folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub is_link: bool,
    pub size: u64,
    /// Permission bits (`0o644` style), if the server sent them.
    pub mode: Option<u32>,
    /// Seconds since the epoch.
    pub mtime: Option<u32>,
}

impl Entry {
    /// `rw-r--r--` style string for the UI.
    pub fn mode_string(&self) -> String {
        let Some(m) = self.mode else {
            return "?????????".into();
        };
        let bit = |b: u32, c: char| if m & b != 0 { c } else { '-' };
        [
            bit(0o400, 'r'),
            bit(0o200, 'w'),
            bit(0o100, 'x'),
            bit(0o040, 'r'),
            bit(0o020, 'w'),
            bit(0o010, 'x'),
            bit(0o004, 'r'),
            bit(0o002, 'w'),
            bit(0o001, 'x'),
        ]
        .iter()
        .collect()
    }

    /// Readable by anyone on the server: worth flagging for secrets like `.env`.
    pub fn world_readable(&self) -> bool {
        self.mode.is_some_and(|m| m & 0o004 != 0)
    }
}

/// Is a name from the server safe to use as a single local file name?
pub fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
        && !(name.len() >= 2 && name.as_bytes()[1] == b':') // `C:` on Windows
}

/// Join a remote folder and a child name with `/`.
pub fn remote_join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Parent of a remote path (`/` stays `/`).
pub fn remote_parent(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => trimmed[..i].into(),
    }
}

/// The permission bits an upload gets: the local mode minus group and other
/// write, so an upload never makes a file more writable than it was.
pub fn upload_mode(local_mode: Option<u32>) -> u32 {
    local_mode.map_or(0o600, |m| m & 0o755)
}

pub struct Files {
    sftp: SftpSession,
}

fn sftp_err(e: impl std::fmt::Display) -> SshError {
    SshError::Sftp(e.to_string())
}

impl Connection {
    /// Start an SFTP session on this connection.
    pub async fn files(&self) -> Result<Files, SshError> {
        let ch = self.handle.channel_open_session().await?;
        ch.request_subsystem(true, "sftp").await?;
        let sftp = SftpSession::new(ch.into_stream()).await.map_err(sftp_err)?;
        Ok(Files { sftp })
    }
}

impl Files {
    /// The login folder.
    pub async fn home(&self) -> Result<String, SshError> {
        Ok(self
            .sftp
            .canonicalize(".")
            .await
            .map_err(sftp_err)?
            .to_string())
    }

    /// List a folder: folders first, then files, each by name. Unsafe names are
    /// left out.
    pub async fn list(&self, dir: &str) -> Result<Vec<Entry>, SshError> {
        let mut out: Vec<Entry> = self
            .sftp
            .read_dir(dir)
            .await
            .map_err(sftp_err)?
            .filter_map(|e| {
                let name = e.file_name().to_string();
                if !safe_name(&name) {
                    return None;
                }
                let md = e.metadata();
                let ft = e.file_type();
                Some(Entry {
                    name,
                    is_dir: ft.is_dir(),
                    is_link: ft.is_symlink(),
                    size: md.size.unwrap_or(0),
                    mode: md.permissions.map(|p| p & 0o7777),
                    mtime: md.mtime,
                })
            })
            .collect();
        out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(out)
    }

    /// Download `remote` into the local folder `into`, as `name`. The file is
    /// written to a temp name, created owner-only, then renamed into place.
    pub async fn download(
        &self,
        remote: &str,
        into: &Path,
        name: &str,
    ) -> Result<PathBuf, SshError> {
        if !safe_name(name) {
            return Err(SshError::Refused(format!("unsafe file name {name:?}")));
        }
        let dest = into.join(name);
        let tmp = into.join(format!(".{name}.rackline-part"));
        let mut src = self.sftp.open(remote).await.map_err(sftp_err)?;
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut dst = opts.open(&tmp).await?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = src.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).await?;
        }
        dst.sync_all().await?;
        drop(dst);
        tokio::fs::rename(&tmp, &dest).await?;
        Ok(dest)
    }

    /// Upload a local file into the remote folder `dir`. Refuses to overwrite
    /// an existing file unless `replace` is set.
    pub async fn upload(&self, local: &Path, dir: &str, replace: bool) -> Result<String, SshError> {
        let name = local
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| safe_name(n))
            .ok_or_else(|| SshError::Refused("unsafe local file name".into()))?;
        let remote = remote_join(dir, name);
        if !replace
            && self
                .sftp
                .try_exists(remote.as_str())
                .await
                .map_err(sftp_err)?
        {
            return Err(SshError::Refused(format!("{remote} already exists")));
        }
        #[cfg(unix)]
        let local_mode = {
            use std::os::unix::fs::PermissionsExt as _;
            Some(tokio::fs::metadata(local).await?.permissions().mode())
        };
        #[cfg(not(unix))]
        let local_mode = None;
        let mut attrs = FileAttributes::empty();
        attrs.permissions = Some(upload_mode(local_mode));
        let mut dst = self
            .sftp
            .open_with_flags_and_attributes(
                remote.as_str(),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                attrs,
            )
            .await
            .map_err(sftp_err)?;
        let mut src = tokio::fs::File::open(local).await?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = src.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).await?;
        }
        dst.shutdown().await?;
        Ok(remote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_names_are_refused() {
        for bad in ["", ".", "..", "../etc", "a/b", "a\\b", "x\0y", "C:evil"] {
            assert!(!safe_name(bad), "{bad:?} should be refused");
        }
        for ok in [".env", "compose.yml", "nginx", "a b", "...", "ünï"] {
            assert!(safe_name(ok), "{ok:?} should be allowed");
        }
    }

    #[test]
    fn remote_paths() {
        assert_eq!(remote_join("/srv/api", ".env"), "/srv/api/.env");
        assert_eq!(remote_join("/", "etc"), "/etc");
        assert_eq!(remote_parent("/srv/api/"), "/srv");
        assert_eq!(remote_parent("/srv"), "/");
        assert_eq!(remote_parent("/"), "/");
    }

    #[test]
    fn uploads_never_gain_write_bits() {
        assert_eq!(upload_mode(Some(0o100666)), 0o644);
        assert_eq!(upload_mode(Some(0o777)), 0o755);
        assert_eq!(upload_mode(Some(0o600)), 0o600);
        assert_eq!(upload_mode(None), 0o600);
    }

    #[test]
    fn mode_strings() {
        let e = Entry {
            name: ".env".into(),
            is_dir: false,
            is_link: false,
            size: 1,
            mode: Some(0o640),
            mtime: None,
        };
        assert_eq!(e.mode_string(), "rw-r-----");
        assert!(!e.world_readable());
    }
}
