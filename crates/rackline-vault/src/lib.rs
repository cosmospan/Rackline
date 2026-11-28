//! Rackline's local vault.
//!
//! Everything secret (server entries, passwords, key passphrases, notes) lives in
//! one file encrypted with XChaCha20-Poly1305. The key is derived from the
//! master password with Argon2id. Nothing leaves the device and nothing is ever
//! written in plain text.
//!
//! File layout (all little-endian):
//!
//! ```text
//! magic "RKLNVLT1" (8) | version u8 | m_cost u32 | t_cost u32 | p_cost u32
//! | salt (16) | nonce (24) | ciphertext+tag
//! ```
//!
//! The whole header is fed in as associated data, so changing any KDF
//! parameter or the salt makes decryption fail instead of silently weakening it.

use std::fs;
use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Serialize};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 8] = b"RKLNVLT1";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 8 + 1 + 4 * 3 + SALT_LEN + NONCE_LEN;

/// Argon2id cost parameters. The defaults follow the OWASP recommendation
/// for interactive logins on desktop hardware (64 MiB, 3 passes, 1 lane).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    /// Small parameters for tests only. Never use for real data.
    pub const fn insecure_for_tests() -> Self {
        Self {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn validate(&self) -> Result<(), VaultError> {
        // Refuse files that try to downgrade the KDF below a sane floor.
        if cfg!(not(test)) && (self.m_cost_kib < 19 * 1024 || self.t_cost < 2) {
            return Err(VaultError::WeakParams);
        }
        if self.p_cost == 0 || self.p_cost > 16 {
            return Err(VaultError::WeakParams);
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("wrong password, or the vault file was changed")]
    Decrypt,
    #[error("this is not a Rackline vault file")]
    BadMagic,
    #[error("vault format version {0} is not supported")]
    UnsupportedVersion(u8),
    #[error("vault file is truncated")]
    Truncated,
    #[error("vault uses key-derivation settings that are too weak")]
    WeakParams,
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("could not read or write the vault: {0}")]
    Io(#[from] std::io::Error),
    #[error("vault contents are malformed: {0}")]
    Serde(#[from] serde_json::Error),
}

/// A 32-byte key that wipes itself from memory when dropped.
struct Key(Zeroizing<[u8; 32]>);

fn derive_key(password: &[u8], salt: &[u8], p: KdfParams) -> Result<Key, VaultError> {
    let params = Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32))
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|e| VaultError::Kdf(e.to_string()))?;
    Ok(Key(out))
}

fn header(p: KdfParams, salt: &[u8; SALT_LEN], nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER_LEN);
    h.extend_from_slice(MAGIC);
    h.push(VERSION);
    h.extend_from_slice(&p.m_cost_kib.to_le_bytes());
    h.extend_from_slice(&p.t_cost.to_le_bytes());
    h.extend_from_slice(&p.p_cost.to_le_bytes());
    h.extend_from_slice(salt);
    h.extend_from_slice(nonce);
    h
}

/// Encrypt raw bytes into a sealed vault blob.
pub fn seal_bytes(password: &[u8], plaintext: &[u8], p: KdfParams) -> Result<Vec<u8>, VaultError> {
    p.validate()?;
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let key = derive_key(password, &salt, p)?;
    let cipher = XChaCha20Poly1305::new(key.0.as_ref().into());
    let aad = header(p, &salt, &nonce);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Decrypt)?;

    let mut out = aad;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a sealed vault blob. The returned buffer wipes itself on drop.
pub fn open_bytes(password: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let (p, salt, nonce) = parse_header(blob)?;
    let key = derive_key(password, &salt, p)?;
    decrypt_with(&key, blob, &nonce)
}

/// Serialize a value to JSON and seal it.
pub fn seal<T: Serialize>(password: &[u8], value: &T, p: KdfParams) -> Result<Vec<u8>, VaultError> {
    let mut json = serde_json::to_vec(value)?;
    let out = seal_bytes(password, &json, p);
    json.zeroize();
    out
}

/// Open a sealed blob and deserialize it.
pub fn open<T: DeserializeOwned>(password: &[u8], blob: &[u8]) -> Result<T, VaultError> {
    let pt = open_bytes(password, blob)?;
    Ok(serde_json::from_slice(&pt)?)
}

/// Write bytes atomically (temp file, fsync, rename) with owner-only
/// permissions on Unix. The parent folder is created if missing.
fn write_atomic(path: &Path, blob: &[u8]) -> Result<(), VaultError> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension("tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(blob)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Write a sealed vault to disk atomically (temp file, fsync, rename) with
/// owner-only permissions on Unix.
pub fn save_file<T: Serialize>(
    path: &Path,
    password: &[u8],
    value: &T,
    p: KdfParams,
) -> Result<(), VaultError> {
    let blob = seal(password, value, p)?;
    write_atomic(path, &blob)
}

/// Read and open a vault file from disk.
pub fn load_file<T: DeserializeOwned>(path: &Path, password: &[u8]) -> Result<T, VaultError> {
    let blob = fs::read(path)?;
    open(password, &blob)
}

/// An unlocked vault. It holds the derived key, never the password, so the
/// app can save changes without asking again. Dropping it wipes the key.
pub struct Session {
    key: Key,
    salt: [u8; SALT_LEN],
    params: KdfParams,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session(..)")
    }
}

impl Session {
    /// Start a new vault: fresh random salt, key derived from `password`.
    pub fn create(password: &[u8], p: KdfParams) -> Result<Self, VaultError> {
        p.validate()?;
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let key = derive_key(password, &salt, p)?;
        Ok(Self {
            key,
            salt,
            params: p,
        })
    }

    /// Open a sealed blob and keep the key for later saves.
    pub fn open<T: DeserializeOwned>(
        password: &[u8],
        blob: &[u8],
    ) -> Result<(Self, T), VaultError> {
        let (p, salt, nonce) = parse_header(blob)?;
        let key = derive_key(password, &salt, p)?;
        let pt = decrypt_with(&key, blob, &nonce)?;
        let value = serde_json::from_slice(&pt)?;
        Ok((
            Self {
                key,
                salt,
                params: p,
            },
            value,
        ))
    }

    /// Open a vault file from disk.
    pub fn open_file<T: DeserializeOwned>(
        path: &Path,
        password: &[u8],
    ) -> Result<(Self, T), VaultError> {
        let blob = fs::read(path)?;
        Self::open(password, &blob)
    }

    /// Seal a value with the held key and a fresh nonce.
    pub fn seal<T: Serialize>(&self, value: &T) -> Result<Vec<u8>, VaultError> {
        let mut json = serde_json::to_vec(value)?;
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new(self.key.0.as_ref().into());
        let aad = header(self.params, &self.salt, &nonce);
        let ct = cipher.encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &json,
                aad: &aad,
            },
        );
        json.zeroize();
        let mut out = aad;
        out.extend_from_slice(&ct.map_err(|_| VaultError::Decrypt)?);
        Ok(out)
    }

    /// Seal and write atomically with owner-only permissions.
    pub fn save_file<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), VaultError> {
        let blob = self.seal(value)?;
        write_atomic(path, &blob)
    }
}

type Header = (KdfParams, [u8; SALT_LEN], [u8; NONCE_LEN]);

fn parse_header(blob: &[u8]) -> Result<Header, VaultError> {
    if blob.len() < HEADER_LEN + 16 {
        return Err(VaultError::Truncated);
    }
    if &blob[..8] != MAGIC {
        return Err(VaultError::BadMagic);
    }
    if blob[8] != VERSION {
        return Err(VaultError::UnsupportedVersion(blob[8]));
    }
    let u32_at = |i: usize| u32::from_le_bytes(blob[i..i + 4].try_into().expect("4 bytes"));
    let p = KdfParams {
        m_cost_kib: u32_at(9),
        t_cost: u32_at(13),
        p_cost: u32_at(17),
    };
    p.validate()?;
    let salt: [u8; SALT_LEN] = blob[21..21 + SALT_LEN].try_into().expect("salt");
    let nonce: [u8; NONCE_LEN] = blob[21 + SALT_LEN..HEADER_LEN].try_into().expect("nonce");
    Ok((p, salt, nonce))
}

fn decrypt_with(
    key: &Key,
    blob: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let cipher = XChaCha20Poly1305::new(key.0.as_ref().into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &blob[HEADER_LEN..],
                aad: &blob[..HEADER_LEN],
            },
        )
        .map_err(|_| VaultError::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Secrets {
        hosts: Vec<String>,
        note: String,
    }

    fn sample() -> Secrets {
        Secrets {
            hosts: vec!["prod-api-01".into(), "db-primary".into()],
            note: "hunter2".into(),
        }
    }

    const P: KdfParams = KdfParams::insecure_for_tests();

    #[test]
    fn round_trip() {
        let blob = seal(b"correct horse", &sample(), P).unwrap();
        let back: Secrets = open(b"correct horse", &blob).unwrap();
        assert_eq!(back, sample());
    }

    #[test]
    fn plaintext_never_appears_in_blob() {
        let blob = seal(b"pw", &sample(), P).unwrap();
        let hay = String::from_utf8_lossy(&blob);
        assert!(!hay.contains("hunter2"));
        assert!(!hay.contains("prod-api-01"));
    }

    #[test]
    fn wrong_password_fails() {
        let blob = seal(b"right", &sample(), P).unwrap();
        assert!(matches!(
            open::<Secrets>(b"wrong", &blob),
            Err(VaultError::Decrypt)
        ));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let mut blob = seal(b"pw", &sample(), P).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 1;
        assert!(matches!(
            open::<Secrets>(b"pw", &blob),
            Err(VaultError::Decrypt)
        ));
    }

    #[test]
    fn tampered_header_fails() {
        // Flip one salt byte: header is authenticated, so this must not decrypt.
        let mut blob = seal(b"pw", &sample(), P).unwrap();
        blob[22] ^= 1;
        assert!(open::<Secrets>(b"pw", &blob).is_err());
    }

    #[test]
    fn fresh_salt_and_nonce_each_time() {
        let a = seal(b"pw", &sample(), P).unwrap();
        let b = seal(b"pw", &sample(), P).unwrap();
        assert_ne!(a[21..HEADER_LEN], b[21..HEADER_LEN]);
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(
            open_bytes(b"pw", b"short"),
            Err(VaultError::Truncated)
        ));
        let mut blob = seal(b"pw", &sample(), P).unwrap();
        blob[0] = b'X';
        assert!(matches!(
            open_bytes(b"pw", &blob),
            Err(VaultError::BadMagic)
        ));
    }

    #[test]
    fn file_round_trip_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.rackline");
        save_file(&path, b"pw", &sample(), P).unwrap();
        let back: Secrets = load_file(&path, b"pw").unwrap();
        assert_eq!(back, sample());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn session_saves_without_the_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/vault.rackline");
        let s = Session::create(b"pw", P).unwrap();
        s.save_file(&path, &sample()).unwrap();
        let (s2, back): (Session, Secrets) = Session::open_file(&path, b"pw").unwrap();
        assert_eq!(back, sample());
        // A re-save under the held key opens with the same password,
        // and a fresh nonce makes each blob different.
        let a = s2.seal(&sample()).unwrap();
        let b = s2.seal(&sample()).unwrap();
        assert_ne!(a, b);
        assert_eq!(open::<Secrets>(b"pw", &a).unwrap(), sample());
        assert!(Session::open::<Secrets>(b"nope", &a).is_err());
    }
}
