//! Rackline's SSH layer.
//!
//! Rackline installs nothing on your servers. Checks run [`PROBE`] and
//! [`STATS`] (read-only shell, no sudo, nothing written) over one connection.
//! The same connection carries interactive shells and SFTP.
//!
//! Host keys are checked strictly against your `known_hosts`, including hashed
//! entries. An unknown or changed key is an error, never a silent accept.

pub mod backups;
mod client;
pub mod keys;
mod probe;
pub mod sftp;
mod shell;
pub mod stats;

pub use client::{
    connect, connect_with, known_name, probe_server, AuthFailure, Connection, Creds, Exec,
    HostKeyError, ProbeError, SshError,
};
pub use probe::{parse_probe, PROBE};
pub use shell::{Shell, ShellEvent, ShellInput};
pub use stats::{Sample, Stats, STATS};
