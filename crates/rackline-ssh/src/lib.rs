//! Agentless, read-only server checks over SSH.
//!
//! Rackline installs nothing on your servers. It opens one SSH session, runs
//! [`PROBE`] (read-only shell, no sudo, nothing written), and parses the
//! `key=value` lines it prints into [`rackline_core::Facts`].
//!
//! Host keys are checked strictly against your `known_hosts`. An unknown or
//! changed key is an error, never a silent accept.

mod client;
mod probe;

pub use client::{probe_server, HostKeyError, ProbeError};
pub use probe::{parse_probe, PROBE};
