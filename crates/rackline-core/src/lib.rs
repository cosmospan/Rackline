//! Rackline's domain model.
//!
//! A [`Server`] is what you rack. [`Facts`] are what an agentless SSH probe
//! read from it. [`assess`] turns facts into [`Finding`]s and a 0-100 score,
//! so the rack can sort servers by risk and the LCD can show the worst problem.

pub mod assess;
pub mod model;

pub use assess::{assess, checks, Assessment, Finding, Kind, Severity};
pub use model::{Backups, Facts, Login, OpenPort, Server};
