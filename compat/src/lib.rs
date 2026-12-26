//! Measures how UNFS behaves when filtering technology is present, and helps
//! explain failures.
//!
//! This is a diagnostic tool. It identifies filtering and reports it; it has no
//! feature for getting around it. Runs in a real environment use the system's own
//! DNS and a direct connection, so that filtering applies as it normally would.

pub mod diagnose;
pub mod live;
pub mod mock;
pub mod report;
pub mod scenarios;
