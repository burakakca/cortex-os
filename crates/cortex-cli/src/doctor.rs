//! Thin re-export facade for [`crate::doctor`] (`src/doctor/{mod.rs, env_checks.rs, harness_checks.rs, mcp_scan.rs}`).

#![forbid(unsafe_code)]

#[path = "doctor/mod.rs"]
mod imp;

pub use imp::*;
