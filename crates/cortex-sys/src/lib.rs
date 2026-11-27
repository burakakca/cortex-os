//! Audited low-level POSIX/OS FFI isolation crate for CORTEX-OS (`H20`, `ADR-0006`).
//!
//! All `unsafe` OS calls across the workspace live exclusively in this crate behind minimal,
//! safe, typed Rust wrappers with explicit `// SAFETY:` invariants so `cortex-core`,
//! `cortex-admin`, and `cortex-cli` enforce `#![forbid(unsafe_code)]`.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod proc;
pub mod tty;
pub mod uds;
pub mod uid;
