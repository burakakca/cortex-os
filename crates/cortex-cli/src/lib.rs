//! `cortex-cli` library surface exposing zero-`unsafe` runtime initialization,
//! canonical exit codes (`64..81`), `128-bit` CSPRNG XML envelope escaping,
//! `0600` UDS IPC transport, and `cortex serve` daemon handlers.

#![deny(unsafe_op_in_unsafe_fn)]

use anyhow as _;
use arc_swap as _;
use ast_grep_config as _;
use ast_grep_core as _;
use rusqlite as _;
use serde_yaml as _;

pub mod cli;
pub mod exit_codes;
pub mod ipc;
pub mod runtime_init;
pub mod serve;
pub mod xml_envelope;
