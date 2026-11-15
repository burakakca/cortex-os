//! `cortex-cli` library surface exposing zero-`unsafe` runtime initialization,
//! canonical exit codes (`64..81`), `128-bit` CSPRNG XML envelope escaping,
//! `0600` UDS IPC transport, `cortex serve` daemon handlers, `+0 MB` RAM `mcp-stdio`
//! JSON-RPC 2.0 Exocortex bridge, Antigravity `hook-agy` lifecycle hooks, 12-dilemma
//! `calibrate`, `bootstrap` (`DOC-08`), `adr stamp --staged`, and Sprint 2 `eval`.

#![deny(unsafe_op_in_unsafe_fn)]

use anyhow as _;
use arc_swap as _;
use ast_grep_config as _;
use ast_grep_core as _;
use rusqlite as _;
use serde_yaml as _;

pub mod adr;
pub mod bootstrap;
pub mod calibrate;
pub mod ci_check;
pub mod cli;
pub mod doctor;
pub mod eval_cmd;
pub mod exit_codes;
pub mod hook_agy;
pub mod hook_claude;
pub mod hook_cursor;
pub mod hook_gemini;
pub mod ipc;
pub mod mcp_stdio;
pub mod orchestrate;
pub mod rule_synth_gate;
pub mod runtime_init;
pub mod scip_runner;
pub mod serve;
pub mod toolchain;
pub mod xml_envelope;
