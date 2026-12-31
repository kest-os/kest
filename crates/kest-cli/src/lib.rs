//! Unified `kest` user CLI: transactional `kest-state` settings, data-driven tool profiles,
//! PID 1 control IPC, and session bootstrap.

#![forbid(unsafe_code)]

pub mod args;
pub mod control;
pub mod exec;
pub mod profile;
pub mod repo_cmd;
pub mod session;

pub use args::{Command, SchedMode, USAGE_TEXT, parse_args};
pub use exec::{CliContext, execute_command, format_state_value, parse_state_value, run_argv};
