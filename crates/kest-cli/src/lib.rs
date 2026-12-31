#![forbid(unsafe_code)]

//! Unified Kest OS user CLI (`kest`) for settings, apps, updates, workspaces,
//! networking, audio, and diagnostics.

pub mod args;
pub mod exec;

pub use args::{Command, SchedMode, USAGE_TEXT, parse_args};
pub use exec::{
    CliContext, CliOutput, execute_command, format_state_value, parse_state_value, run_argv,
};
