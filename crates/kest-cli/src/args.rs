//! Zero-dependency command-line parser for the `kest` user command.

use kest_proto::{Error, Result};

pub const USAGE_TEXT: &str = "\
Usage: kest <command> [args...]

Commands:
  get <key>                      Read a live system setting
  set <key> <value>              Commit a setting (bool, int, or text)
  delete <key>                   Delete a setting key
  list [prefix]                  List settings (optionally filtered by prefix)
  app list                       List installed applications
  app verify <id>                Verify SHA-256 integrity of an installed app
  app run <id> [args...]         Launch a sandboxed application
  app remove <id>                Uninstall an application
  gc [--dry-run]                 Reclaim unreferenced blobs from /data/store
  dev <id> <project-dir> [args]  Launch a native developer workspace
  update status                  Show A/B OS slot status and generation
  net                            Show live network status and IPv4/DNS telemetry
  audio                          Show live audio volume, mute, and sink telemetry
  audio volume <0..=100>         Set master audio volume live
  audio mute <on|off>            Mute or unmute master audio live
  sched [status|scx|eevdf]       Show or switch kernel scheduler (kest_scx / EEVDF)
  diag                           Print system diagnostics summary
  help                           Show this help text
";

/// Target kernel scheduler policy managed by `kest sched`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedMode {
    Scx,
    Eevdf,
}

impl SchedMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scx => "scx",
            Self::Eevdf => "eevdf",
        }
    }
}

/// Parsed `kest` CLI command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Get {
        key: String,
    },
    Set {
        key: String,
        value: String,
    },
    Delete {
        key: String,
    },
    List {
        prefix: Option<String>,
    },
    AppList,
    AppVerify {
        app_id: String,
    },
    AppRun {
        app_id: String,
        args: Vec<String>,
    },
    AppRemove {
        app_id: String,
    },
    /// Sweep unreferenced store blobs against `AppManager` roots (`kest gc [--dry-run]`).
    Gc {
        dry_run: bool,
    },
    Dev {
        workspace_id: String,
        project_dir: String,
        args: Vec<String>,
    },
    UpdateStatus,
    NetStatus,
    AudioStatus,
    AudioVolume {
        percent: u8,
    },
    AudioMute {
        muted: bool,
    },
    SchedStatus,
    SchedSet {
        mode: SchedMode,
    },
    Diag,
}

/// Parse `argv` (excluding program name `argv[0]`) into a [`Command`].
pub fn parse_args<S: AsRef<str>>(argv: &[S]) -> Result<Command> {
    let args: Vec<&str> = argv.iter().map(AsRef::as_ref).collect();
    if args.is_empty() {
        return Ok(Command::Help);
    }
    match args[0] {
        "help" | "-h" | "--help" => Ok(Command::Help),
        "get" => {
            if args.len() != 2 {
                return Err(Error::InvalidInput);
            }
            Ok(Command::Get {
                key: args[1].to_owned(),
            })
        }
        "set" => {
            if args.len() != 3 {
                return Err(Error::InvalidInput);
            }
            Ok(Command::Set {
                key: args[1].to_owned(),
                value: args[2].to_owned(),
            })
        }
        "delete" => {
            if args.len() != 2 {
                return Err(Error::InvalidInput);
            }
            Ok(Command::Delete {
                key: args[1].to_owned(),
            })
        }
        "list" => match args.len() {
            1 => Ok(Command::List { prefix: None }),
            2 => Ok(Command::List {
                prefix: Some(args[1].to_owned()),
            }),
            _ => Err(Error::InvalidInput),
        },
        "app" => parse_app_subcommand(&args[1..]),
        "gc" => match args.as_slice() {
            ["gc"] => Ok(Command::Gc { dry_run: false }),
            ["gc", "--dry-run"] => Ok(Command::Gc { dry_run: true }),
            _ => Err(Error::InvalidInput),
        },
        "dev" => {
            if args.len() < 3 {
                return Err(Error::InvalidInput);
            }
            Ok(Command::Dev {
                workspace_id: args[1].to_owned(),
                project_dir: args[2].to_owned(),
                args: args[3..].iter().map(|s| (*s).to_owned()).collect(),
            })
        }
        "update" => {
            if args.len() == 2 && args[1] == "status" {
                Ok(Command::UpdateStatus)
            } else {
                Err(Error::InvalidInput)
            }
        }
        "net" => {
            if args.len() == 1 {
                Ok(Command::NetStatus)
            } else {
                Err(Error::InvalidInput)
            }
        }
        "audio" => parse_audio_subcommand(&args[1..]),
        "sched" => parse_sched_subcommand(&args[1..]),
        "diag" => {
            if args.len() == 1 {
                Ok(Command::Diag)
            } else {
                Err(Error::InvalidInput)
            }
        }
        _ => Err(Error::InvalidInput),
    }
}

fn parse_app_subcommand(sub: &[&str]) -> Result<Command> {
    match sub {
        ["list"] => Ok(Command::AppList),
        ["verify", id] => Ok(Command::AppVerify {
            app_id: (*id).to_owned(),
        }),
        ["remove", id] => Ok(Command::AppRemove {
            app_id: (*id).to_owned(),
        }),
        ["run", id, rest @ ..] => Ok(Command::AppRun {
            app_id: (*id).to_owned(),
            args: rest.iter().map(|s| (*s).to_owned()).collect(),
        }),
        _ => Err(Error::InvalidInput),
    }
}

fn parse_audio_subcommand(sub: &[&str]) -> Result<Command> {
    match sub {
        [] => Ok(Command::AudioStatus),
        ["volume", raw] => {
            let v = raw.parse::<u8>().map_err(|_| Error::InvalidInput)?;
            if v > 100 {
                return Err(Error::InvalidInput);
            }
            Ok(Command::AudioVolume { percent: v })
        }
        ["mute", "on" | "true" | "1"] => Ok(Command::AudioMute { muted: true }),
        ["mute", "off" | "false" | "0"] => Ok(Command::AudioMute { muted: false }),
        _ => Err(Error::InvalidInput),
    }
}

fn parse_sched_subcommand(sub: &[&str]) -> Result<Command> {
    match sub {
        [] | ["status"] => Ok(Command::SchedStatus),
        ["scx"] => Ok(Command::SchedSet {
            mode: SchedMode::Scx,
        }),
        ["eevdf"] => Ok(Command::SchedSet {
            mode: SchedMode::Eevdf,
        }),
        _ => Err(Error::InvalidInput),
    }
}
