#![forbid(unsafe_code)]

use std::process::ExitCode;

use kest_apps::AppManager;
use kest_cap::CapBroker;
use kest_cli::{CliContext, USAGE_TEXT, run_argv};
use kest_pal::LinuxPal;
use kest_state::StateStore;
use kest_store::DataStore;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "help" | "-h" | "--help") {
        print!("{USAGE_TEXT}");
        return ExitCode::SUCCESS;
    }

    let mut pal = LinuxPal::new(std::path::PathBuf::from("/"));
    let mut store = match StateStore::open(&pal, "/data/state/system.kst") {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to open system state: {err:?}");
            return ExitCode::from(1);
        }
    };
    let ds = match DataStore::open_default(&pal) {
        Ok(d) => d,
        Err(err) => {
            eprintln!("error: failed to open /data store: {err:?}");
            return ExitCode::from(1);
        }
    };
    let mut apps = match AppManager::open(&pal, ds) {
        Ok(a) => a,
        Err(err) => {
            eprintln!("error: failed to open app registry: {err:?}");
            return ExitCode::from(1);
        }
    };
    let mut broker = CapBroker::new();
    let mut ctx = CliContext {
        pal: &mut pal,
        store: &mut store,
        apps: &mut apps,
        broker: &mut broker,
        ab: None,
    };

    let out = run_argv(&mut ctx, &args);
    if !out.stdout.is_empty() {
        print!("{}", out.stdout);
    }
    if !out.stderr.is_empty() {
        eprint!("{}", out.stderr);
    }
    ExitCode::from(out.exit_code.clamp(0, 255) as u8)
}
