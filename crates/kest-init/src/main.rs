#![forbid(unsafe_code)]

use std::env;
use std::io;
use std::process;
use std::thread;
use std::time::Duration;

use kest_init::{
    BootConfig, LinuxBootEnv, early_boot, run_pid1_main_loop, run_sandbox_probe_child, run_session,
};
use kest_pal::LinuxPal;

fn main() {
    if env::args().any(|arg| arg == "--sandbox-probe-child") {
        if let Err(err) = run_sandbox_probe_child() {
            eprintln!("sandbox-probe-child failed: {err}");
            process::exit(1);
        }
        process::exit(0);
    }

    let mut pal = LinuxPal::default();
    let env_io = LinuxBootEnv::default();
    let config = BootConfig::from_env();

    match early_boot(&mut pal, config) {
        Ok(rt) => run_pid1_main_loop(pal, rt, &env_io),
        Err(err) => {
            // Fall back to Phase 0 minimal serial console rather than crashing PID 1.
            eprintln!("early_boot degraded: {err}");
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut reader = stdin.lock();
            let mut writer = stdout.lock();
            let _ = run_session(&mut reader, &mut writer, &env_io);
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }
    }
}
