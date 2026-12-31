#![forbid(unsafe_code)]

use std::env;
use std::io;
use std::process;
use std::thread;

use kest_init::{
    BootConfig, LinuxBootEnv, early_boot, run_core_pid1, run_pid1_main_loop,
    run_sandbox_probe_child, run_session, sync_scheduler_policy,
};
use kest_pal::{LinuxPal, Power, PowerAction};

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
    let core_mode = env::var("KEST_CORE").as_deref() == Ok("1");

    match early_boot(&mut pal, config) {
        Ok(mut rt) if core_mode => {
            run_core_pid1(&mut pal, &mut rt);
        }
        Err(err) if core_mode => {
            eprintln!("CORE_REFUSED: {err}");
            let _ = pal.request_power(PowerAction::PowerOff);
        }
        Ok(mut rt) => {
            if env::var("KEST_ATTACH_SCX").as_deref() == Ok("1") {
                let scx = sync_scheduler_policy(&mut pal, &mut rt);
                println!("KEST_SCX sched_ext={scx}");
            }
            run_pid1_main_loop(pal, rt, &env_io);
        }
        Err(err) => {
            // Fall back to Phase 0 minimal serial console rather than crashing PID 1.
            eprintln!("early_boot degraded: {err}");
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut reader = stdin.lock();
            let mut writer = stdout.lock();
            let _ = run_session(&mut reader, &mut writer, &env_io);
        }
    }
    loop {
        thread::park();
    }
}
