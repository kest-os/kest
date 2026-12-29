#![forbid(unsafe_code)]

use std::io;
use std::thread;
use std::time::Duration;

use kest_init::{LinuxBootEnv, run_session};

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let env = LinuxBootEnv::default();

    if let Err(err) = run_session(&mut reader, &mut writer, &env) {
        eprintln!("KEST_INIT_ERROR io: {err}");
    }

    // PID 1 must never exit on a transient console EOF; only an explicit PANIC exits PID 1.
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
