//! Bounded Unix-socket client talking to PID 1 (`kest-init`) over `/run/kest-init.sock`.

use std::env;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// Default control socket path exposed by PID 1 (`kest-init`).
pub const DEFAULT_INIT_SOCK: &str = "/run/kest-init.sock";

const MAX_REPLY_BYTES: usize = 32 * 1024;

pub fn socket_path() -> String {
    env::var("KEST_INIT_SOCK").unwrap_or_else(|_| String::from(DEFAULT_INIT_SOCK))
}

/// Send one bounded command line to PID 1 and return the trimmed response.
pub fn request(command: &str) -> std::result::Result<String, String> {
    if command.is_empty() || command.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
        return Err(String::from("invalid control command"));
    }
    let path = socket_path();
    let mut stream = UnixStream::connect(&path)
        .map_err(|e| format!("cannot connect to PID 1 control socket ({path}): {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    writeln!(stream, "{command}").map_err(|e| format!("control write failed: {e}"))?;
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);

    let mut buf = Vec::with_capacity(512);
    let mut limited = stream.take((MAX_REPLY_BYTES + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("control read failed: {e}"))?;
    if buf.len() > MAX_REPLY_BYTES {
        return Err(String::from("control reply exceeded limit"));
    }
    let reply = String::from_utf8_lossy(&buf).trim_end().to_owned();
    if let Some(err) = reply.strip_prefix("ERR ") {
        return Err(err.to_owned());
    }
    Ok(reply)
}
