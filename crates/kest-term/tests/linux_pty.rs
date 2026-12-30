use core::mem::{align_of, size_of};
use std::time::{Duration, Instant};

use kest_proto::Error;
use kest_term::{
    LinuxPty, PtyBackend, TIOCGPTN, TIOCGWINSZ, TIOCSCTTY, TIOCSPTLCK, TIOCSWINSZ, Terminal,
    Winsize, decode_wait_status,
};

#[test]
fn linux_uapi_constants_winsize_and_wait_status_decoding() {
    assert_eq!(size_of::<Winsize>(), 8);
    assert_eq!(align_of::<Winsize>(), 2);
    assert_eq!(TIOCGWINSZ, 0x5413);
    assert_eq!(TIOCSWINSZ, 0x5414);
    assert_eq!(TIOCSCTTY, 0x540E);
    assert_eq!(TIOCGPTN, 0x8004_5430);
    assert_eq!(TIOCSPTLCK, 0x4004_5431);

    // WIFEXITED / WIFSIGNALED vs non-terminal WIFSTOPPED / WIFCONTINUED.
    assert_eq!(decode_wait_status(0x0000), Some(0));
    assert_eq!(decode_wait_status(42 << 8), Some(42));
    assert_eq!(decode_wait_status(9), Some(137));
    assert_eq!(decode_wait_status(13), Some(141));
    assert_eq!(decode_wait_status((19 << 8) | 0x7F), None); // WIFSTOPPED(SIGSTOP)
    assert_eq!(decode_wait_status(0xFFFF), None); // WIFCONTINUED
}

#[test]
fn linux_pty_open_pair_loopback_and_resize() {
    let (mut master, mut slave) = LinuxPty::open_pair(80, 24).expect("open_pair /dev/ptmx");
    assert_eq!(master.size(), (80, 24));
    assert!(master.master_raw_fd() >= 0);
    assert!(slave.as_raw_fd() >= 0);

    // Verify initial TIOCSWINSZ took effect on both ends.
    let m_ws = master.winsize().unwrap();
    let s_ws = slave.winsize().unwrap();
    assert_eq!((m_ws.ws_col, m_ws.ws_row), (80, 24));
    assert_eq!((s_ws.ws_col, s_ws.ws_row), (80, 24));

    // Resize and verify propagation to slave.
    assert_eq!(master.resize(0, 24), Err(Error::InvalidInput));
    master.resize(132, 43).unwrap();
    assert_eq!(master.size(), (132, 43));
    let updated = slave.winsize().unwrap();
    assert_eq!((updated.ws_col, updated.ws_row), (132, 43));

    // Empty master read returns WouldBlock.
    let mut buf = [0u8; 128];
    assert_eq!(master.read(&mut buf), Err(Error::WouldBlock));

    // Write from master -> read on slave (canonical line discipline flushes on '\n').
    master.write(b"ping\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut slave_rx = Vec::new();
    while !slave_rx.windows(4).any(|w| w == b"ping") && Instant::now() < deadline {
        match slave.read(&mut buf) {
            Ok(n) if n > 0 => slave_rx.extend_from_slice(&buf[..n]),
            Ok(_) | Err(Error::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("unexpected slave read error: {e:?}"),
        }
    }
    assert!(
        slave_rx.windows(4).any(|w| w == b"ping"),
        "expected slave to receive 'ping', got {slave_rx:?}"
    );

    // Write from slave -> read back on master (also includes line-discipline echo).
    slave.write(b"PONG\n").unwrap();
    let mut master_rx = Vec::new();
    while !master_rx.windows(4).any(|w| w == b"PONG") && Instant::now() < deadline {
        match master.read(&mut buf) {
            Ok(n) if n > 0 => master_rx.extend_from_slice(&buf[..n]),
            Ok(_) | Err(Error::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("unexpected master read error: {e:?}"),
        }
    }
    assert!(
        master_rx.windows(4).any(|w| w == b"PONG"),
        "expected master to receive 'PONG', got {master_rx:?}"
    );
}

#[test]
fn linux_pty_spawn_sh_feeds_terminal_and_exits_cleanly() {
    let mut pty = LinuxPty::spawn(
        "/bin/sh",
        &["-c", "printf 'KEST_PTY_OK\\n'"],
        &[("PATH", "/usr/bin:/bin")],
        80,
        24,
    )
    .expect("spawn /bin/sh on LinuxPty");
    assert!(pty.child_pid().is_some());

    let mut term = Terminal::new(80, 24);
    let mut buf = [0u8; 256];
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut exit_code = None;
    let mut hit_eof = false;

    while Instant::now() < deadline {
        match pty.read(&mut buf) {
            Ok(0) => hit_eof = true,
            Ok(n) => {
                term.feed(&buf[..n]);
                continue;
            }
            Err(Error::WouldBlock) => {}
            Err(e) => panic!("unexpected PTY read error: {e:?}"),
        }
        if exit_code.is_none() {
            exit_code = pty.child_exited().expect("poll child_exited");
        }
        if exit_code.is_some() && hit_eof {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let visible = term.visible_text();
    assert!(
        visible.contains("KEST_PTY_OK"),
        "expected terminal visible_text to contain KEST_PTY_OK, got:\n{visible}"
    );
    assert_eq!(exit_code, Some(0), "expected clean exit status 0");
    assert_eq!(pty.child_exited().unwrap(), Some(0));
}

#[test]
fn linux_pty_spawn_missing_binary_and_drop_cleanup() {
    let missing = LinuxPty::spawn("/nonexistent_kest_binary_xyz", &[], &[], 80, 24);
    assert_eq!(missing.unwrap_err(), Error::NotFound);

    // Spawn a sleeping child and confirm Drop kills + reaps it promptly without hanging.
    let mut sleeper = LinuxPty::spawn(
        "/bin/sh",
        &["-c", "sleep 30"],
        &[("PATH", "/usr/bin:/bin")],
        80,
        24,
    )
    .expect("spawn sleep child");
    assert_eq!(sleeper.child_exited().unwrap(), None);

    let start = Instant::now();
    drop(sleeper);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "Drop should terminate and reap child promptly"
    );
}

#[test]
fn linux_pty_spawn_resets_sigpipe_to_sig_dfl() {
    // Rust test binaries ignore SIGPIPE by default (`SIG_IGN`). A spawned child must see
    // SIGPIPE reset to `SIG_DFL` so `kill -PIPE $$` terminates it with signal 13 (exit 141).
    let mut pty = LinuxPty::spawn(
        "/bin/sh",
        &["-c", "kill -PIPE $$; echo SURVIVED"],
        &[("PATH", "/usr/bin:/bin")],
        80,
        24,
    )
    .expect("spawn /bin/sh for SIGPIPE check");

    let mut out = Vec::new();
    let mut buf = [0u8; 128];
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut exit_code = None;
    let mut hit_eof = false;

    while Instant::now() < deadline {
        match pty.read(&mut buf) {
            Ok(0) => hit_eof = true,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                continue;
            }
            Err(Error::WouldBlock) => {}
            Err(e) => panic!("unexpected PTY read error: {e:?}"),
        }
        if exit_code.is_none() {
            exit_code = pty.child_exited().expect("poll child_exited");
        }
        if exit_code.is_some() && hit_eof {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("SURVIVED"),
        "child inherited SIG_IGN for SIGPIPE instead of SIG_DFL: {text:?}"
    );
    assert_eq!(exit_code, Some(128 + 13));
}
