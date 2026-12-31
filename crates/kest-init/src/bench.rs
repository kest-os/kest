//! Live KVM Core OS latency and `sched_ext` (`kest_scx`) benchmark probes for PID 1.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use kest_pal::{Clock, Ipc, Power, Storage};
use kest_proto::{Error, Result};
use kest_state::{OwnedStateValue, StateStore};

fn sanitize_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        String::from("unknown")
    } else {
        cleaned
    }
}

/// Measure live KVM IPC round-trip, transactional `StateStore` commit, and 1 ms timer jitter.
pub fn run_bench_core<P: Storage + Clock + Ipc + Power>(
    iters: usize,
    pal: &mut P,
) -> Result<String> {
    let pct_of = |v: &[u64], p: usize| {
        v.get((v.len().saturating_sub(1) * p) / 100)
            .copied()
            .unwrap_or(0)
    };

    // 1. Kernel IPC framed ping-pong round-trip latency (ns).
    let (ch_a, ch_b) = pal.create_channel()?;
    let mut ipc_ns = Vec::with_capacity(iters);
    let payload = [0x4Bu8; 64];
    let mut buf = [0u8; 128];
    let ipc_res: Result<()> = (|| {
        for _ in 0..iters {
            let t0 = pal.now_monotonic_ns();
            pal.send(ch_a, &payload)?;
            let n1 = pal.recv(ch_b, &mut buf)?;
            pal.send(ch_b, &buf[..n1])?;
            let n2 = pal.recv(ch_a, &mut buf)?;
            if n1 != payload.len() || n2 != payload.len() || buf[..n2] != payload {
                return Err(Error::CorruptFrame);
            }
            ipc_ns.push(pal.now_monotonic_ns().saturating_sub(t0));
        }
        Ok(())
    })();
    let _ = pal.close_channel(ch_a);
    let _ = pal.close_channel(ch_b);
    ipc_res?;
    ipc_ns.sort_unstable();

    // 2. Transactional StateStore durable atomic commit latency (us).
    let state_iters = (iters / 2).clamp(10, 200);
    let bench_path = "/tmp/kest-bench.kdb";
    let mut store = StateStore::open(pal, bench_path)?;
    let (slot_a, slot_b) = {
        let (a, b) = store.slot_paths();
        (a.to_owned(), b.to_owned())
    };
    let mut state_us = Vec::with_capacity(state_iters);
    let state_res: Result<()> = (|| {
        for i in 0..state_iters {
            let t0 = pal.now_monotonic_ns();
            let mut tx = store.begin();
            tx.set("bench.seq", OwnedStateValue::Int(i as i64))?;
            let _ = store.commit(pal, tx)?;
            state_us.push(pal.now_monotonic_ns().saturating_sub(t0) / 1_000);
        }
        Ok(())
    })();
    let _ = pal.remove_file(&slot_a);
    let _ = pal.remove_file(&slot_b);
    state_res?;
    state_us.sort_unstable();

    // 3. Kernel scheduler 1ms timer wakeup dispatch jitter (us) + sched_ext status.
    let sched_iters = 40usize;
    let mut jitter_us = Vec::with_capacity(sched_iters);
    for _ in 0..sched_iters {
        let t0 = pal.now_monotonic_ns();
        pal.sleep_ns(1_000_000);
        let elapsed_ns = pal.now_monotonic_ns().saturating_sub(t0);
        jitter_us.push(elapsed_ns.saturating_sub(1_000_000) / 1_000);
    }
    jitter_us.sort_unstable();
    let raw_scx = pal
        .sched_ext_state()
        .unwrap_or_else(|_| String::from("unavailable"));
    let sched_ext = sanitize_token(&raw_scx);

    Ok(format!(
        "BENCH_CORE_OK ipc_iters={iters} ipc_p50_ns={} ipc_p99_ns={} state_iters={state_iters} state_p50_us={} state_p99_us={} sched_jitter_p50_us={} sched_jitter_p99_us={} sched_ext={sched_ext}",
        pct_of(&ipc_ns, 50),
        pct_of(&ipc_ns, 99),
        pct_of(&state_us, 50),
        pct_of(&state_us, 99),
        pct_of(&jitter_us, 50),
        pct_of(&jitter_us, 99),
    ))
}

struct HogGuard {
    stop: Arc<AtomicBool>,
    hogs: Vec<thread::JoinHandle<()>>,
}

impl Drop for HogGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.hogs.drain(..) {
            let _ = h.join();
        }
    }
}

fn measure_contended_wakeup<P: Clock>(pal: &mut P, samples: usize) -> (u64, u64) {
    let n_cpus = thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2);
    let n_hogs = (n_cpus * 4).max(8);
    let mut guard = HogGuard {
        stop: Arc::new(AtomicBool::new(false)),
        hogs: Vec::with_capacity(n_hogs),
    };
    for _ in 0..n_hogs {
        let flag = Arc::clone(&guard.stop);
        if let Ok(h) = thread::Builder::new().spawn(move || {
            let mut acc: u64 = 1;
            while !flag.load(Ordering::Relaxed) {
                acc = acc.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                std::hint::black_box(acc);
            }
        }) {
            guard.hogs.push(h);
        }
    }
    pal.sleep_ns(5_000_000);
    let mut jitter_us = Vec::with_capacity(samples);
    let mut work: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..samples {
        let t0 = pal.now_monotonic_ns();
        pal.sleep_ns(1_000_000);
        let elapsed_ns = pal.now_monotonic_ns().saturating_sub(t0);
        jitter_us.push(elapsed_ns.saturating_sub(1_000_000) / 1_000);
        let burst_end = pal.now_monotonic_ns().saturating_add(900_000);
        while pal.now_monotonic_ns() < burst_end {
            for _ in 0..256 {
                work = work.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            }
            std::hint::black_box(work);
        }
    }
    drop(guard);
    jitter_us.sort_unstable();
    let pct = |p: usize| {
        jitter_us
            .get((jitter_us.len().saturating_sub(1) * p) / 100)
            .copied()
            .unwrap_or(0)
    };
    (pct(50), pct(99))
}

struct ScxRestoreGuard<'a, P: Power> {
    pal: &'a mut P,
    restore_attached: bool,
}

impl<P: Power> Drop for ScxRestoreGuard<'_, P> {
    fn drop(&mut self) {
        if self.restore_attached {
            let _ = self.pal.attach_sched_ext();
        } else {
            let _ = self.pal.detach_sched_ext();
        }
    }
}

/// Measure EEVDF vs pure-Rust BPF `kest_scx` interactive wakeup jitter under 4x-vCPU hog load.
pub fn run_bench_scx<P: Clock + Power>(pal: &mut P) -> Result<String> {
    let was_attached = pal
        .sched_ext_state()
        .map(|s| s.starts_with("enabled:"))
        .unwrap_or(false);
    let guard = ScxRestoreGuard {
        pal,
        restore_attached: was_attached,
    };
    let _ = guard.pal.detach_sched_ext();
    let (eevdf_p50, eevdf_p99) = measure_contended_wakeup(guard.pal, 40);
    let st = guard.pal.attach_sched_ext()?;
    let (scx_p50, scx_p99) = measure_contended_wakeup(guard.pal, 40);
    drop(guard);
    let clean_st = sanitize_token(&st);
    Ok(format!(
        "BENCH_SCX_OK sched_ext={clean_st} eevdf_p50_us={eevdf_p50} eevdf_p99_us={eevdf_p99} scx_p50_us={scx_p50} scx_p99_us={scx_p99}"
    ))
}
