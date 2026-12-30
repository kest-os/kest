//! Bounded in-memory structured log ring for Kest PID 1.

use std::collections::VecDeque;

use kest_proto::{Error, Result};

pub const DEFAULT_LOG_CAPACITY: usize = 256;
pub const MAX_LOG_CAPACITY: usize = 4096;
pub const MAX_LOG_MSG_BYTES: usize = 256;
pub const MAX_LOG_COMPONENT_BYTES: usize = 32;

/// Severity level for a structured log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

/// Single monotonic, timestamped log entry stored in [`LogRing`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub seq: u64,
    pub monotonic_ns: u64,
    pub level: LogLevel,
    pub component: String,
    pub message: String,
}

impl LogEntry {
    /// Format deterministically as `[  0.012s] INFO  init: message`.
    pub fn format_line(&self) -> String {
        let secs = self.monotonic_ns / 1_000_000_000;
        let ms = (self.monotonic_ns % 1_000_000_000) / 1_000_000;
        format!(
            "[{secs:>3}.{ms:03}s] {:<5} {}: {}",
            self.level.as_str(),
            self.component,
            self.message
        )
    }
}

/// Fixed-capacity FIFO structured log ring with UTF-8 boundary truncation and drop accounting.
#[derive(Clone, Debug)]
pub struct LogRing {
    capacity: usize,
    entries: VecDeque<LogEntry>,
    total_logged: u64,
    dropped_count: u64,
}

impl Default for LogRing {
    fn default() -> Self {
        Self::new(DEFAULT_LOG_CAPACITY).expect("default capacity valid")
    }
}

impl LogRing {
    pub fn new(capacity: usize) -> Result<Self> {
        if capacity == 0 || capacity > MAX_LOG_CAPACITY {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            capacity,
            entries: VecDeque::with_capacity(capacity.min(256)),
            total_logged: 0,
            dropped_count: 0,
        })
    }

    pub fn push(&mut self, ns: u64, level: LogLevel, component: &str, message: &str) -> u64 {
        self.total_logged = self.total_logged.saturating_add(1);
        let seq = self.total_logged;
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
        let comp = sanitize_truncated(component, MAX_LOG_COMPONENT_BYTES);
        self.entries.push_back(LogEntry {
            seq,
            monotonic_ns: ns,
            level,
            component: if comp.is_empty() {
                String::from("init")
            } else {
                comp
            },
            message: sanitize_truncated(message, MAX_LOG_MSG_BYTES),
        });
        seq
    }

    pub fn debug(&mut self, ns: u64, c: &str, m: &str) -> u64 {
        self.push(ns, LogLevel::Debug, c, m)
    }
    pub fn info(&mut self, ns: u64, c: &str, m: &str) -> u64 {
        self.push(ns, LogLevel::Info, c, m)
    }
    pub fn warn(&mut self, ns: u64, c: &str, m: &str) -> u64 {
        self.push(ns, LogLevel::Warn, c, m)
    }
    pub fn error(&mut self, ns: u64, c: &str, m: &str) -> u64 {
        self.push(ns, LogLevel::Error, c, m)
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
    pub const fn total_logged(&self) -> u64 {
        self.total_logged
    }
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }
    pub fn entries(&self) -> &VecDeque<LogEntry> {
        &self.entries
    }
    pub fn tail(&self, limit: usize) -> Vec<&LogEntry> {
        let skip = self.entries.len().saturating_sub(limit);
        self.entries.iter().skip(skip).collect()
    }
}

fn sanitize_truncated(raw: &str, max_bytes: usize) -> String {
    let mut end = raw.len().min(max_bytes);
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end]
        .chars()
        .map(|c| {
            if matches!(c, '\n' | '\r' | '\0') {
                ' '
            } else {
                c
            }
        })
        .collect()
}
