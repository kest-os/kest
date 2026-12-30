//! Bounded native compositor clipboard history with deduplication and secret redaction.

use std::collections::VecDeque;
use std::fmt;

use kest_proto::{Error, Result};
use kest_wayland::ClipboardSelection;

pub const MAX_CLIPBOARD_HISTORY: usize = 32;
pub const MAX_ENTRY_BYTES: usize = 64 * 1024;
pub const REDACTED_PREVIEW: &str = "[REDACTED]";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClipboardEntryId(pub u64);

#[derive(Clone, PartialEq, Eq)]
pub struct ClipboardEntry {
    pub id: ClipboardEntryId,
    pub timestamp_ns: u64,
    pub mime_type: String,
    pub data: Vec<u8>,
    pub sensitive: bool,
}

impl fmt::Debug for ClipboardEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("ClipboardEntry");
        s.field("id", &self.id)
            .field("timestamp_ns", &self.timestamp_ns)
            .field("mime_type", &self.mime_type)
            .field("sensitive", &self.sensitive);
        if self.sensitive {
            s.field("data", &REDACTED_PREVIEW)
        } else {
            s.field("data_len", &self.data.len())
        }
        .finish()
    }
}

impl ClipboardEntry {
    pub fn display_preview(&self) -> String {
        if self.sensitive {
            REDACTED_PREVIEW.to_owned()
        } else {
            String::from_utf8_lossy(&self.data).into_owned()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingClipboardSelection {
    pub generation: u64,
    pub mime_type: String,
    pub sensitive: bool,
    pub timestamp_ns: u64,
}

/// Bounded MRU clipboard history synced with Wayland selection events.
#[derive(Clone, Debug, Default)]
pub struct ClipboardHistory {
    entries: VecDeque<ClipboardEntry>,
    next_id: u64,
    last_seen_generation: u64,
    pending_selection: Option<PendingClipboardSelection>,
    active_transfer: Option<(u64, bool)>,
}

impl ClipboardHistory {
    pub fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_CLIPBOARD_HISTORY),
            next_id: 1,
            last_seen_generation: 0,
            pending_selection: None,
            active_transfer: None,
        }
    }

    pub fn push(
        &mut self,
        timestamp_ns: u64,
        mime_type: impl Into<String>,
        data: Vec<u8>,
        sensitive: bool,
    ) -> Result<ClipboardEntryId> {
        let mime_type = mime_type.into();
        if mime_type.is_empty() || data.len() > MAX_ENTRY_BYTES {
            return Err(Error::InvalidInput);
        }
        if let Some(front) = self.entries.front_mut()
            && front.mime_type == mime_type
            && front.data == data
        {
            front.timestamp_ns = timestamp_ns;
            front.sensitive |= sensitive;
            return Ok(front.id);
        }
        if self.entries.len() >= MAX_CLIPBOARD_HISTORY
            && let Some(mut evicted) = self.entries.pop_back()
            && evicted.sensitive
        {
            evicted.data.fill(0);
        }
        let id = ClipboardEntryId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.entries.push_front(ClipboardEntry {
            id,
            timestamp_ns,
            mime_type,
            data,
            sensitive,
        });
        Ok(id)
    }

    pub fn latest(&self) -> Option<&ClipboardEntry> {
        self.entries.front()
    }
    pub fn entries(&self) -> Vec<&ClipboardEntry> {
        self.entries.iter().collect()
    }
    pub fn persistable_entries(&self) -> Vec<&ClipboardEntry> {
        self.entries.iter().filter(|e| !e.sensitive).collect()
    }
    pub fn pending_selection(&self) -> Option<&PendingClipboardSelection> {
        self.pending_selection.as_ref()
    }

    pub fn select(&mut self, id: ClipboardEntryId) -> Option<&ClipboardEntry> {
        let pos = self.entries.iter().position(|e| e.id == id)?;
        if pos > 0
            && let Some(entry) = self.entries.remove(pos)
        {
            self.entries.push_front(entry);
        }
        self.entries.front()
    }

    pub fn clear_sensitive(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain_mut(|e| {
            if e.sensitive {
                e.data.fill(0);
            }
            !e.sensitive
        });
        if self.active_transfer.is_some_and(|(_, s)| s) {
            (self.active_transfer, self.pending_selection) = (None, None);
        }
        before - self.entries.len()
    }

    pub fn clear(&mut self) {
        for e in self.entries.iter_mut().filter(|e| e.sensitive) {
            e.data.fill(0);
        }
        self.entries.clear();
        (self.pending_selection, self.active_transfer) = (None, None);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn record_wayland_selection(
        &mut self,
        sel: &ClipboardSelection,
        timestamp_ns: u64,
    ) -> Option<PendingClipboardSelection> {
        if sel.generation <= self.last_seen_generation {
            return None;
        }
        self.last_seen_generation = sel.generation;
        let mimes: Vec<&str> = sel
            .mime_types
            .iter()
            .map(String::as_str)
            .filter(|m| !m.is_empty())
            .collect();
        if mimes.is_empty() {
            self.pending_selection = None;
            self.active_transfer = None;
            return None;
        }
        let sensitive = mimes.iter().any(|m| is_sensitive_mime(m));
        let p = PendingClipboardSelection {
            generation: sel.generation,
            mime_type: select_preferred_mime(&mimes).to_owned(),
            sensitive,
            timestamp_ns,
        };
        self.pending_selection = Some(p.clone());
        self.active_transfer = Some((sel.generation, sensitive));
        Some(p)
    }

    /// Attach real payload bytes only if `generation` matches the current active transfer.
    ///
    /// Rejects unknown, cleared, or superseded generations with `Error::InvalidInput` so a
    /// stale sensitive transfer can never leak into `persistable_entries()`.
    pub fn attach_wayland_payload(
        &mut self,
        generation: u64,
        mime_type: impl Into<String>,
        data: Vec<u8>,
        timestamp_ns: u64,
    ) -> Result<ClipboardEntryId> {
        let Some((active_gen, active_sens)) =
            self.active_transfer.filter(|&(g, _)| g == generation)
        else {
            return Err(Error::InvalidInput);
        };
        let _ = active_gen;
        let mime = mime_type.into();
        let id = self.push(
            timestamp_ns,
            mime.clone(),
            data,
            active_sens || is_sensitive_mime(&mime),
        )?;
        (self.active_transfer, self.pending_selection) = (None, None);
        Ok(id)
    }

    pub fn sync_wayland_selection(
        &mut self,
        sel: &ClipboardSelection,
        payload: Option<Vec<u8>>,
        timestamp_ns: u64,
    ) -> Result<Option<ClipboardEntryId>> {
        let Some(p) = self.record_wayland_selection(sel, timestamp_ns) else {
            return Ok(None);
        };
        payload
            .map(|b| self.attach_wayland_payload(p.generation, p.mime_type, b, timestamp_ns))
            .transpose()
    }
}

fn is_sensitive_mime(mime: &str) -> bool {
    let l = mime.to_ascii_lowercase();
    l.contains("passwordmanagerhint")
        || l.contains("x-kest-secret")
        || l.contains("x-kde-password")
        || l.contains("secret")
}

fn select_preferred_mime<'a>(mimes: &[&'a str]) -> &'a str {
    for pref in ["text/plain;charset=utf-8", "UTF8_STRING", "text/plain"] {
        if let Some(&m) = mimes.iter().find(|&&m| m.eq_ignore_ascii_case(pref)) {
            return m;
        }
    }
    mimes
        .iter()
        .copied()
        .find(|m| !is_sensitive_mime(m))
        .unwrap_or(mimes[0])
}
