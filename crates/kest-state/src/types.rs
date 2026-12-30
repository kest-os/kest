//! Owned transactional state types bridging cleanly to `#![no_std]` `kest-proto` schema types.

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::fmt;
use std::ops::Bound;

use kest_proto::{
    Error, MAX_BYTES_VALUE_LEN, MAX_KEY_LEN, MAX_STR_VALUE_LEN, Result, Revision, StateEntry,
    StateKey, StateValue,
};

/// Owned, validated hierarchical state key (matching [`kest_proto::StateKey`] rules).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnedStateKey(String);

impl OwnedStateKey {
    /// Validate and construct an [`OwnedStateKey`].
    pub fn new(raw: impl Into<String>) -> Result<Self> {
        let s = raw.into();
        let _ = StateKey::new(&s)?;
        Ok(Self(s))
    }

    /// Underlying string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow as a validated `#![no_std]` wire [`StateKey`].
    pub fn as_wire(&self) -> Result<StateKey<'_>> {
        StateKey::new(&self.0)
    }
}

impl AsRef<str> for OwnedStateKey {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for OwnedStateKey {
    #[inline]
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OwnedStateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<&str> for OwnedStateKey {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl TryFrom<String> for OwnedStateKey {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<StateKey<'_>> for OwnedStateKey {
    fn from(key: StateKey<'_>) -> Self {
        Self(key.as_str().to_owned())
    }
}

/// Validate a key prefix used for prefix listing or live subscriptions.
///
/// Prefix matching is exact lexicographic `starts_with` matching: `""` matches all keys,
/// `"net"` matches `"net.eth0"` and `"net_debug"`, and `"net."` matches only the `"net."`
/// dot-delimited namespace. Non-empty prefixes must be `<= MAX_KEY_LEN` bytes, contain only
/// ASCII lowercase letters, digits, `.`, `-`, or `_`, must not start with `.`, and must not
/// contain `..` (a trailing `.` is permitted).
pub fn validate_prefix(prefix: &str) -> Result<()> {
    let bytes = prefix.as_bytes();
    if bytes.is_empty() {
        return Ok(());
    }
    if bytes.len() > MAX_KEY_LEN || bytes[0] == b'.' {
        return Err(Error::InvalidInput);
    }
    let mut prev_dot = false;
    for &b in bytes {
        let valid =
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'_';
        if !valid || (b == b'.' && prev_dot) {
            return Err(Error::InvalidInput);
        }
        prev_dot = b == b'.';
    }
    Ok(())
}

/// Owned typed value stored in [`crate::StateStore`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum OwnedStateValue {
    Bool(bool),
    Int(i64),
    Uint(u64),
    Text(String),
    Bytes(Vec<u8>),
}

impl OwnedStateValue {
    /// Construct a validated [`OwnedStateValue::Text`] value.
    pub fn text(s: impl Into<String>) -> Result<Self> {
        let s = s.into();
        if s.len() > MAX_STR_VALUE_LEN {
            return Err(Error::InvalidInput);
        }
        Ok(Self::Text(s))
    }

    /// Construct a validated [`OwnedStateValue::Bytes`] value.
    pub fn bytes(b: impl Into<Vec<u8>>) -> Result<Self> {
        let b = b.into();
        if b.len() > MAX_BYTES_VALUE_LEN {
            return Err(Error::InvalidInput);
        }
        Ok(Self::Bytes(b))
    }

    /// Validate wire length bounds against `kest-proto` limits.
    pub fn validate(&self) -> Result<()> {
        let _ = self.as_wire().encoded_len()?;
        Ok(())
    }

    /// Borrow as a `#![no_std]` wire [`StateValue`].
    pub fn as_wire(&self) -> StateValue<'_> {
        match self {
            Self::Bool(v) => StateValue::Bool(*v),
            Self::Int(v) => StateValue::Int(*v),
            Self::Uint(v) => StateValue::Uint(*v),
            Self::Text(s) => StateValue::Text(s.as_str()),
            Self::Bytes(b) => StateValue::Bytes(b.as_slice()),
        }
    }

    /// Convert and validate a wire [`StateValue`] into an owned copy.
    pub fn from_wire(value: StateValue<'_>) -> Result<Self> {
        let _ = value.encoded_len()?;
        Ok(match value {
            StateValue::Bool(v) => Self::Bool(v),
            StateValue::Int(v) => Self::Int(v),
            StateValue::Uint(v) => Self::Uint(v),
            StateValue::Text(s) => Self::Text(s.to_owned()),
            StateValue::Bytes(b) => Self::Bytes(b.to_vec()),
        })
    }
}

/// Borrow an owned `(key, revision, value)` triple as a validated `#![no_std]` [`StateEntry`].
pub fn to_wire_entry<'a>(
    key: &'a OwnedStateKey,
    revision: Revision,
    value: &'a OwnedStateValue,
) -> Result<StateEntry<'a>> {
    let wire_key = key.as_wire()?;
    value.validate()?;
    Ok(StateEntry {
        key: wire_key,
        revision,
        value: value.as_wire(),
    })
}

/// Convert and validate a `#![no_std]` [`StateEntry`] into owned components.
pub fn from_wire_entry(
    entry: StateEntry<'_>,
) -> Result<(OwnedStateKey, Revision, OwnedStateValue)> {
    let key = OwnedStateKey::new(entry.key.as_str())?;
    let val = OwnedStateValue::from_wire(entry.value)?;
    Ok((key, entry.revision, val))
}

/// Single committed key delta (`Some(value)` for upsert, `None` for delete).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StateChange {
    pub key: OwnedStateKey,
    pub value: Option<OwnedStateValue>,
}

/// Point-in-time immutable snapshot of [`crate::StateStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateSnapshot {
    pub revision: Revision,
    pub updated_wall_ns: u64,
    pub entries: BTreeMap<OwnedStateKey, OwnedStateValue>,
}

impl StateSnapshot {
    /// Look up a key in this snapshot.
    pub fn get(&self, key: &str) -> Option<&OwnedStateValue> {
        self.entries.get(key)
    }

    /// Number of entries in this snapshot.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if this snapshot contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// List entries whose keys start with `prefix` in deterministic lexicographic order.
    pub fn list_prefix(&self, prefix: &str) -> Vec<(&OwnedStateKey, &OwnedStateValue)> {
        self.entries
            .range::<str, _>((Bound::Included(prefix), Bound::Unbounded))
            .take_while(|(k, _)| k.as_str().starts_with(prefix))
            .collect()
    }
}
