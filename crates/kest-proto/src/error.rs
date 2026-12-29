//! Stable wire error codes shared across Kest crates.

use core::fmt;

/// Stable wire error code shared between IPC frames, PAL traits, and core services.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    NotFound = 1,
    PermissionDenied = 2,
    AlreadyExists = 3,
    InvalidInput = 4,
    Io = 5,
    TimedOut = 6,
    BrokenPipe = 7,
    WouldBlock = 8,
    PowerCut = 9,
    Unavailable = 10,
    CorruptFrame = 11,
    Internal = 12,
}

/// Canonical Kest error type.
pub type Error = ErrorCode;

/// Convenience result alias using [`Error`].
pub type Result<T> = core::result::Result<T, Error>;

impl ErrorCode {
    /// Convert this error code into its stable `u16` wire representation.
    #[inline]
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    /// Decode a `u16` wire code into an [`ErrorCode`].
    #[inline]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::NotFound),
            2 => Some(Self::PermissionDenied),
            3 => Some(Self::AlreadyExists),
            4 => Some(Self::InvalidInput),
            5 => Some(Self::Io),
            6 => Some(Self::TimedOut),
            7 => Some(Self::BrokenPipe),
            8 => Some(Self::WouldBlock),
            9 => Some(Self::PowerCut),
            10 => Some(Self::Unavailable),
            11 => Some(Self::CorruptFrame),
            12 => Some(Self::Internal),
            _ => None,
        }
    }

    /// Return this error's canonical [`ErrorCode`].
    #[inline]
    pub const fn code(self) -> Self {
        self
    }

    /// Static human-readable label for this error code.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not found",
            Self::PermissionDenied => "permission denied",
            Self::AlreadyExists => "already exists",
            Self::InvalidInput => "invalid input",
            Self::Io => "i/o error",
            Self::TimedOut => "timed out",
            Self::BrokenPipe => "broken pipe",
            Self::WouldBlock => "would block",
            Self::PowerCut => "power cut",
            Self::Unavailable => "unavailable",
            Self::CorruptFrame => "corrupt frame",
            Self::Internal => "internal error",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::error::Error for ErrorCode {}
