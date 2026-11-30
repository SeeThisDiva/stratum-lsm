use std::fmt;
use std::path::PathBuf;

/// Errors that can occur within the LSM-tree storage engine.
#[derive(Debug)]
pub enum StorageError {
    /// A user key exceeded the maximum permitted size limit.
    KeyTooLarge {
        /// The size of the provided key in bytes.
        size: usize,
        /// The maximum allowed key size in bytes.
        limit: usize,
    },
    /// A user value exceeded the maximum permitted size limit.
    ValueTooLarge {
        /// The size of the provided value in bytes.
        size: usize,
        /// The maximum allowed value size in bytes.
        limit: usize,
    },
    /// An underlying I/O error occurred.
    Io(std::io::Error),
    /// A safety or sandboxing guardrail violation occurred.
    Safety(SafetyError),
    /// A CRC32C checksum mismatch was detected.
    CrcMismatch {
        /// Byte offset where mismatch occurred.
        offset: u64,
        /// Checksum value recorded in the log header.
        expected: u32,
        /// Computed checksum value over the payload.
        actual: u32,
    },
    /// An invalid WAL record structure was encountered.
    InvalidRecord {
        /// Byte offset of the invalid record.
        offset: u64,
        /// Description of why the record is invalid.
        reason: String,
    },
    /// The record kind byte in a WAL record is unrecognized.
    InvalidRecordKind(u8),
    /// An SSTable file or block is corrupted or failed verification.
    SstableCorrupted {
        /// Byte offset where corruption was detected.
        offset: u64,
        /// Description of the corruption.
        reason: String,
    },
    /// The database MANIFEST file is corrupted or failed verification.
    ManifestCorrupted {
        /// Description of the manifest corruption.
        reason: String,
    },
    /// A simulated failpoint crash occurred during execution.
    FailpointInjected(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyTooLarge { size, limit } => {
                write!(
                    f,
                    "Key size {} bytes exceeds limit of {} bytes",
                    size, limit
                )
            }
            Self::ValueTooLarge { size, limit } => {
                write!(
                    f,
                    "Value size {} bytes exceeds limit of {} bytes",
                    size, limit
                )
            }
            Self::Io(err) => write!(f, "Storage I/O error: {}", err),
            Self::Safety(err) => write!(f, "Storage safety violation: {}", err),
            Self::CrcMismatch {
                offset,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "CRC32C mismatch at offset {}: stored 0x{:08X}, computed 0x{:08X}",
                    offset, expected, actual
                )
            }
            Self::InvalidRecord { offset, reason } => {
                write!(f, "Invalid WAL record at offset {}: {}", offset, reason)
            }
            Self::InvalidRecordKind(kind) => {
                write!(f, "Invalid WAL record kind byte: 0x{:02X}", kind)
            }
            Self::SstableCorrupted { offset, reason } => {
                write!(f, "SSTable corrupted at offset {}: {}", offset, reason)
            }
            Self::ManifestCorrupted { reason } => {
                write!(f, "Manifest corrupted: {}", reason)
            }
            Self::FailpointInjected(name) => {
                write!(f, "Failpoint injected: {}", name)
            }
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Safety(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for StorageError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<SafetyError> for StorageError {
    fn from(err: SafetyError) -> Self {
        Self::Safety(err)
    }
}

/// Errors relating to safety guardrails, sentinel checks, path validation, and resource caps.
#[derive(Debug)]
pub enum SafetyError {
    /// The scratch sentinel file (`.lsm-scratch`) is missing or invalid.
    MissingSentinel(PathBuf),
    /// A path attempts to resolve outside the scratch directory root.
    PathOutsideScratch(PathBuf),
    /// Directory traversal (`..`) was detected in a requested path.
    PathTraversalDetected(PathBuf),
    /// An absolute path was supplied where a relative scratch subpath was required.
    AbsolutePathRejected(PathBuf),
    /// Scratch storage quota was exceeded.
    QuotaExceeded {
        /// The current total size in bytes.
        current_bytes: u64,
        /// The configured maximum allowed size in bytes.
        max_bytes: u64,
    },
    /// An underlying filesystem I/O error occurred during safety verification.
    Io(std::io::Error),
}

impl fmt::Display for SafetyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSentinel(path) => {
                write!(
                    f,
                    "Missing or invalid scratch sentinel (.lsm-scratch) at: {}",
                    path.display()
                )
            }
            Self::PathOutsideScratch(path) => {
                write!(
                    f,
                    "Path is outside the designated scratch directory root: {}",
                    path.display()
                )
            }
            Self::PathTraversalDetected(path) => {
                write!(
                    f,
                    "Path traversal attempt ('..') detected in path: {}",
                    path.display()
                )
            }
            Self::AbsolutePathRejected(path) => {
                write!(
                    f,
                    "Absolute path rejected; expected relative scratch subpath: {}",
                    path.display()
                )
            }
            Self::QuotaExceeded {
                current_bytes,
                max_bytes,
            } => {
                write!(
                    f,
                    "Scratch directory size quota exceeded: {} bytes (max: {} bytes)",
                    current_bytes, max_bytes
                )
            }
            Self::Io(err) => write!(f, "Safety guardrail I/O error: {}", err),
        }
    }
}

impl std::error::Error for SafetyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for SafetyError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
