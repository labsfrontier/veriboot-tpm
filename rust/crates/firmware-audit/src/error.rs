//! Typed error definitions for `firmware-audit`.

use thiserror::Error;

/// Convenience result alias for `firmware-audit` operations.
pub type Result<T> = std::result::Result<T, FirmwareError>;

/// Errors returned by `firmware-audit` codecs, verifiers, and forensics routines.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FirmwareError {
    /// Binary firmware volume header does not begin with the expected `"FVH1"` magic bytes.
    #[error("invalid firmware volume magic: expected {expected}, found {found}")]
    InvalidMagic {
        /// Expected ASCII magic marker.
        expected: &'static str,
        /// Hex-encoded magic bytes found in the input stream.
        found: String,
    },

    /// Firmware volume header specifies an unsupported wire-format version.
    #[error("unsupported firmware volume version: {version}")]
    UnsupportedVersion {
        /// Unsupported version field read from the binary header.
        version: u16,
    },

    /// Binary image ended before all declared bytes could be read.
    #[error("truncated SPI-flash image while reading {context}: need {needed}B, have {available}B")]
    TruncatedImage {
        /// Parser field or section being decoded when truncation occurred.
        context: &'static str,
        /// Minimum number of bytes required.
        needed: usize,
        /// Remaining bytes available in the input slice.
        available: usize,
    },

    /// Declared `total_size` or trailing byte count does not match the input buffer length.
    #[error("SPI-flash size mismatch: header declared {expected_total}B, input has {actual}B")]
    SizeMismatch {
        /// Total image byte size declared in the firmware volume header.
        expected_total: usize,
        /// Actual byte length of the input slice.
        actual: usize,
    },

    /// Header IEEE CRC-32 checksum verification failed.
    #[error("corrupt firmware volume header CRC-32: expected 0x{expected:08x}, got 0x{actual:08x}")]
    CorruptHeaderCrc {
        /// CRC-32 stored in the firmware volume header.
        expected: u32,
        /// CRC-32 recomputed over the decoded header bytes.
        actual: u32,
    },

    /// Encoded stage discriminator does not correspond to any known [`crate::FirmwareStage`].
    #[error("invalid firmware stage code: {code}")]
    InvalidStageCode {
        /// Unrecognized 1-byte stage tag.
        code: u8,
    },

    /// Header or module field violated structural bounds or invariants.
    #[error("invalid firmware field `{field}`: {reason}")]
    InvalidField {
        /// Field name that failed validation.
        field: &'static str,
        /// Human-readable validation failure reason.
        reason: &'static str,
    },

    /// String field inside the binary SPI-flash image was not valid UTF-8.
    #[error("invalid UTF-8 in firmware field `{field}`")]
    InvalidUtf8 {
        /// Field name containing malformed UTF-8.
        field: &'static str,
    },

    /// Binary image declared a count or length exceeding defensive parser limits.
    #[error("defensive parser limit exceeded for `{field}`: limit {limit}, declared {actual}")]
    LimitExceeded {
        /// Field name exceeding the defensive ceiling.
        field: &'static str,
        /// Configured upper bound.
        limit: usize,
        /// Untrusted value read from the image.
        actual: usize,
    },

    /// Cryptographic key bytes in `PK`, `KEK`, or `db` were malformed.
    #[error("invalid cryptographic key material for `{key_id}`: {reason}")]
    InvalidKeyMaterial {
        /// Identifier of the offending key record.
        key_id: String,
        /// Reason key parsing failed.
        reason: &'static str,
    },

    /// Physical memory region specification was empty or overflowed the 64-bit address space.
    #[error("invalid physical memory region `{label}`: {reason}")]
    InvalidMemoryRegion {
        /// Label of the malformed memory region.
        label: String,
        /// Validation failure reason.
        reason: &'static str,
    },

    /// Requested built-in assurance scenario identifier does not exist.
    #[error("unknown hardware assurance scenario: {0}")]
    UnknownScenario(String),

    /// JSON or report serialization failed.
    #[error("serialization error: {0}")]
    Serialization(String),
}
