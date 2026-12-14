//! Typed error definitions for `tpm2-core` (`#![no_std]` compatible via `core::error::Error`).

use alloc::string::String;
use alloc::vec::Vec;

/// Convenient result alias using [`TpmError`].
pub type Result<T> = core::result::Result<T, TpmError>;

/// Cryptographic, wire-format, policy, and attestation verification errors returned by `tpm2-core`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TpmError {
    /// Requested PCR index is outside the valid TPM 2.0 bank range (`0..24`).
    #[error("invalid PCR index {index}: expected 0..24")]
    InvalidPcrIndex {
        /// The out-of-range PCR index supplied by the caller or untrusted input.
        index: u32,
    },

    /// A PCR selection mask selected zero PCRs.
    #[error("empty PCR selection: at least one PCR bit in 0..24 must be set")]
    EmptyPcrSelection,

    /// A PCR selection mask had reserved bits (`>= 24`) set.
    #[error("invalid PCR selection mask 0x{mask:08x}: reserved bits above PCR 23 are set")]
    InvalidPcrSelectionMask {
        /// The raw 32-bit selection mask that failed validation.
        mask: u32,
    },

    /// The verifier nonce inside `TPMS_ATTEST.extra_data` did not match the expected nonce.
    #[error("quote verifier nonce mismatch (possible replay or freshness failure)")]
    NonceMismatch,

    /// Strict Ed25519 signature verification failed on a `TPMS_ATTEST` quote.
    #[error("invalid Ed25519 signature on TPM quote")]
    InvalidQuoteSignature,

    /// The quote's PCR selection mask did not match the verifier's required selection.
    #[error("quote PCR selection mismatch: expected 0x{expected:06x}, got 0x{actual:06x}")]
    PcrSelectionMismatch {
        /// Expected 24-bit PCR selection mask.
        expected: u32,
        /// Actual 24-bit PCR selection mask present in the quote.
        actual: u32,
    },

    /// A PCR digest or composite digest did not match the expected hardware-attested value.
    #[error("PCR digest mismatch in {bank} bank (pcr_index={pcr_index:?})")]
    PcrDigestMismatch {
        /// Optional specific PCR index if pinpointed; `None` for a composite digest mismatch.
        pcr_index: Option<u32>,
        /// Name of the hash bank(s) where divergence occurred (`"SHA-256"`, `"SHA-384"`, etc.).
        bank: &'static str,
    },

    /// `TPM2_PolicyPCR` unsealing failed because live PCRs, SRK, or AAD did not match the seal.
    #[error("TPM2_PolicyPCR unseal denied: live PCR policy mismatch or tampered sealed blob")]
    PolicyUnsealDenied,

    /// Authenticated encryption failed while sealing a secret.
    #[error("failed to encrypt sealed secret payload")]
    SealEncryptionFailed,

    /// Event log replay produced PCR values that diverge from the verified hardware TPM quote.
    #[error("TCG event log tampered ({bank} mismatch; mismatched PCRs: {mismatched_pcrs:?})")]
    EventLogTampered {
        /// Specific mismatched PCR indices when pinpointed against an attested PCR snapshot.
        mismatched_pcrs: Vec<u32>,
        /// Hash bank(s) where replay diverged from the verified TPM quote.
        bank: &'static str,
    },

    /// Binary TCG event log ended prematurely while parsing a `TCG_PCR_EVENT2` record.
    #[error(
        "TCG event log truncated at offset {offset}: needed {expected} bytes, only {available} left"
    )]
    EventLogTruncated {
        /// Byte offset where decoding failed.
        offset: usize,
        /// Minimum number of bytes required for the current field or record.
        expected: usize,
        /// Number of bytes actually remaining in the input slice.
        available: usize,
    },

    /// Binary TCG event log contained structurally invalid or hostile fields.
    #[error("malformed TCG event log at offset {offset}: {reason}")]
    EventLogMalformed {
        /// Byte offset where the invalid record started.
        offset: usize,
        /// Static diagnostic reason describing the structural violation.
        reason: &'static str,
    },

    /// `TPMS_ATTEST` magic header did not match `TPM_GENERATED_VALUE` (`0xFF544347`).
    #[error("invalid TPMS_ATTEST magic: expected 0x{expected:08x}, got 0x{actual:08x}")]
    InvalidMagic {
        /// Expected TPM 2.0 generated magic constant (`0xFF544347`).
        expected: u32,
        /// Actual 32-bit magic read from the attestation payload.
        actual: u32,
    },

    /// `TPMS_ATTEST` attestation type did not match `TPM_ST_ATTEST_QUOTE` (`0x8018`).
    #[error("invalid TPMS_ATTEST type: expected 0x{expected:04x}, got 0x{actual:04x}")]
    InvalidAttestType {
        /// Expected attestation type constant (`0x8018`).
        expected: u16,
        /// Actual 16-bit attestation type read from the payload.
        actual: u16,
    },

    /// Binary `TPMS_ATTEST` or wire `TpmQuote` buffer was shorter or longer than expected.
    #[error("truncated or invalid quote buffer: expected {expected} bytes, got {available}")]
    QuoteTruncated {
        /// Exact or minimum required byte length.
        expected: usize,
        /// Actual input byte length supplied.
        available: usize,
    },

    /// Binary `SealedBlob` wire encoding was truncated or carried an invalid header.
    #[error("invalid or truncated sealed blob: expected {expected} bytes, got {available}")]
    SealedBlobTruncated {
        /// Minimum required byte length at the failing parse point.
        expected: usize,
        /// Actual available byte length.
        available: usize,
    },

    /// Cryptographic key parsing, encoding, or validation failed.
    #[error("TPM key error: {0}")]
    KeyError(&'static str),

    /// TCG DICE layer firmware digest or CDI identity drifted from expected reference.
    #[error("TCG DICE identity drift at layer {layer_index} ({layer_name})")]
    DiceIdentityDrift {
        /// Zero-based DICE layer index where drift was detected.
        layer_index: usize,
        /// Human-readable layer identifier (e.g., `"L0-SRTM-PEI"`).
        layer_name: String,
    },

    /// Ed25519 signature verification failed on a TCG DICE layer certificate.
    #[error("invalid TCG DICE Ed25519 signature at layer {layer_index} ({layer_name})")]
    DiceInvalidChainSignature {
        /// Zero-based DICE layer index whose certificate signature failed verification.
        layer_index: usize,
        /// Human-readable layer identifier.
        layer_name: String,
    },

    /// Structural violation in a TCG DICE certificate chain.
    #[error("invalid TCG DICE certificate chain: {0}")]
    DiceInvalidChain(&'static str),

    /// TPM 2.0 `ActivateCredential` or PQ session key decapsulation failed (spoofed AIK, wrong
    /// EK, or tampered ML-KEM-1024 / X25519 / AEAD payload).
    #[error("TPM2_ActivateCredential failed: forged AIK, wrong EK, or tampered PQ credential")]
    CredentialActivationFailed,

    /// Post-quantum hybrid KEM encapsulation or public key validation failed.
    #[error("post-quantum hybrid KEM error: {0}")]
    PqEncapsulationFailed(&'static str),

    /// Requested hardware NV-index counter has not been defined.
    #[error("NV-index 0x{index:08x} is not defined")]
    NvIndexNotDefined {
        /// Undefined 32-bit NV index handle.
        index: u32,
    },

    /// Attempted to define a hardware NV-index counter that already exists.
    #[error("NV-index 0x{index:08x} is already defined")]
    NvIndexAlreadyDefined {
        /// Conflicting 32-bit NV index handle.
        index: u32,
    },

    /// Hardware monotonic NV counter reached `u64::MAX` and cannot increment further.
    #[error("NV-index 0x{index:08x} monotonic counter overflow")]
    NvCounterOverflow {
        /// Overflowing 32-bit NV index handle.
        index: u32,
    },

    /// Attempted to decrement or roll back a monotonic hardware NV counter.
    #[error("NV-index 0x{index:08x} rollback rejected: attempted {attempted} < current {current}")]
    NvRollbackRejected {
        /// Target 32-bit NV index handle.
        index: u32,
        /// Current hardware monotonic counter value.
        current: u64,
        /// Rejected lower value.
        attempted: u64,
    },

    /// Compound `PolicyPCR + PolicyNV` unseal denied because the live monotonic NV counter is
    /// below the policy's required minimum epoch.
    #[error(
        "TPM2_PolicyNV denied on NV-index 0x{index:08x}: live {observed} < required {min_required}"
    )]
    NvPolicyDenied {
        /// Policy-bound 32-bit NV index handle.
        index: u32,
        /// Observed live hardware monotonic counter value.
        observed: u64,
        /// Minimum counter epoch required by the sealed policy.
        min_required: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_core_error<E: core::error::Error>() {}

    #[test]
    fn tpm_error_implements_core_error_in_no_std() {
        assert_core_error::<TpmError>();
        let err = TpmError::InvalidPcrIndex { index: 24 };
        let rendered = alloc::format!("{err}");
        assert!(rendered.contains("24"));
    }
}
