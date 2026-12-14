#![no_std]
#![forbid(unsafe_code)]
//! `tpm2-core` — Strict `#![no_std]` Hardware Root-of-Trust & TPM 2.0 Measured-Boot,
//! Dual-Bank PCR Quote, TCG DICE Layered Identity, Post-Quantum `ML-KEM-1024 + X25519` Hybrid EK
//! `MakeCredential`/`ActivateCredential`, Monotonic NV `PolicyPCR + PolicyNV` Sealing, and TCG
//! Event-Log Verification Library.
//!
//! Designed for high-assurance defensive firmware attestation and measured-boot verification
//! with zero `unsafe` code, zero `.unwrap()` / `.expect()` / `panic!` paths, constant-time
//! digest/nonce comparisons, and automatic zeroization + `[REDACTED]` `Debug` on all secrets.
//!
//! # Architecture
//!
//! - [`pcr`]: Dual-bank `PCR[0..23]` registers (**SHA-256** 32B & **SHA-384** 48B), exact
//!   TPM 2.0 extend chain `PCR_new = H(PCR_old || digest)`, 24-bit [`PcrSelection`] bitmaps,
//!   composite digests, constant-time comparison, and TCG PC Client PCR role metadata.
//! - [`quote`]: Persistent hardware key hierarchy (`EK`, `PQ-EK`, `AIK`, `SRK`, `UDS`),
//!   canonical 174-byte `TPMS_ATTEST` binary serialization (`0xFF544347`, `0x8018`), and
//!   stateless strict Ed25519 quote verification blocking replay and tamper attacks.
//! - [`seal`]: `TPM2_PolicyPCR` ChaCha20-Poly1305 secret sealing bound to
//!   `SHA-256("TPM2-POLICY-PCR-SEAL-v1" || SRK || selection || composite_sha256)` with
//!   policy-authenticated AAD and zero-leakage `PolicyUnsealDenied` failure semantics.
//! - [`nv`]: Persistent hardware monotonic NV-Index counters (`NV_DefineSpace` / `NV_Increment`
//!   / `NV_Read`) surviving reboots and compound `PolicyPCR + PolicyNV` anti-rollback sealing.
//! - [`dice`]: TCG DICE layered hardware identity deriving `CDI_0 -> CDI_1 -> CDI_2` via
//!   HKDF-SHA256 from silicon-fused `UDS` and issuing chained Ed25519 `AliasKey` certificates
//!   catching 1-bit firmware identity drift.
//! - [`credential`]: Post-Quantum Hybrid Endorsement Key (**NIST FIPS 203 `ML-KEM-1024` +
//!   `X25519`**), TPM 2.0 `MakeCredential` / `ActivateCredential` hardware-residency proof, and
//!   post-attestation quantum-safe session key provisioning.
//! - [`eventlog`]: Bounds-checked binary `TCG_PCR_EVENT2` codec, zero-initialized dual-bank
//!   replay engine, and hardware-quote consistency auditor with exact per-PCR diff pinpointing.
//! - [`tpm`]: Unified [`SoftTpm2`] stateful hardware Root-of-Trust emulator with reboot semantics.
//! - [`error`]: Typed `#![no_std]` [`TpmError`] enum implementing `core::error::Error`.
//!
//! # Quick Start
//!
//! ```
//! use tpm2_core::{
//!     replay_and_verify, verify_quote, PcrSelection, SoftTpm2, EV_IPL, EV_S_CRTM_CONTENTS,
//! };
//!
//! # fn main() -> tpm2_core::Result<()> {
//! let mut tpm = SoftTpm2::new_seeded([0x42; 32]);
//! tpm.extend_with_event(0, EV_S_CRTM_CONTENTS, b"UEFI-CRTM-v1", b"SRTM")?;
//! tpm.extend_with_event(8, EV_IPL, b"linux-kernel-6.12", b"OS Kernel")?;
//!
//! let selection = PcrSelection::from_indices(&[0, 8])?;
//! let sealed = tpm.seal_secret_to_current_pcrs(selection, "fde-master-key", b"TOP-SECRET-KEY")?;
//! let unsealed = tpm.unseal_secret(&sealed)?;
//! assert_eq!(unsealed.as_bytes(), b"TOP-SECRET-KEY");
//!
//! let nonce = [0xA5; 32];
//! let quote = tpm.quote(selection, nonce);
//! let verified = verify_quote(&quote, &tpm.aik_public_key(), &nonce, selection)?;
//! let report = replay_and_verify(&tpm.event_log_bytes(), &verified)?;
//! assert!(report.sha256_matched && report.sha384_matched);
//! # Ok(())
//! # }
//! ```

extern crate alloc;

pub mod credential;
pub mod dice;
pub mod error;
pub mod eventlog;
pub mod nv;
pub mod pcr;
pub mod quote;
pub mod seal;
mod serde_bytes;
pub mod tpm;

pub use credential::{
    activate_credential, activate_credential_with_keys, compute_aik_name,
    decapsulate_pq_session_key, make_credential, provision_pq_session_key, ActivatedCredential,
    CredentialBlob, PqEkKeyPair, PqEkPublicKey, PqSessionCiphertext, PqSessionKey,
    MAX_CREDENTIAL_SECRET_LEN, ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN, PQ_CREDENTIAL_NONCE_LEN,
    PQ_SESSION_KEY_LEN, X25519_KEY_LEN,
};
pub use dice::{
    combine_stage_digests, compare_dice_chains, derive_alias_key, derive_cdi, derive_device_id_key,
    derive_dice_identity, standard_boot_layers, verify_dice_chain, CdiSecret, DiceCertChain,
    DiceKeyPair, DiceLayerCert, DiceLayerDiff, DiceLayerInput, DiceProvisionedIdentity,
    DicePublicKey, DiceVerificationReport, UdsSecret, DICE_LAYER_0_NAME, DICE_LAYER_1_NAME,
    DICE_LAYER_2_NAME,
};
pub use error::{Result, TpmError};
pub use eventlog::{
    audit_event_log_against_snapshot, decode_event_log, encode_event_log, encode_event_record,
    event_type_name, replay_and_verify, replay_and_verify_with_snapshot, replay_event_log,
    EventLogAudit, EventLogReplayReport, TcgPcrEvent2, EVENT_RECORD_HEADER_LEN, EV_ACTION,
    EV_EFI_BOOT_SERVICES_APPLICATION, EV_EFI_BOOT_SERVICES_DRIVER, EV_EFI_GPT_EVENT,
    EV_EFI_RUNTIME_SERVICES_DRIVER, EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_BOOT,
    EV_EFI_VARIABLE_DRIVER_CONFIG, EV_IPL, EV_NO_ACTION, EV_POST_CODE, EV_PREBOOT_CERT,
    EV_SEPARATOR, EV_S_CRTM_CONTENTS, EV_S_CRTM_VERSION, MAX_EVENT_DESC_LEN,
    MAX_EVENT_LOG_RECORDS,
};
pub use nv::{
    seal_with_nv_policy_and_nonce, unseal_with_nv_policy, NvCounterBank, NvCounterEntry,
    NvSealedBlob, PolicyPcrNv, MAX_NV_INDICES, NV_IDX_BOOT_EPOCH, NV_IDX_MIN_SVN,
    NV_IDX_POLICY_EPOCH, NV_SEALED_BLOB_VERSION,
};
pub use pcr::{
    ct_eq_bytes, ct_eq_sha256, ct_eq_sha384, diff_pcr_snapshots, hash_measurement_dual,
    pcr_role_description, validate_pcr_index, PcrBank, PcrDiff, PcrHashAlg, PcrRegisterEntry,
    PcrSelection, PcrSnapshot, PCR_COUNT, SHA256_DIGEST_LEN, SHA384_DIGEST_LEN, VALID_PCR_MASK,
};
pub use quote::{
    generate_quote, verify_quote, AikKeyPair, AikPublicKey, EkKeyPair, EkPublicKey, QuoteContext,
    SrkSecret, TpmKeyHierarchy, TpmQuote, TpmsAttest, VerifiedQuote, TPM2_GENERATED_VALUE,
    TPM2_ST_ATTEST_QUOTE, TPMS_ATTEST_BINARY_LEN, TPM_QUOTE_WIRE_LEN,
};
pub use seal::{
    seal_with_nonce, unseal, unseal_with_snapshot, PcrPolicy, SealedBlob, UnsealedSecret,
    MAX_SEAL_CIPHERTEXT_LEN, MAX_SEAL_LABEL_LEN, SEALED_BLOB_MAGIC, SEALED_BLOB_VERSION,
    SEAL_NONCE_LEN,
};
pub use tpm::{SoftTpm2, DEFAULT_TPM_FIRMWARE_VERSION};
