//! Unified [`SoftTpm2`] stateful hardware Root-of-Trust emulator combining dual-bank PCRs,
//! persistent hardware key hierarchy (`EK`, `AIK`, `SRK`), `TPMS_ATTEST` quote signing,
//! `TPM2_PolicyPCR` sealing/unsealing, TCG binary event logging, and power-cycle reboot semantics.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

use crate::credential::{
    activate_credential_with_keys, decapsulate_pq_session_key, ActivatedCredential, CredentialBlob,
    PqEkKeyPair, PqEkPublicKey, PqSessionCiphertext, PqSessionKey,
};
use crate::dice::{
    derive_dice_identity, DiceCertChain, DiceLayerInput, DiceProvisionedIdentity, DicePublicKey,
};
use crate::error::{Result, TpmError};
use crate::eventlog::{TcgPcrEvent2, EVENT_RECORD_HEADER_LEN, EV_NO_ACTION, MAX_EVENT_LOG_RECORDS};
use crate::nv::{
    seal_with_nv_policy_and_nonce, unseal_with_nv_policy, NvCounterBank, NvCounterEntry,
    NvSealedBlob, PolicyPcrNv,
};
use crate::pcr::{PcrBank, PcrSelection, PcrSnapshot, SHA256_DIGEST_LEN, SHA384_DIGEST_LEN};
use crate::quote::{
    generate_quote, AikPublicKey, EkPublicKey, QuoteContext, TpmKeyHierarchy, TpmQuote,
};
use crate::seal::{seal_with_nonce, unseal, PcrPolicy, SealedBlob, UnsealedSecret, SEAL_NONCE_LEN};
use crate::serde_bytes;

/// Default emulated TPM 2.0 hardware firmware version (`TPM 2.0 rev 1.0`).
pub const DEFAULT_TPM_FIRMWARE_VERSION: u64 = 0x0002_0000_0001_0000;

const INITIAL_CLOCK_MS: u64 = 1_000;
const NONCE_RNG_KDF_CONTEXT: &str = "VERIBOOT-TPM2-NONCE-RNG-v1";

/// Stateful software emulation of a discrete TPM 2.0 Hardware Root of Trust.
///
/// Persistent NV state (`EK`, `AIK`, `SRK`, `firmware_version`, `reset_count`, `clock_ms`)
/// survives [`SoftTpm2::reset_reboot`], while volatile measured-boot state (`PCR[0..23]` across
/// both SHA-256 and SHA-384 banks and the TCG binary event log) resets cleanly on every reboot.
pub struct SoftTpm2 {
    keys: TpmKeyHierarchy,
    pcrs: PcrBank,
    nv: NvCounterBank,
    event_log: Vec<TcgPcrEvent2>,
    clock_ms: u64,
    reset_count: u32,
    firmware_version: u64,
    nonce_rng: ChaCha20Rng,
    seal_counter: u64,
}

impl SoftTpm2 {
    /// Provisions a deterministic [`SoftTpm2`] instance from a 32-byte hardware seed using
    /// [`DEFAULT_TPM_FIRMWARE_VERSION`].
    #[must_use]
    pub fn new_seeded(seed: [u8; 32]) -> Self {
        Self::new_seeded_with_firmware(seed, DEFAULT_TPM_FIRMWARE_VERSION)
    }

    /// Provisions a deterministic [`SoftTpm2`] instance with an explicit `firmware_version`.
    #[must_use]
    pub fn new_seeded_with_firmware(seed: [u8; 32], firmware_version: u64) -> Self {
        let keys = TpmKeyHierarchy::from_seed(seed);
        let nonce_seed = blake3::derive_key(NONCE_RNG_KDF_CONTEXT, &seed);
        let nonce_rng = ChaCha20Rng::from_seed(nonce_seed);
        Self {
            keys,
            pcrs: PcrBank::new(),
            nv: NvCounterBank::with_standard_counters(),
            event_log: Vec::new(),
            clock_ms: INITIAL_CLOCK_MS,
            reset_count: 1,
            firmware_version,
            nonce_rng,
            seal_counter: 0,
        }
    }

    /// Returns the public Endorsement Key (`EK`) of this TPM.
    #[must_use]
    pub fn ek_public_key(&self) -> EkPublicKey {
        self.keys.ek().verifying_key()
    }

    /// Returns the Post-Quantum Hybrid (`ML-KEM-1024 + X25519`) Endorsement Public Key.
    #[must_use]
    pub fn pq_ek_public_key(&self) -> PqEkPublicKey {
        self.keys.pq_ek_public()
    }

    /// Borrows the private Post-Quantum Hybrid (`ML-KEM-1024 + X25519`) Endorsement Keypair.
    #[must_use]
    pub const fn pq_ek_keypair(&self) -> &PqEkKeyPair {
        self.keys.pq_ek()
    }

    /// Returns the public TCG DICE root `DeviceIdKey` derived from this TPM's silicon `UDS`.
    #[must_use]
    pub fn dice_device_id_public(&self) -> DicePublicKey {
        self.keys.dice_device_id_public()
    }

    /// Derives the complete layered TCG DICE identity ([`DiceCertChain`] + leaf `AliasKey`) from
    /// this TPM's silicon-fused `UDS` across `layers`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::DiceInvalidChain`] if `layers` is empty.
    pub fn derive_dice_identity(
        &self,
        layers: &[DiceLayerInput],
    ) -> Result<DiceProvisionedIdentity> {
        derive_dice_identity(self.keys.uds(), layers)
    }

    /// Derives and returns only the signed public [`DiceCertChain`] across `layers`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::DiceInvalidChain`] if `layers` is empty.
    pub fn derive_dice_chain(&self, layers: &[DiceLayerInput]) -> Result<DiceCertChain> {
        Ok(self.derive_dice_identity(layers)?.chain)
    }

    /// Executes TPM 2.0 `ActivateCredential` using this TPM's private `ML-KEM-1024 + X25519` EK
    /// and local `AIK_pub`, recovering the challenge secret only if `AIK` genuinely resides here.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::CredentialActivationFailed`] on spoofed AIK, wrong EK, or tampering.
    pub fn activate_credential(&self, blob: &CredentialBlob) -> Result<ActivatedCredential> {
        activate_credential_with_keys(self.keys.pq_ek(), &self.aik_public_key(), blob)
    }

    /// Decapsulates a post-attestation quantum-safe [`PqSessionCiphertext`] using this TPM's
    /// private `ML-KEM-1024 + X25519` Endorsement Key.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::CredentialActivationFailed`] on wrong EK or tampered ciphertext.
    pub fn decapsulate_pq_session_key(&self, ct: &PqSessionCiphertext) -> Result<PqSessionKey> {
        decapsulate_pq_session_key(self, ct)
    }

    /// Returns the public Attestation Identity Key (`AIK`) used to verify quotes from this TPM.
    #[must_use]
    pub fn aik_public_key(&self) -> AikPublicKey {
        self.keys.aik().verifying_key()
    }

    /// Returns the 32-byte `qualified_signer_id` binding `AIK` to `EK`.
    #[must_use]
    pub const fn qualified_signer_id(&self) -> [u8; 32] {
        self.keys.qualified_signer_id()
    }

    /// Returns the monotonic internal TPM clock in milliseconds.
    #[must_use]
    pub const fn clock_ms(&self) -> u64 {
        self.clock_ms
    }

    /// Returns the persistent reboot / power-cycle reset counter.
    #[must_use]
    pub const fn reset_count(&self) -> u32 {
        self.reset_count
    }

    /// Returns the hardware TPM firmware version identifier.
    #[must_use]
    pub const fn firmware_version(&self) -> u64 {
        self.firmware_version
    }

    /// Advances the internal TPM clock monotonically by `delta_ms` milliseconds.
    pub fn advance_clock_ms(&mut self, delta_ms: u64) {
        self.clock_ms = self.clock_ms.saturating_add(delta_ms);
    }

    /// Borrows the live dual-bank [`PcrBank`].
    #[must_use]
    pub const fn pcr_bank(&self) -> &PcrBank {
        &self.pcrs
    }

    /// Captures an immutable snapshot of all 24 dual-bank PCR registers.
    #[must_use]
    pub const fn pcr_snapshot(&self) -> PcrSnapshot {
        self.pcrs.snapshot()
    }

    /// Borrows the recorded [`TcgPcrEvent2`] entries for the current boot cycle.
    #[must_use]
    pub fn event_log(&self) -> &[TcgPcrEvent2] {
        &self.event_log
    }

    /// Serializes the current boot cycle's TCG event log into its canonical binary
    /// `TCG_PCR_EVENT2` byte stream.
    #[must_use]
    pub fn event_log_bytes(&self) -> Vec<u8> {
        let mut total = 0usize;
        for ev in &self.event_log {
            let rec_len = EVENT_RECORD_HEADER_LEN.saturating_add(ev.event_desc.len());
            total = total.saturating_add(rec_len);
        }
        let mut out = Vec::with_capacity(total);
        for ev in &self.event_log {
            let desc_len = match u32::try_from(ev.event_desc.len()) {
                Ok(len) => len,
                Err(_) => continue,
            };
            out.extend_from_slice(&ev.pcr_index.to_le_bytes());
            out.extend_from_slice(&ev.event_type.to_le_bytes());
            out.extend_from_slice(&ev.sha256_digest);
            out.extend_from_slice(&ev.sha384_digest);
            out.extend_from_slice(&desc_len.to_le_bytes());
            out.extend_from_slice(&ev.event_desc);
        }
        out
    }

    /// Measures `measurement_data` into both SHA-256 and SHA-384 banks for `PCR[pcr_index]` and
    /// appends the corresponding [`TcgPcrEvent2`] record to the boot event log.
    ///
    /// Per the TCG PC Client Specification, [`EV_NO_ACTION`] records are logged without extending
    /// any PCR register.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `pcr_index >= 24`, or
    /// [`TpmError::EventLogMalformed`] if `event_desc` or total event count exceeds bounds.
    pub fn extend_with_event(
        &mut self,
        pcr_index: u32,
        event_type: u32,
        measurement_data: &[u8],
        event_desc: impl Into<Vec<u8>>,
    ) -> Result<TcgPcrEvent2> {
        if self.event_log.len() >= MAX_EVENT_LOG_RECORDS {
            return Err(TpmError::EventLogMalformed {
                offset: self.event_log.len(),
                reason: "TPM event log capacity reached",
            });
        }
        let event =
            TcgPcrEvent2::from_measurement(pcr_index, event_type, measurement_data, event_desc)?;
        if event_type != EV_NO_ACTION {
            let _ = self
                .pcrs
                .extend_dual(pcr_index, &event.sha256_digest, &event.sha384_digest)?;
        }
        self.clock_ms = self.clock_ms.saturating_add(1);
        self.event_log.push(event.clone());
        Ok(event)
    }

    /// Extends both SHA-256 and SHA-384 banks using precomputed digests and appends the
    /// corresponding [`TcgPcrEvent2`] record to the boot event log.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `pcr_index >= 24`, or
    /// [`TpmError::EventLogMalformed`] if `event_desc` or total event count exceeds bounds.
    pub fn extend_digests_with_event(
        &mut self,
        pcr_index: u32,
        event_type: u32,
        sha256_digest: [u8; SHA256_DIGEST_LEN],
        sha384_digest: [u8; SHA384_DIGEST_LEN],
        event_desc: impl Into<Vec<u8>>,
    ) -> Result<TcgPcrEvent2> {
        if self.event_log.len() >= MAX_EVENT_LOG_RECORDS {
            return Err(TpmError::EventLogMalformed {
                offset: self.event_log.len(),
                reason: "TPM event log capacity reached",
            });
        }
        let event = TcgPcrEvent2::from_digests(
            pcr_index,
            event_type,
            sha256_digest,
            sha384_digest,
            event_desc,
        )?;
        if event_type != EV_NO_ACTION {
            let _ = self
                .pcrs
                .extend_dual(pcr_index, &event.sha256_digest, &event.sha384_digest)?;
        }
        self.clock_ms = self.clock_ms.saturating_add(1);
        self.event_log.push(event.clone());
        Ok(event)
    }

    /// Extends hardware PCRs directly **without** recording an event log entry (used for testing
    /// and defensive simulation of OS event-log omission / spoofing desyncs).
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `pcr_index >= 24`.
    pub fn extend_raw_without_log(
        &mut self,
        pcr_index: u32,
        sha256_digest: [u8; SHA256_DIGEST_LEN],
        sha384_digest: [u8; SHA384_DIGEST_LEN],
    ) -> Result<([u8; SHA256_DIGEST_LEN], [u8; SHA384_DIGEST_LEN])> {
        let updated = self
            .pcrs
            .extend_dual(pcr_index, &sha256_digest, &sha384_digest)?;
        self.clock_ms = self.clock_ms.saturating_add(1);
        Ok(updated)
    }

    /// Produces a hardware-signed [`TpmQuote`] attesting the selected PCRs bound to
    /// `verifier_nonce`.
    #[must_use]
    pub fn quote(&self, selection: PcrSelection, verifier_nonce: [u8; 32]) -> TpmQuote {
        generate_quote(
            &self.pcrs,
            self.keys.aik(),
            selection,
            QuoteContext {
                qualified_signer_id: self.keys.qualified_signer_id(),
                verifier_nonce,
                clock_ms: self.clock_ms,
                reset_count: self.reset_count,
                firmware_version: self.firmware_version,
            },
        )
    }

    /// Seals `plaintext` under an explicit `TPM2_PolicyPCR` `policy`, binding a unique fresh
    /// 96-bit ChaCha20-Poly1305 nonce and policy metadata as AAD.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::SealEncryptionFailed`] if encryption or metadata bounds checks fail.
    pub fn seal_secret(
        &mut self,
        policy: &PcrPolicy,
        label: impl Into<String>,
        plaintext: &[u8],
    ) -> Result<SealedBlob> {
        let nonce = self.next_seal_nonce();
        seal_with_nonce(self.keys.srk(), policy, label, plaintext, nonce)
    }

    /// Captures the current live PCR state for `selection` as a [`PcrPolicy`] and seals
    /// `plaintext` to it.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::SealEncryptionFailed`] if encryption or metadata bounds checks fail.
    pub fn seal_secret_to_current_pcrs(
        &mut self,
        selection: PcrSelection,
        label: impl Into<String>,
        plaintext: &[u8],
    ) -> Result<SealedBlob> {
        let policy = PcrPolicy::from_bank(&self.pcrs, selection);
        self.seal_secret(&policy, label, plaintext)
    }

    /// Attempts to unseal `blob` using this TPM's hardware `SRK` and **current live PCRs**.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::PolicyUnsealDenied`] if the live PCR composite digest does not match
    /// the sealed policy or if the blob/AAD has been tampered with.
    pub fn unseal_secret(&self, blob: &SealedBlob) -> Result<UnsealedSecret> {
        unseal(self.keys.srk(), &self.pcrs, blob)
    }

    /// Defines a new persistent monotonic NV-Index counter (`TPM2_NV_DefineSpace`).
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvIndexAlreadyDefined`] if `index` already exists.
    pub fn nv_define_space(
        &mut self,
        index: u32,
        label: impl Into<String>,
        initial_value: u64,
    ) -> Result<NvCounterEntry> {
        self.nv.nv_define_space(index, label, initial_value)
    }

    /// Monotonically increments the persistent NV-Index counter at `index` (`TPM2_NV_Increment`).
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvIndexNotDefined`] or [`TpmError::NvCounterOverflow`].
    pub fn nv_increment(&mut self, index: u32) -> Result<u64> {
        self.nv.nv_increment(index)
    }

    /// Advances the persistent NV-Index counter at `index` forward to `target`, strictly
    /// rejecting any rollback (`target < current`).
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvIndexNotDefined`] or [`TpmError::NvRollbackRejected`].
    pub fn nv_advance_to(&mut self, index: u32, target: u64) -> Result<u64> {
        self.nv.nv_advance_to(index, target)
    }

    /// Reads the current value of the persistent NV-Index counter at `index` (`TPM2_NV_Read`).
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvIndexNotDefined`] if `index` is undefined.
    pub fn nv_read(&self, index: u32) -> Result<u64> {
        self.nv.nv_read(index)
    }

    /// Returns a deterministic snapshot of all defined persistent NV counters.
    #[must_use]
    pub fn nv_snapshot(&self) -> Vec<NvCounterEntry> {
        self.nv.snapshot()
    }

    /// Borrows the persistent hardware [`NvCounterBank`].
    #[must_use]
    pub const fn nv_bank(&self) -> &NvCounterBank {
        &self.nv
    }

    /// Seals `plaintext` under a compound `TPM2_PolicyPCR + TPM2_PolicyNV` [`PolicyPcrNv`].
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::SealEncryptionFailed`] if encryption or metadata bounds checks fail.
    pub fn seal_secret_with_nv_policy(
        &mut self,
        policy: &PolicyPcrNv,
        label: impl Into<String>,
        plaintext: &[u8],
    ) -> Result<NvSealedBlob> {
        let nonce = self.next_seal_nonce();
        seal_with_nv_policy_and_nonce(self.keys.srk(), policy, label, plaintext, nonce)
    }

    /// Captures the current live PCRs for `selection` and current live NV counter at `nv_index`,
    /// sealing `plaintext` under the resulting compound [`PolicyPcrNv`].
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvIndexNotDefined`] if `nv_index` is undefined, or
    /// [`TpmError::SealEncryptionFailed`] on encryption failure.
    pub fn seal_secret_to_current_pcrs_and_nv(
        &mut self,
        selection: PcrSelection,
        nv_index: u32,
        label: impl Into<String>,
        plaintext: &[u8],
    ) -> Result<NvSealedBlob> {
        let policy = PolicyPcrNv::from_live(&self.pcrs, selection, &self.nv, nv_index)?;
        self.seal_secret_with_nv_policy(&policy, label, plaintext)
    }

    /// Unseals an [`NvSealedBlob`] against this TPM's **live PCRs** and **live persistent NV
    /// counters**.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvPolicyDenied`] if `live_nv < min_required_nv`,
    /// [`TpmError::NvIndexNotDefined`] if the NV index is absent, or
    /// [`TpmError::PolicyUnsealDenied`] if PCRs diverged or the blob was tampered with.
    pub fn unseal_secret_with_nv_policy(&self, blob: &NvSealedBlob) -> Result<UnsealedSecret> {
        unseal_with_nv_policy(self.keys.srk(), &self.pcrs, &self.nv, blob)
    }

    /// Simulates a hardware platform reboot (`TPM2_Startup(TPM_SU_CLEAR)`):
    ///
    /// - Resets all 24 SHA-256 and SHA-384 PCR registers to zero
    /// - Clears the volatile TCG event log
    /// - Increments `reset_count` monotonically
    /// - Preserves persistent hardware keys (`EK`, `PQ-EK`, `AIK`, `SRK`, `UDS`),
    ///   `firmware_version`, and all persistent monotonic NV-Index counters
    pub fn reset_reboot(&mut self) {
        self.pcrs.reset();
        self.event_log.clear();
        self.reset_count = self.reset_count.saturating_add(1);
        self.clock_ms = self.clock_ms.saturating_add(10);
    }

    fn next_seal_nonce(&mut self) -> [u8; SEAL_NONCE_LEN] {
        let mut raw = [0u8; SEAL_NONCE_LEN];
        self.nonce_rng.fill_bytes(&mut raw);
        let counter_bytes = self.seal_counter.to_be_bytes();
        self.seal_counter = self.seal_counter.saturating_add(1);
        for idx in 0..8 {
            raw[idx + 4] ^= counter_bytes[idx];
        }
        raw
    }
}

impl fmt::Debug for SoftTpm2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftTpm2")
            .field("ek_public_key", &self.ek_public_key().to_hex())
            .field("pq_ek_fingerprint", &self.pq_ek_public_key().fingerprint_hex())
            .field("aik_public_key", &self.aik_public_key().to_hex())
            .field("dice_device_id_pub", &self.dice_device_id_public().to_hex())
            .field(
                "qualified_signer_id",
                &serde_bytes::to_hex_string(&self.qualified_signer_id()),
            )
            .field("clock_ms", &self.clock_ms)
            .field("reset_count", &self.reset_count)
            .field("firmware_version", &self.firmware_version)
            .field("event_log_len", &self.event_log.len())
            .field("nv_counters", &self.nv.len())
            .field("keys", &"[REDACTED]")
            .field("nonce_rng", &"[REDACTED]")
            .finish()
    }
}
