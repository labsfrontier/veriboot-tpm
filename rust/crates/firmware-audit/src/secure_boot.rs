//! UEFI Secure Boot `PK/KEK/db/dbx` keystore, endorsement chain, and anti-rollback verifier.
//!
//! Models the full cryptographic trust hierarchy:
//! - **Platform Key (`PK`)**: Self-signed hardware platform root of trust.
//! - **Key Exchange Keys (`KEK`)**: Authorized by `PK` via strict Ed25519 endorsement.
//! - **Allowed Signature Database (`db`)**: Firmware/OS signing keys authorized by a valid `KEK`.
//! - **Revocation Database (`dbx`)**: Revoked SHA-256/SHA-384 binary digests and key identifiers
//!   catching BlackLotus/BootHole-class compromised signed bootloaders.
//! - **Monotonic Anti-Rollback (`min_svn`)**: Hardware security version floor blocking downgrade
//!   attacks even when an older module carries an otherwise valid signature.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

use crate::spi_image::{
    module_signing_transcript, serde_hex, sha256_digest, sha384_digest, FirmwareModule,
    FirmwareStage, SpiFirmwareImage,
};

const ENDORSEMENT_DOMAIN: &[u8] = b"VERIBOOT-UEFI-KEY-ENDORSEMENT-v1";
const POLICY_PCR7_DOMAIN: &[u8] = b"VERIBOOT-PCR7-SECURE-BOOT-POLICY-v1";

/// Cryptographic signing key pair used for synthetic `PK`, `KEK`, and `db` signing operations.
///
/// Private key material is zeroized automatically on drop and redacted in [`fmt::Debug`].
#[derive(Clone, ZeroizeOnDrop)]
pub struct SigningKeyPair {
    #[zeroize(skip)]
    key_id: String,
    #[zeroize(skip)]
    subject: String,
    signing_key: SigningKey,
}

impl fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyPair")
            .field("key_id", &self.key_id)
            .field("subject", &self.subject)
            .field("public_key_hex", &hex::encode(self.verifying_key_bytes()))
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl SigningKeyPair {
    /// Creates a deterministic Ed25519 signing key pair from a 32-byte seed.
    pub fn from_seed(
        key_id: impl Into<String>,
        subject: impl Into<String>,
        seed: [u8; 32],
    ) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        Self {
            key_id: key_id.into(),
            subject: subject.into(),
            signing_key,
        }
    }

    /// Generates an Ed25519 signing key pair from a cryptographically secure PRNG.
    pub fn generate<R>(key_id: impl Into<String>, subject: impl Into<String>, rng: &mut R) -> Self
    where
        R: RngCore + CryptoRng,
    {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self::from_seed(key_id, subject, seed)
    }

    /// Returns the key identifier.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the human-readable subject description.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Returns the 32-byte Ed25519 public verifying key bytes.
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Produces a deterministic 64-byte Ed25519 signature over `message`.
    pub fn sign_bytes(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    /// Creates a self-signed [`TrustedKeyRecord`] suitable for a Platform Key (`PK`).
    pub fn self_signed_record(&self) -> TrustedKeyRecord {
        let public_key = self.verifying_key_bytes();
        let transcript =
            key_endorsement_transcript("PK", &self.key_id, &self.subject, &public_key, None);
        TrustedKeyRecord {
            key_id: self.key_id.clone(),
            subject: self.subject.clone(),
            public_key,
            endorsed_by: None,
            endorsement_sig: self.sign_bytes(&transcript),
        }
    }

    /// Endorses a subordinate key record (`KEK` endorsed by `PK`, or `db` endorsed by `KEK`).
    pub fn endorse_subordinate(
        &self,
        role: &str,
        subordinate: &SigningKeyPair,
    ) -> TrustedKeyRecord {
        let public_key = subordinate.verifying_key_bytes();
        let transcript = key_endorsement_transcript(
            role,
            &subordinate.key_id,
            &subordinate.subject,
            &public_key,
            Some(&self.key_id),
        );
        TrustedKeyRecord {
            key_id: subordinate.key_id.clone(),
            subject: subordinate.subject.clone(),
            public_key,
            endorsed_by: Some(self.key_id.clone()),
            endorsement_sig: self.sign_bytes(&transcript),
        }
    }

    /// Recomputes digests and signs a [`FirmwareModule`] in place using this key.
    pub fn sign_module(&self, module: &mut FirmwareModule) {
        module.recompute_digests();
        module.signed = true;
        module.signer_key_id = self.key_id.clone();
        let transcript = module_signing_transcript(module);
        module.ed25519_sig = Some(self.sign_bytes(&transcript));
    }
}

/// Public key record stored inside `PK`, `KEK`, or `db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKeyRecord {
    /// Unique identifier for this key (e.g. `"veriboot-db-prod-2026"`).
    pub key_id: String,
    /// Human-readable authority subject label.
    pub subject: String,
    /// Raw 32-byte Ed25519 public key.
    #[serde(
        serialize_with = "serde_hex::serialize_32",
        deserialize_with = "serde_hex::deserialize_32"
    )]
    pub public_key: [u8; 32],
    /// Parent endorsing key identifier (`None` for self-signed `PK`).
    pub endorsed_by: Option<String>,
    /// Ed25519 endorsement signature binding this key to its parent in the trust hierarchy.
    #[serde(
        serialize_with = "serde_hex::serialize_64",
        deserialize_with = "serde_hex::deserialize_64"
    )]
    pub endorsement_sig: [u8; 64],
}

/// Revoked binary digest record stored in UEFI Secure Boot `dbx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedDigestEntry {
    /// Lowercase hexadecimal digest (`64` chars for SHA-256, `96` chars for SHA-384).
    pub digest_hex: String,
    /// Human-readable revocation advisory or CVE classification.
    pub reason: String,
}

/// UEFI Secure Boot revocation database (`dbx`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationDatabase {
    /// Revoked SHA-256 payload digests.
    pub revoked_sha256: Vec<RevokedDigestEntry>,
    /// Revoked SHA-384 payload digests.
    pub revoked_sha384: Vec<RevokedDigestEntry>,
    /// Revoked signing key identifiers.
    pub revoked_key_ids: Vec<String>,
}

impl RevocationDatabase {
    /// Returns the total number of revocation entries across digests and key IDs.
    pub fn total_entries(&self) -> usize {
        self.revoked_sha256.len() + self.revoked_sha384.len() + self.revoked_key_ids.len()
    }

    /// Adds a revoked SHA-256 digest entry to `dbx`.
    pub fn revoke_sha256(&mut self, digest: &[u8; 32], reason: impl Into<String>) {
        self.revoked_sha256.push(RevokedDigestEntry {
            digest_hex: hex::encode(digest),
            reason: reason.into(),
        });
    }

    /// Adds a revoked SHA-384 digest entry to `dbx`.
    pub fn revoke_sha384(&mut self, digest: &[u8; 48], reason: impl Into<String>) {
        self.revoked_sha384.push(RevokedDigestEntry {
            digest_hex: hex::encode(digest),
            reason: reason.into(),
        });
    }

    /// Adds a revoked signing key identifier to `dbx`.
    pub fn revoke_key_id(&mut self, key_id: impl Into<String>) {
        self.revoked_key_ids.push(key_id.into());
    }

    /// Checks whether a module's digests or signer key are revoked in `dbx`.
    pub fn match_revocation(
        &self,
        actual_sha256: &[u8; 32],
        declared_sha256: &[u8; 32],
        actual_sha384: &[u8; 48],
        signer_key_id: &str,
    ) -> Option<String> {
        if !signer_key_id.is_empty() && self.revoked_key_ids.iter().any(|k| k == signer_key_id) {
            return Some(format!("signer key `{signer_key_id}` is revoked in dbx"));
        }

        for entry in &self.revoked_sha256 {
            if let Ok(raw) = hex::decode(&entry.digest_hex) {
                if raw.len() == 32
                    && (bool::from(raw.as_slice().ct_eq(actual_sha256))
                        || bool::from(raw.as_slice().ct_eq(declared_sha256)))
                {
                    return Some(entry.reason.clone());
                }
            }
        }

        for entry in &self.revoked_sha384 {
            if let Ok(raw) = hex::decode(&entry.digest_hex) {
                if raw.len() == 48 && bool::from(raw.as_slice().ct_eq(actual_sha384)) {
                    return Some(entry.reason.clone());
                }
            }
        }

        None
    }
}

/// Complete UEFI Secure Boot keystore (`PK`, `KEK`, `db`, `dbx`) and hardware `min_svn`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureBootKeystore {
    /// Platform Key (`PK`) anchoring the entire trust hierarchy.
    pub platform_key: TrustedKeyRecord,
    /// Key Exchange Keys (`KEK`) endorsed by `PK`.
    pub key_exchange_keys: Vec<TrustedKeyRecord>,
    /// Allowed Signature Database (`db`) keys endorsed by a valid `KEK`.
    pub allowed_db: Vec<TrustedKeyRecord>,
    /// Revoked Signature Database (`dbx`) blocking compromised binaries and keys.
    pub revoked_dbx: RevocationDatabase,
    /// Monotonic hardware anti-rollback minimum security version number (`min_svn`).
    pub min_svn: u32,
}

/// Result of verifying the `PK -> KEK -> db` cryptographic endorsement hierarchy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeystoreChainStatus {
    /// `true` iff `PK` is valid and all configured `KEK` and `db` keys verify cleanly.
    pub valid: bool,
    /// `true` iff the self-signed Platform Key (`PK`) signature is valid.
    pub pk_valid: bool,
    /// Key IDs of valid `KEK` records endorsed by `PK`.
    pub valid_kek_ids: Vec<String>,
    /// Key IDs of valid `db` records endorsed by a valid `KEK` and not revoked in `dbx`.
    pub valid_db_ids: Vec<String>,
    /// Human-readable chain errors (empty when `valid == true`).
    pub errors: Vec<String>,
}

/// Cryptographic Secure Boot verification verdict for a single firmware stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StageVerdict {
    /// Module digests, `db` trust chain, Ed25519 signature, `dbx`, and `min_svn` all passed.
    Verified,
    /// Module is unsigned or lacks an attached Ed25519 signature.
    UnsignedModule,
    /// Module signer key is absent from `db` or fails `PK -> KEK -> db` endorsement.
    UntrustedSigner,
    /// Attached Ed25519 signature failed strict cryptographic verification.
    InvalidSignature,
    /// Module digest or signer key is explicitly revoked in `dbx`.
    RevokedDbx,
    /// Module `security_version` is strictly lower than hardware `min_svn`.
    SvnRollback,
    /// Declared module SHA-256 or SHA-384 digest does not match actual payload bytes.
    HashMismatch,
}

impl StageVerdict {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` verdict code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::UnsignedModule => "UNSIGNED_MODULE",
            Self::UntrustedSigner => "UNTRUSTED_SIGNER",
            Self::InvalidSignature => "INVALID_SIGNATURE",
            Self::RevokedDbx => "REVOKED_DBX",
            Self::SvnRollback => "SVN_ROLLBACK",
            Self::HashMismatch => "HASH_MISMATCH",
        }
    }
}

impl fmt::Display for StageVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-module Secure Boot & anti-rollback verification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleVerificationResult {
    /// Module image name.
    pub module_name: String,
    /// Module GUID in hexadecimal.
    pub guid_hex: String,
    /// Boot phase / execution stage.
    pub stage: FirmwareStage,
    /// Target TPM 2.0 PCR index.
    pub pcr_target: u32,
    /// Security version declared by the module.
    pub security_version: u32,
    /// Effective anti-rollback floor applied during verification.
    pub effective_min_svn: u32,
    /// Signer key identifier declared by the module.
    pub signer_key_id: String,
    /// Primary cryptographic verification verdict.
    pub verdict: StageVerdict,
    /// Full list of all failed checks (empty iff `verdict == StageVerdict::Verified`).
    pub failures: Vec<StageVerdict>,
    /// Revocation reason when `StageVerdict::RevokedDbx` fired.
    pub dbx_match_reason: Option<String>,
    /// Lowercase hex SHA-256 computed over the actual payload bytes.
    pub actual_sha256_hex: String,
    /// Lowercase hex SHA-256 declared in the module header.
    pub declared_sha256_hex: String,
    /// Concise forensic explanation of the verdict.
    pub detail: String,
}

/// Aggregate UEFI Secure Boot verification report across an entire SPI-flash image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureBootReport {
    /// `true` iff the `PK/KEK/db` chain is valid and every firmware stage is `VERIFIED`.
    pub passed: bool,
    /// Detailed `PK -> KEK -> db` trust-chain validation status.
    pub chain_status: KeystoreChainStatus,
    /// Platform Key identifier.
    pub pk_key_id: String,
    /// Number of configured `KEK` records.
    pub kek_count: usize,
    /// Number of configured `db` records.
    pub db_count: usize,
    /// Total number of `dbx` revocation entries.
    pub dbx_count: usize,
    /// Effective anti-rollback `min_svn` floor enforced.
    pub effective_min_svn: u32,
    /// Canonical Secure Boot Policy SHA-256 digest (for TPM `PCR[7]`).
    pub policy_pcr7_sha256: String,
    /// Canonical Secure Boot Policy SHA-384 digest (for TPM `PCR[7]`).
    pub policy_pcr7_sha384: String,
    /// Ordered per-module verification results.
    pub stage_results: Vec<ModuleVerificationResult>,
}

impl SecureBootKeystore {
    /// Computes canonical serialized policy bytes representing `PK/KEK/db/dbx/min_svn`.
    pub fn canonical_policy_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(POLICY_PCR7_DOMAIN);
        encode_key_for_policy(&mut out, "PK", &self.platform_key);
        out.extend_from_slice(&(self.key_exchange_keys.len() as u32).to_le_bytes());
        for kek in &self.key_exchange_keys {
            encode_key_for_policy(&mut out, "KEK", kek);
        }
        out.extend_from_slice(&(self.allowed_db.len() as u32).to_le_bytes());
        for db in &self.allowed_db {
            encode_key_for_policy(&mut out, "db", db);
        }
        out.extend_from_slice(&(self.revoked_dbx.revoked_sha256.len() as u32).to_le_bytes());
        for entry in &self.revoked_dbx.revoked_sha256 {
            out.extend_from_slice(entry.digest_hex.as_bytes());
            out.push(0);
        }
        out.extend_from_slice(&(self.revoked_dbx.revoked_sha384.len() as u32).to_le_bytes());
        for entry in &self.revoked_dbx.revoked_sha384 {
            out.extend_from_slice(entry.digest_hex.as_bytes());
            out.push(0);
        }
        out.extend_from_slice(&(self.revoked_dbx.revoked_key_ids.len() as u32).to_le_bytes());
        for key_id in &self.revoked_dbx.revoked_key_ids {
            out.extend_from_slice(key_id.as_bytes());
            out.push(0);
        }
        out.extend_from_slice(&self.min_svn.to_le_bytes());
        out
    }

    /// Computes the SHA-256 Secure Boot policy digest extended into TPM `PCR[7]`.
    pub fn policy_digest_sha256(&self) -> [u8; 32] {
        sha256_digest(&self.canonical_policy_bytes())
    }

    /// Computes the SHA-384 Secure Boot policy digest extended into TPM `PCR[7]`.
    pub fn policy_digest_sha384(&self) -> [u8; 48] {
        sha384_digest(&self.canonical_policy_bytes())
    }

    /// Verifies the cryptographic `PK -> KEK -> db` endorsement hierarchy using strict Ed25519.
    pub fn verify_trust_chain(&self) -> KeystoreChainStatus {
        let mut errors = Vec::new();
        let mut valid_kek_ids = Vec::new();
        let mut valid_db_ids = Vec::new();

        let pk_vk = match VerifyingKey::from_bytes(&self.platform_key.public_key) {
            Ok(vk) => Some(vk),
            Err(_) => {
                errors.push(format!(
                    "PK `{}` has invalid Ed25519 public key bytes",
                    self.platform_key.key_id
                ));
                None
            }
        };

        let pk_valid = match &pk_vk {
            Some(vk) => {
                let msg = key_endorsement_transcript(
                    "PK",
                    &self.platform_key.key_id,
                    &self.platform_key.subject,
                    &self.platform_key.public_key,
                    None,
                );
                let sig = Signature::from_bytes(&self.platform_key.endorsement_sig);
                if vk.verify_strict(&msg, &sig).is_ok() {
                    true
                } else {
                    errors.push(format!(
                        "PK `{}` failed self-signature verification",
                        self.platform_key.key_id
                    ));
                    false
                }
            }
            None => false,
        };

        let mut verified_keks: Vec<(&TrustedKeyRecord, VerifyingKey)> = Vec::new();
        if let (true, Some(pk_vk)) = (pk_valid, &pk_vk) {
            for kek in &self.key_exchange_keys {
                let expected_parent = kek.endorsed_by.as_deref() == Some(&self.platform_key.key_id);
                if !expected_parent {
                    errors.push(format!(
                        "KEK `{}` is not endorsed by PK `{}`",
                        kek.key_id, self.platform_key.key_id
                    ));
                    continue;
                }
                let msg = key_endorsement_transcript(
                    "KEK",
                    &kek.key_id,
                    &kek.subject,
                    &kek.public_key,
                    kek.endorsed_by.as_deref(),
                );
                let sig = Signature::from_bytes(&kek.endorsement_sig);
                if pk_vk.verify_strict(&msg, &sig).is_err() {
                    errors.push(format!(
                        "KEK `{}` failed PK endorsement signature check",
                        kek.key_id
                    ));
                    continue;
                }
                match VerifyingKey::from_bytes(&kek.public_key) {
                    Ok(kek_vk) => {
                        valid_kek_ids.push(kek.key_id.clone());
                        verified_keks.push((kek, kek_vk));
                    }
                    Err(_) => errors.push(format!(
                        "KEK `{}` contains invalid Ed25519 public key bytes",
                        kek.key_id
                    )),
                }
            }
        }

        for db in &self.allowed_db {
            if self.revoked_dbx.revoked_key_ids.iter().any(|k| k == &db.key_id) {
                errors.push(format!("db key `{}` is revoked in dbx", db.key_id));
                continue;
            }
            let parent = db
                .endorsed_by
                .as_deref()
                .and_then(|pid| verified_keks.iter().find(|(k, _)| k.key_id == pid));
            let Some((_, kek_vk)) = parent else {
                errors.push(format!(
                    "db key `{}` is not endorsed by any verified KEK",
                    db.key_id
                ));
                continue;
            };
            let msg = key_endorsement_transcript(
                "db",
                &db.key_id,
                &db.subject,
                &db.public_key,
                db.endorsed_by.as_deref(),
            );
            let sig = Signature::from_bytes(&db.endorsement_sig);
            if kek_vk.verify_strict(&msg, &sig).is_err() {
                errors.push(format!(
                    "db key `{}` failed KEK endorsement signature check",
                    db.key_id
                ));
                continue;
            }
            if VerifyingKey::from_bytes(&db.public_key).is_ok() {
                valid_db_ids.push(db.key_id.clone());
            } else {
                errors.push(format!(
                    "db key `{}` contains invalid Ed25519 public key bytes",
                    db.key_id
                ));
            }
        }

        let valid = pk_valid
            && !valid_kek_ids.is_empty()
            && !valid_db_ids.is_empty()
            && errors.is_empty();
        KeystoreChainStatus {
            valid,
            pk_valid,
            valid_kek_ids,
            valid_db_ids,
            errors,
        }
    }

    /// Verifies a single [`FirmwareModule`] against `db`, `dbx`, digests, and `effective_min_svn`.
    pub fn verify_module(
        &self,
        module: &FirmwareModule,
        effective_min_svn: u32,
    ) -> ModuleVerificationResult {
        let chain = self.verify_trust_chain();
        self.verify_module_with_chain(module, effective_min_svn, &chain)
    }

    /// Verifies every firmware stage in `image` against `PK/KEK/db/dbx` and `min_svn`.
    pub fn verify_image(&self, image: &SpiFirmwareImage) -> SecureBootReport {
        let chain_status = self.verify_trust_chain();
        let effective_min_svn = self.min_svn.max(image.header.min_security_version);
        let stage_results: Vec<ModuleVerificationResult> = image
            .modules
            .iter()
            .map(|module| self.verify_module_with_chain(module, effective_min_svn, &chain_status))
            .collect();

        let all_verified = !stage_results.is_empty()
            && stage_results
                .iter()
                .all(|res| res.verdict == StageVerdict::Verified);
        let passed = chain_status.valid && all_verified;

        SecureBootReport {
            passed,
            chain_status,
            pk_key_id: self.platform_key.key_id.clone(),
            kek_count: self.key_exchange_keys.len(),
            db_count: self.allowed_db.len(),
            dbx_count: self.revoked_dbx.total_entries(),
            effective_min_svn,
            policy_pcr7_sha256: hex::encode(self.policy_digest_sha256()),
            policy_pcr7_sha384: hex::encode(self.policy_digest_sha384()),
            stage_results,
        }
    }

    fn verify_module_with_chain(
        &self,
        module: &FirmwareModule,
        effective_min_svn: u32,
        chain: &KeystoreChainStatus,
    ) -> ModuleVerificationResult {
        let actual_256 = module.actual_sha256();
        let actual_384 = module.actual_sha384();
        let mut failures = Vec::new();
        let mut details = Vec::new();

        // 1. Constant-time digest consistency check (declared header digests vs actual payload).
        let sha256_ok = bool::from(actual_256.ct_eq(&module.sha256));
        let sha384_ok = bool::from(actual_384.ct_eq(&module.sha384));
        if !sha256_ok || !sha384_ok {
            failures.push(StageVerdict::HashMismatch);
            details.push("payload SHA-256/SHA-384 does not match module header digest".to_owned());
        }

        // 2. Revocation database (`dbx`) check (blocks revoked signed bootloaders).
        let dbx_match_reason = self.revoked_dbx.match_revocation(
            &actual_256,
            &module.sha256,
            &actual_384,
            &module.signer_key_id,
        );
        if let Some(reason) = &dbx_match_reason {
            failures.push(StageVerdict::RevokedDbx);
            details.push(format!("revoked in dbx: {reason}"));
        }

        // 3. Hardware monotonic anti-rollback SVN check.
        if module.security_version < effective_min_svn {
            failures.push(StageVerdict::SvnRollback);
            details.push(format!(
                "module SVN {} is below hardware min_svn {}",
                module.security_version, effective_min_svn
            ));
        }

        // 4. Signature presence, `db` trust-chain membership, and strict Ed25519 verification.
        match (module.signed, module.ed25519_sig) {
            (false, _) | (true, None) => {
                failures.push(StageVerdict::UnsignedModule);
                details.push("module lacks an Ed25519 Secure Boot signature".to_owned());
            }
            (true, Some(sig_bytes)) => {
                let trusted_key = self.allowed_db.iter().find(|rec| {
                    let id_match = rec.key_id == module.signer_key_id;
                    id_match && chain.valid_db_ids.iter().any(|id| id == &rec.key_id)
                });
                match trusted_key {
                    None => {
                        failures.push(StageVerdict::UntrustedSigner);
                        details.push(format!(
                            "signer `{}` is not an endorsed active db key",
                            module.signer_key_id
                        ));
                    }
                    Some(record) => match VerifyingKey::from_bytes(&record.public_key) {
                        Err(_) => {
                            failures.push(StageVerdict::UntrustedSigner);
                            details.push(format!(
                                "db key `{}` contains malformed Ed25519 key bytes",
                                record.key_id
                            ));
                        }
                        Ok(vk) => {
                            let transcript = module_signing_transcript(module);
                            let sig = Signature::from_bytes(&sig_bytes);
                            if vk.verify_strict(&transcript, &sig).is_err() {
                                failures.push(StageVerdict::InvalidSignature);
                                details.push(format!(
                                    "Ed25519 signature verification failed against db key `{}`",
                                    record.key_id
                                ));
                            }
                        }
                    },
                }
            }
        }

        let verdict = select_primary_verdict(&failures);
        let detail = if details.is_empty() {
            format!(
                "verified by endorsed db key `{}` (SVN {} >= min_svn {})",
                module.signer_key_id, module.security_version, effective_min_svn
            )
        } else {
            details.join("; ")
        };

        ModuleVerificationResult {
            module_name: module.name.clone(),
            guid_hex: module.guid_hex.clone(),
            stage: module.stage,
            pcr_target: module.pcr_target,
            security_version: module.security_version,
            effective_min_svn,
            signer_key_id: module.signer_key_id.clone(),
            verdict,
            failures,
            dbx_match_reason,
            actual_sha256_hex: hex::encode(actual_256),
            declared_sha256_hex: hex::encode(module.sha256),
            detail,
        }
    }
}

fn select_primary_verdict(failures: &[StageVerdict]) -> StageVerdict {
    const PRIORITY: [StageVerdict; 6] = [
        StageVerdict::RevokedDbx,
        StageVerdict::UnsignedModule,
        StageVerdict::HashMismatch,
        StageVerdict::InvalidSignature,
        StageVerdict::UntrustedSigner,
        StageVerdict::SvnRollback,
    ];
    for candidate in PRIORITY {
        if failures.contains(&candidate) {
            return candidate;
        }
    }
    StageVerdict::Verified
}

fn key_endorsement_transcript(
    role: &str,
    key_id: &str,
    subject: &str,
    public_key: &[u8; 32],
    endorsed_by: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + key_id.len() + subject.len());
    out.extend_from_slice(ENDORSEMENT_DOMAIN);
    out.push(0);
    out.extend_from_slice(role.as_bytes());
    out.push(0);
    out.extend_from_slice(key_id.as_bytes());
    out.push(0);
    out.extend_from_slice(subject.as_bytes());
    out.push(0);
    out.extend_from_slice(public_key);
    out.push(0);
    if let Some(parent) = endorsed_by {
        out.extend_from_slice(parent.as_bytes());
    }
    out
}

fn encode_key_for_policy(out: &mut Vec<u8>, role: &str, key: &TrustedKeyRecord) {
    out.extend_from_slice(role.as_bytes());
    out.push(0);
    out.extend_from_slice(key.key_id.as_bytes());
    out.push(0);
    out.extend_from_slice(&key.public_key);
    out.extend_from_slice(&key.endorsement_sig);
}

#[cfg(test)]
mod tests {
    use super::{select_primary_verdict, StageVerdict};

    #[test]
    fn primary_verdict_prioritizes_dbx_and_unsigned_over_rollback() {
        assert_eq!(select_primary_verdict(&[]), StageVerdict::Verified);
        assert_eq!(
            select_primary_verdict(&[StageVerdict::SvnRollback, StageVerdict::RevokedDbx]),
            StageVerdict::RevokedDbx
        );
        assert_eq!(
            select_primary_verdict(&[StageVerdict::SvnRollback, StageVerdict::UnsignedModule]),
            StageVerdict::UnsignedModule
        );
    }
}
