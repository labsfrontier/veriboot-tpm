//! RFC 6962 domain-separated **BLAKE3 Merkle Tree + Ed25519 Signed Tree Head (STH)**
//! Transparency Ledger with inclusion, append-only consistency, and tamper verification.

use std::fmt;

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

use crate::error::{CoreResult, VeribootError};
use crate::model::{
    AdmissionDecision, LedgerEntrySummary, LedgerSealReceipt, LedgerVerificationReport,
    MerkleConsistencyProof, MerkleInclusionProof, SignedTreeHead,
};

/// RFC 6962 leaf hash domain-separation prefix byte (`0x00`).
pub const LEAF_DOMAIN_PREFIX: u8 = 0x00;

/// RFC 6962 interior node hash domain-separation prefix byte (`0x01`).
pub const NODE_DOMAIN_PREFIX: u8 = 0x01;

/// Domain-separation prefix bound into every Ed25519 Signed Tree Head transcript.
pub const STH_SIGNATURE_DOMAIN: &[u8] = b"VERIBOOT-LEDGER-STH-v1";

const LEDGER_SIGNER_KDF_CONTEXT: &str = "VERIBOOT-LEDGER-SIGNER-v1";
const MAX_LATEST_ENTRIES_RETURNED: usize = 32;

/// Canonical attestation verdict record sealed as a leaf in the transparency ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerVerdictPayload {
    /// Record kind (`"SCENARIO_ATTESTATION"` or `"FLEET_NODE_ATTESTATION"`).
    pub record_type: String,
    /// RFC 3339 UTC timestamp when the attestation verdict was generated.
    pub timestamp: String,
    /// Host or bare-metal node identifier.
    pub node_id: String,
    /// Security zone or datacenter tag.
    pub zone: String,
    /// Executed scenario slug.
    pub scenario_id: String,
    /// Final zero-trust admission decision (`ADMITTED` or `QUARANTINED`).
    pub decision: AdmissionDecision,
    /// Overall Hardware Assurance Score (`0..=100`).
    pub assurance_score: u8,
    /// Whether the hardware TPM quote verified cleanly.
    pub quote_verified: bool,
    /// Whether the binary TCG Event Log replay matched the hardware quote.
    pub event_log_verified: bool,
    /// Whether `TPM2_PolicyPCR` unsealed the classified mission key.
    pub key_unsealed: bool,
    /// Quoted SHA-256 PCR composite digest (64-char hex).
    pub quote_composite_sha256_hex: String,
    /// Audited SPI-flash image BLAKE3 digest (64-char hex).
    pub image_blake3_hex: String,
}

/// Ed25519 transparency ledger signing key with automatic zeroization and `[REDACTED]` `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct LedgerSigner {
    signing_key: SigningKey,
}

impl LedgerSigner {
    /// Derives a deterministic [`LedgerSigner`] from a 32-byte seed using BLAKE3 KDF.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let derived = blake3::derive_key(LEDGER_SIGNER_KDF_CONTEXT, &seed);
        Self {
            signing_key: SigningKey::from_bytes(&derived),
        }
    }

    /// Derives a deterministic [`LedgerSigner`] from a `u64` seed.
    #[must_use]
    pub fn from_u64_seed(seed: u64) -> Self {
        let mut raw = [0u8; 32];
        raw[..8].copy_from_slice(&seed.to_le_bytes());
        Self::from_seed(raw)
    }

    /// Returns the raw 32-byte Ed25519 public verifying key.
    #[must_use]
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns the 64-character lowercase hex-encoded Ed25519 public verifying key.
    #[must_use]
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying_key_bytes())
    }

    /// Signs a tree head checkpoint over `(tree_size, root_hash, timestamp_ms)`.
    #[must_use]
    pub fn sign_tree_head(
        &self,
        tree_size: usize,
        root_hash: &[u8; 32],
        now: DateTime<Utc>,
    ) -> SignedTreeHead {
        let timestamp_ms = now.timestamp_millis();
        let transcript = sth_transcript(tree_size, root_hash, timestamp_ms);
        let sig = self.signing_key.sign(&transcript).to_bytes();
        SignedTreeHead {
            tree_size,
            root_hash: hex::encode(root_hash),
            timestamp_ms,
            timestamp: now.to_rfc3339(),
            signer_public_key_hex: self.verifying_key_hex(),
            signature_hex: hex::encode(sig),
        }
    }
}

impl fmt::Debug for LedgerSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LedgerSigner")
            .field("public_key_hex", &self.verifying_key_hex())
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

/// Computes the canonical RFC 6962 empty-tree hash `BLAKE3("")`.
#[must_use]
pub fn hash_empty() -> [u8; 32] {
    *blake3::hash(b"").as_bytes()
}

/// Computes the RFC 6962 domain-separated leaf hash `BLAKE3(0x00 || leaf_data)`.
#[must_use]
pub fn hash_leaf(leaf_data: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[LEAF_DOMAIN_PREFIX]);
    hasher.update(leaf_data);
    *hasher.finalize().as_bytes()
}

/// Computes the RFC 6962 domain-separated interior node hash `BLAKE3(0x01 || left || right)`.
#[must_use]
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[NODE_DOMAIN_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Compares two 32-byte digests in constant time using `subtle::ConstantTimeEq`.
#[must_use]
pub fn ct_hash_eq(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {
    bool::from(lhs.ct_eq(rhs))
}

/// Computes the RFC 6962 Merkle Tree Hash `MTH(D[0..n])` over pre-hashed leaves.
#[must_use]
pub fn compute_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    match leaf_hashes.len() {
        0 => hash_empty(),
        1 => leaf_hashes[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = compute_merkle_root(&leaf_hashes[..k]);
            let right = compute_merkle_root(&leaf_hashes[k..]);
            hash_node(&left, &right)
        }
    }
}

/// Generates an RFC 6962 Merkle inclusion proof (`PATH(leaf_index, D[0..n])`).
///
/// # Errors
///
/// Returns [`VeribootError::Ledger`] if `leaf_hashes` is empty or `leaf_index` is out of bounds.
pub fn build_inclusion_proof(
    leaf_hashes: &[[u8; 32]],
    leaf_index: usize,
) -> CoreResult<MerkleInclusionProof> {
    if leaf_index >= leaf_hashes.len() {
        return Err(VeribootError::Ledger(format!(
            "leaf index {leaf_index} out of range for tree size {}",
            leaf_hashes.len()
        )));
    }
    let mut path = Vec::new();
    collect_inclusion_path(leaf_hashes, leaf_index, &mut path);
    Ok(MerkleInclusionProof {
        leaf_index,
        tree_size: leaf_hashes.len(),
        leaf_hash: hex::encode(leaf_hashes[leaf_index]),
        audit_path: path.into_iter().map(hex::encode).collect(),
    })
}

/// Verifies an RFC 6962 inclusion proof against `leaf_data` and `expected_root` in constant time.
#[must_use]
pub fn verify_inclusion_proof(
    leaf_data: &[u8],
    proof: &MerkleInclusionProof,
    expected_root: &[u8; 32],
) -> bool {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return false;
    }
    let computed_leaf = hash_leaf(leaf_data);
    let Ok(proof_leaf) = decode_hash_hex(&proof.leaf_hash) else {
        return false;
    };
    if !ct_hash_eq(&computed_leaf, &proof_leaf) {
        return false;
    }

    let mut fn_idx = proof.leaf_index;
    let mut sn_idx = proof.tree_size - 1;
    let mut acc = computed_leaf;

    for sibling_hex in &proof.audit_path {
        if sn_idx == 0 {
            return false;
        }
        let Ok(sibling) = decode_hash_hex(sibling_hex) else {
            return false;
        };
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            acc = hash_node(&sibling, &acc);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            acc = hash_node(&acc, &sibling);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    sn_idx == 0 && ct_hash_eq(&acc, expected_root)
}

/// Generates an RFC 6962 append-only consistency proof between `first_size` and `second_size`.
///
/// # Errors
///
/// Returns [`VeribootError::Ledger`] if `first_size > second_size` or
/// `second_size > leaf_hashes.len()`.
pub fn build_consistency_proof(
    leaf_hashes: &[[u8; 32]],
    first_size: usize,
    second_size: usize,
) -> CoreResult<MerkleConsistencyProof> {
    if first_size > second_size || second_size > leaf_hashes.len() {
        return Err(VeribootError::Ledger(format!(
            "invalid consistency bounds ({first_size} -> {second_size}) for tree size {}",
            leaf_hashes.len()
        )));
    }
    let first_root = compute_merkle_root(&leaf_hashes[..first_size]);
    let second_root = compute_merkle_root(&leaf_hashes[..second_size]);
    let mut nodes = Vec::new();
    if first_size > 0 && first_size < second_size {
        let slice = &leaf_hashes[..second_size];
        collect_consistency_subproof(first_size, slice, true, &mut nodes);
    }
    Ok(MerkleConsistencyProof {
        first_size,
        second_size,
        first_root: hex::encode(first_root),
        second_root: hex::encode(second_root),
        proof_hashes: nodes.into_iter().map(hex::encode).collect(),
    })
}

/// Verifies an RFC 6962 Merkle consistency proof in constant time.
#[must_use]
pub fn verify_consistency_proof(proof: &MerkleConsistencyProof) -> bool {
    if proof.first_size > proof.second_size {
        return false;
    }
    let Ok(first_root) = decode_hash_hex(&proof.first_root) else {
        return false;
    };
    let Ok(second_root) = decode_hash_hex(&proof.second_root) else {
        return false;
    };
    if proof.first_size == 0 {
        return proof.proof_hashes.is_empty() && ct_hash_eq(&first_root, &hash_empty());
    }
    if proof.first_size == proof.second_size {
        return proof.proof_hashes.is_empty() && ct_hash_eq(&first_root, &second_root);
    }

    let mut decoded_hashes = Vec::with_capacity(proof.proof_hashes.len());
    for h in &proof.proof_hashes {
        let Ok(bytes) = decode_hash_hex(h) else {
            return false;
        };
        decoded_hashes.push(bytes);
    }
    if decoded_hashes.is_empty() {
        return false;
    }

    let mut node = proof.first_size - 1;
    let mut last_node = proof.second_size - 1;
    while (node & 1) == 1 {
        node >>= 1;
        last_node >>= 1;
    }

    let (mut fn_hash, mut sn_hash, start_idx) = if proof.first_size.is_power_of_two() {
        (first_root, first_root, 0usize)
    } else {
        (decoded_hashes[0], decoded_hashes[0], 1usize)
    };

    for sibling in &decoded_hashes[start_idx..] {
        if last_node == 0 {
            return false;
        }
        if (node & 1) == 1 || node == last_node {
            fn_hash = hash_node(sibling, &fn_hash);
            sn_hash = hash_node(sibling, &sn_hash);
            while (node & 1) == 0 && node != 0 {
                node >>= 1;
                last_node >>= 1;
            }
        } else {
            sn_hash = hash_node(&sn_hash, sibling);
        }
        node >>= 1;
        last_node >>= 1;
    }

    last_node == 0
        && ct_hash_eq(&fn_hash, &first_root)
        && ct_hash_eq(&sn_hash, &second_root)
}

/// Verifies the strict Ed25519 signature of a [`SignedTreeHead`].
#[must_use]
pub fn verify_sth_signature(sth: &SignedTreeHead) -> bool {
    let Ok(pk_bytes) = decode_hash_hex(&sth.signer_public_key_hex) else {
        return false;
    };
    let Ok(root_bytes) = decode_hash_hex(&sth.root_hash) else {
        return false;
    };
    let Ok(sig_vec) = hex::decode(&sth.signature_hex) else {
        return false;
    };
    let Ok(sig_bytes): Result<[u8; 64], _> = sig_vec.try_into() else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_bytes);
    let transcript = sth_transcript(sth.tree_size, &root_bytes, sth.timestamp_ms);
    verifying_key.verify_strict(&transcript, &signature).is_ok()
}

/// Stored internal record inside [`TransparencyLedger`].
#[derive(Debug, Clone)]
struct StoredLedgerRecord {
    canonical_bytes: Vec<u8>,
    leaf_hash: [u8; 32],
    payload: LedgerVerdictPayload,
}

/// Append-only RFC 6962 BLAKE3/Ed25519 transparency ledger sealing every attestation verdict.
pub struct TransparencyLedger {
    signer: LedgerSigner,
    records: Vec<StoredLedgerRecord>,
    leaf_hashes: Vec<[u8; 32]>,
    sth_history: Vec<SignedTreeHead>,
}

impl fmt::Debug for TransparencyLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransparencyLedger")
            .field("signer", &self.signer)
            .field("tree_size", &self.records.len())
            .field("root_hash", &self.root_hash_hex())
            .finish()
    }
}

impl TransparencyLedger {
    /// Creates a fresh empty transparency ledger keyed deterministically from `seed`.
    #[must_use]
    pub fn with_seed(seed: u64) -> Self {
        let signer = LedgerSigner::from_u64_seed(seed);
        let initial_sth = signer.sign_tree_head(0, &hash_empty(), Utc::now());
        Self {
            signer,
            records: Vec::new(),
            leaf_hashes: Vec::new(),
            sth_history: vec![initial_sth],
        }
    }

    /// Resets the ledger to an empty tree while retaining the ledger's Ed25519 signing identity.
    pub fn reset(&mut self) {
        self.records.clear();
        self.leaf_hashes.clear();
        let initial_sth = self.signer.sign_tree_head(0, &hash_empty(), Utc::now());
        self.sth_history.clear();
        self.sth_history.push(initial_sth);
    }

    /// Returns the number of sealed attestation verdicts in the ledger.
    #[must_use]
    pub fn tree_size(&self) -> usize {
        self.records.len()
    }

    /// Returns the current 32-byte RFC 6962 BLAKE3 Merkle root digest.
    #[must_use]
    pub fn root_hash(&self) -> [u8; 32] {
        compute_merkle_root(&self.leaf_hashes)
    }

    /// Returns the current 64-character lowercase hex RFC 6962 BLAKE3 Merkle root.
    #[must_use]
    pub fn root_hash_hex(&self) -> String {
        hex::encode(self.root_hash())
    }

    /// Returns the Ed25519 public verifying key of this ledger (64-char hex).
    #[must_use]
    pub fn signer_public_key_hex(&self) -> String {
        self.signer.verifying_key_hex()
    }

    /// Returns the latest Ed25519 Signed Tree Head (STH).
    #[must_use]
    pub fn latest_sth(&self) -> SignedTreeHead {
        match self.sth_history.last() {
            Some(sth) => sth.clone(),
            None => self
                .signer
                .sign_tree_head(self.tree_size(), &self.root_hash(), Utc::now()),
        }
    }

    /// Appends and cryptographically seals `payload`, returning its inclusion proof and STH.
    ///
    /// # Errors
    ///
    /// Returns [`VeribootError::Json`] if canonical serialization fails or
    /// [`VeribootError::Ledger`] if inclusion proof construction fails.
    pub fn append_verdict(
        &mut self,
        payload: LedgerVerdictPayload,
    ) -> CoreResult<LedgerSealReceipt> {
        let canonical_bytes = serde_json::to_vec(&payload)?;
        let leaf_hash = hash_leaf(&canonical_bytes);
        let leaf_index = self.records.len();

        self.records.push(StoredLedgerRecord {
            canonical_bytes,
            leaf_hash,
            payload,
        });
        self.leaf_hashes.push(leaf_hash);

        let tree_size = self.records.len();
        let root = compute_merkle_root(&self.leaf_hashes);
        let sth = self.signer.sign_tree_head(tree_size, &root, Utc::now());
        self.sth_history.push(sth.clone());
        let inclusion_proof = build_inclusion_proof(&self.leaf_hashes, leaf_index)?;

        Ok(LedgerSealReceipt {
            leaf_index,
            leaf_hash: hex::encode(leaf_hash),
            tree_size,
            root_hash: hex::encode(root),
            inclusion_proof,
            sth,
        })
    }

    /// Builds an inclusion proof for `leaf_index` against the current ledger root.
    ///
    /// # Errors
    ///
    /// Returns [`VeribootError::Ledger`] if `leaf_index` is out of range.
    pub fn inclusion_proof(&self, leaf_index: usize) -> CoreResult<MerkleInclusionProof> {
        build_inclusion_proof(&self.leaf_hashes, leaf_index)
    }

    /// Builds a consistency proof between `first_size` and `second_size` over current leaves.
    ///
    /// # Errors
    ///
    /// Returns [`VeribootError::Ledger`] if bounds are invalid.
    pub fn consistency_proof(
        &self,
        first_size: usize,
        second_size: usize,
    ) -> CoreResult<MerkleConsistencyProof> {
        build_consistency_proof(&self.leaf_hashes, first_size, second_size)
    }

    /// Returns the raw canonical leaf payload bytes for `leaf_index`, if present.
    #[must_use]
    pub fn leaf_canonical_bytes(&self, leaf_index: usize) -> Option<&[u8]> {
        let rec = self.records.get(leaf_index)?;
        Some(rec.canonical_bytes.as_slice())
    }

    /// Runs full cryptographic verification of the ledger:
    /// 1. Re-hashes every stored canonical record byte buffer and recomputes the Merkle root.
    /// 2. Verifies strict Ed25519 signatures on all recorded Signed Tree Head checkpoints.
    /// 3. Builds and verifies RFC 6962 inclusion proofs for every leaf.
    /// 4. Builds and verifies RFC 6962 append-only consistency proofs across STH checkpoints.
    #[must_use]
    pub fn verify_full(&self) -> LedgerVerificationReport {
        let now = Utc::now().to_rfc3339();
        let latest_sth = self.latest_sth();
        let mut errors = Vec::new();

        // 1. Recompute leaf hashes directly from stored canonical payload bytes.
        let mut recomputed_leaves = Vec::with_capacity(self.records.len());
        let mut leaf_integrity_ok = true;
        for (idx, rec) in self.records.iter().enumerate() {
            let h = hash_leaf(&rec.canonical_bytes);
            if !ct_hash_eq(&h, &rec.leaf_hash) {
                leaf_integrity_ok = false;
                errors.push(format!("leaf {idx} payload hash diverged from stored leaf_hash"));
            }
            recomputed_leaves.push(h);
        }
        let recomputed_root = compute_merkle_root(&recomputed_leaves);
        let sth_root_matches = decode_hash_hex(&latest_sth.root_hash)
            .map(|sth_root| ct_hash_eq(&recomputed_root, &sth_root))
            .unwrap_or(false);
        let tree_size_matches = latest_sth.tree_size == self.records.len();
        let merkle_root_valid = leaf_integrity_ok && sth_root_matches && tree_size_matches;
        if !merkle_root_valid && errors.is_empty() {
            errors.push("recomputed Merkle root does not match latest STH".to_owned());
        }

        // 2. Strict Ed25519 verification on latest + all historical STH checkpoints.
        let mut signature_valid = verify_sth_signature(&latest_sth);
        for (idx, sth) in self.sth_history.iter().enumerate() {
            if !verify_sth_signature(sth) {
                signature_valid = false;
                errors.push(format!(
                    "STH checkpoint {idx} (size={}) failed strict Ed25519 verification",
                    sth.tree_size
                ));
            }
        }

        // 3. Exhaustive RFC 6962 inclusion proofs for every stored leaf.
        let mut all_inclusion_proofs_valid = true;
        for (idx, rec) in self.records.iter().enumerate() {
            match build_inclusion_proof(&recomputed_leaves, idx) {
                Ok(proof) => {
                    if !verify_inclusion_proof(&rec.canonical_bytes, &proof, &recomputed_root) {
                        all_inclusion_proofs_valid = false;
                        errors.push(format!("inclusion proof failed for leaf {idx}"));
                    }
                }
                Err(err) => {
                    all_inclusion_proofs_valid = false;
                    errors.push(format!("inclusion proof build failed for leaf {idx}: {err}"));
                }
            }
        }

        // 4. Exhaustive RFC 6962 append-only consistency proofs across consecutive STHs.
        let mut consistency_valid = true;
        for pair in self.sth_history.windows(2) {
            let prev = &pair[0];
            let next = &pair[1];
            match build_consistency_proof(&recomputed_leaves, prev.tree_size, next.tree_size) {
                Ok(proof) => {
                    let roots_match = proof.first_root == prev.root_hash
                        && proof.second_root == next.root_hash;
                    if !roots_match || !verify_consistency_proof(&proof) {
                        consistency_valid = false;
                        errors.push(format!(
                            "consistency proof failed between sizes {} and {}",
                            prev.tree_size, next.tree_size
                        ));
                    }
                }
                Err(err) => {
                    consistency_valid = false;
                    errors.push(format!(
                        "consistency proof build failed ({}->{}): {err}",
                        prev.tree_size, next.tree_size
                    ));
                }
            }
        }

        let start = self
            .records
            .len()
            .saturating_sub(MAX_LATEST_ENTRIES_RETURNED);
        let latest_entries: Vec<LedgerEntrySummary> = self.records[start..]
            .iter()
            .enumerate()
            .map(|(offset, rec)| LedgerEntrySummary {
                leaf_index: start + offset,
                leaf_hash: hex::encode(rec.leaf_hash),
                timestamp: rec.payload.timestamp.clone(),
                record_type: rec.payload.record_type.clone(),
                node_id: rec.payload.node_id.clone(),
                zone: rec.payload.zone.clone(),
                scenario_id: rec.payload.scenario_id.clone(),
                decision: rec.payload.decision,
                assurance_score: rec.payload.assurance_score,
                quote_composite_sha256_hex: rec.payload.quote_composite_sha256_hex.clone(),
            })
            .collect();

        let valid =
            signature_valid && merkle_root_valid && all_inclusion_proofs_valid && consistency_valid;
        let error = if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        };

        LedgerVerificationReport {
            valid,
            tree_size: self.records.len(),
            root_hash: hex::encode(recomputed_root),
            signer_public_key_hex: latest_sth.signer_public_key_hex,
            signature_hex: latest_sth.signature_hex,
            signature_valid,
            merkle_root_valid,
            all_inclusion_proofs_valid,
            consistency_valid,
            verified_entries: self.records.len(),
            sth_checkpoints_verified: self.sth_history.len(),
            latest_entries,
            timestamp: now,
            error,
        }
    }

    /// Deliberately mutates one byte of a stored leaf's canonical bytes to verify tamper
    /// detection in defensive self-tests and security audits.
    ///
    /// # Errors
    ///
    /// Returns [`VeribootError::Ledger`] if `leaf_index` is out of range or has empty bytes.
    pub fn simulate_leaf_tamper(&mut self, leaf_index: usize) -> CoreResult<()> {
        let Some(rec) = self.records.get_mut(leaf_index) else {
            return Err(VeribootError::Ledger(format!(
                "cannot simulate tamper: leaf index {leaf_index} out of range"
            )));
        };
        let Some(first_byte) = rec.canonical_bytes.first_mut() else {
            return Err(VeribootError::Ledger(
                "cannot simulate tamper: empty canonical record".to_owned(),
            ));
        };
        *first_byte ^= 0xFF;
        Ok(())
    }
}

fn sth_transcript(tree_size: usize, root_hash: &[u8; 32], timestamp_ms: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(STH_SIGNATURE_DOMAIN.len() + 8 + 32 + 8);
    out.extend_from_slice(STH_SIGNATURE_DOMAIN);
    out.extend_from_slice(&(tree_size as u64).to_be_bytes());
    out.extend_from_slice(root_hash);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out
}

fn decode_hash_hex(hex_str: &str) -> Result<[u8; 32], ()> {
    let raw = hex::decode(hex_str).map_err(|_| ())?;
    raw.try_into().map_err(|_| ())
}

const fn largest_power_of_two_less_than(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

fn collect_inclusion_path(leaf_hashes: &[[u8; 32]], leaf_index: usize, out: &mut Vec<[u8; 32]>) {
    let n = leaf_hashes.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if leaf_index < k {
        collect_inclusion_path(&leaf_hashes[..k], leaf_index, out);
        out.push(compute_merkle_root(&leaf_hashes[k..]));
    } else {
        collect_inclusion_path(&leaf_hashes[k..], leaf_index - k, out);
        out.push(compute_merkle_root(&leaf_hashes[..k]));
    }
}

fn collect_consistency_subproof(
    first_size: usize,
    leaf_hashes: &[[u8; 32]],
    complete_subtree: bool,
    out: &mut Vec<[u8; 32]>,
) {
    let n = leaf_hashes.len();
    if first_size == n {
        if !complete_subtree {
            out.push(compute_merkle_root(leaf_hashes));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if first_size <= k {
        collect_consistency_subproof(first_size, &leaf_hashes[..k], complete_subtree, out);
        out.push(compute_merkle_root(&leaf_hashes[k..]));
    } else {
        collect_consistency_subproof(first_size - k, &leaf_hashes[k..], false, out);
        out.push(compute_merkle_root(&leaf_hashes[..k]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(idx: usize) -> LedgerVerdictPayload {
        LedgerVerdictPayload {
            record_type: "SCENARIO_ATTESTATION".to_owned(),
            timestamp: "2026-12-14T00:00:00Z".to_owned(),
            node_id: format!("enclave-{idx:02}"),
            zone: "DC-EAST-1".to_owned(),
            scenario_id: "healthy-measured-boot".to_owned(),
            decision: AdmissionDecision::Admitted,
            assurance_score: 100,
            quote_verified: true,
            event_log_verified: true,
            key_unsealed: true,
            quote_composite_sha256_hex: "00".repeat(32),
            image_blake3_hex: "11".repeat(32),
        }
    }

    #[test]
    fn merkle_inclusion_and_consistency_hold_across_sizes_one_to_twelve() -> CoreResult<()> {
        let mut ledger = TransparencyLedger::with_seed(2026);
        for i in 1..=12 {
            let receipt = ledger.append_verdict(sample_payload(i))?;
            assert_eq!(receipt.tree_size, i);
            let raw = ledger
                .leaf_canonical_bytes(receipt.leaf_index)
                .ok_or_else(|| VeribootError::Ledger("missing leaf bytes".to_owned()))?;
            let root = ledger.root_hash();
            assert!(verify_inclusion_proof(raw, &receipt.inclusion_proof, &root));
            assert!(verify_sth_signature(&receipt.sth));
        }
        for first in 0..=12 {
            for second in first..=12 {
                let proof = ledger.consistency_proof(first, second)?;
                assert!(verify_consistency_proof(&proof));
            }
        }
        let report = ledger.verify_full();
        assert!(report.valid);
        assert_eq!(report.tree_size, 12);
        Ok(())
    }
}
