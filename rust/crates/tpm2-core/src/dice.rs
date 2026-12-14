//! TCG DICE (Device Identifier Composition Engine) Layered Hardware Identity.
//!
//! Derives hardware-bound Compound Device Identifiers (`CDI_0 -> CDI_1 -> CDI_2`) via RFC 5869
//! HKDF-SHA256 starting from a silicon-fused 32-byte Unique Device Secret (`UdsSecret`), issues
//! chained Ed25519 Alias Key certificates (`DeviceIdKey -> AliasKey_0 -> AliasKey_1 ->
//! AliasKey_2`), and verifies that even a single 1-bit firmware modification shifts `CDI` and
//! causes deterministic [`TpmError::DiceIdentityDrift`].

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, TpmError};
use crate::pcr::{ct_eq_sha256, SHA256_DIGEST_LEN};
use crate::serde_bytes;

/// Standard TCG DICE Layer 0 name (`SecRom + PeiCore`).
pub const DICE_LAYER_0_NAME: &str = "L0-SRTM-PEI";
/// Standard TCG DICE Layer 1 name (`DxeDriver + OptionRom + Bootloader`).
pub const DICE_LAYER_1_NAME: &str = "L1-DXE-OPROM-BOOT";
/// Standard TCG DICE Layer 2 name (`OsKernel + Initramfs`).
pub const DICE_LAYER_2_NAME: &str = "L2-KERNEL-INITRAMFS";

const DICE_DEVICE_ID_SALT: &[u8] = b"TCG-DICE-DEVICE-ID-KEY-v1";
const DICE_DEVICE_ID_INFO: &[u8] = b"DeviceID";
const DICE_CDI_SALT: &[u8] = b"TCG-DICE-CDI-DERIVE-v1";
const DICE_ALIAS_SALT: &[u8] = b"TCG-DICE-ALIAS-KEY-v1";
const DICE_CDI_FP_DOMAIN: &[u8] = b"TCG-DICE-CDI-FINGERPRINT-v1";
const DICE_CERT_DOMAIN: &[u8] = b"TCG-DICE-CERT-v1";
const DICE_STAGE_COMBINE_DOMAIN: &[u8] = b"TCG-DICE-STAGE-COMBINE-v1";

/// Hardware-fused 32-byte Unique Device Secret (`UDS`) rooting the TCG DICE hierarchy.
///
/// Automatically zeroized on drop and redacted in `Debug` output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UdsSecret([u8; 32]);

impl UdsSecret {
    /// Wraps a raw 32-byte silicon Unique Device Secret.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw 32-byte UDS material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for UdsSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UdsSecret([REDACTED])")
    }
}

/// Layered Compound Device Identifier (`CDI_k`) derived from the parent secret (`UDS` or
/// `CDI_{k-1}`) and the SHA-256 measurement digest of boot layer `k`.
///
/// Automatically zeroized on drop and redacted in `Debug` output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CdiSecret([u8; 32]);

impl CdiSecret {
    /// Returns a non-secret 32-byte public commitment to this `CDI` suitable for binding into
    /// a [`DiceLayerCert`] without ever exposing the raw `CDI` secret.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; SHA256_DIGEST_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(DICE_CDI_FP_DOMAIN);
        hasher.update(self.0);
        hasher.finalize().into()
    }

    /// Borrows the raw 32-byte `CDI` secret material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for CdiSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CdiSecret([REDACTED])")
    }
}

/// Public Ed25519 key for a TCG DICE root (`DeviceIdKey`) or layered `AliasKey`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DicePublicKey(#[serde(with = "serde_bytes::bytes32")] [u8; 32]);

impl DicePublicKey {
    /// Constructs a validated [`DicePublicKey`] from 32 compressed Ed25519 public key bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::KeyError`] if the bytes do not represent a valid Ed25519 point.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self> {
        let _ = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| TpmError::KeyError("invalid Ed25519 DICE public key"))?;
        Ok(Self(bytes))
    }

    /// Borrows the raw 32-byte Ed25519 public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the public key as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        serde_bytes::to_hex_string(&self.0)
    }

    /// Verifies a strict Ed25519 signature over `message`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::KeyError`] if the public key is malformed, or
    /// [`TpmError::InvalidQuoteSignature`] if verification fails.
    pub fn verify_strict(&self, message: &[u8], signature: &[u8; 64]) -> Result<()> {
        let vk = VerifyingKey::from_bytes(&self.0)
            .map_err(|_| TpmError::KeyError("invalid Ed25519 DICE public key"))?;
        let sig = Signature::from_bytes(signature);
        vk.verify_strict(message, &sig)
            .map_err(|_| TpmError::InvalidQuoteSignature)
    }
}

impl fmt::Debug for DicePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DicePublicKey")
            .field(&self.to_hex())
            .finish()
    }
}

/// Ed25519 keypair representing either the root `DeviceIdKey` or a derived `AliasKey_k`.
///
/// Automatically zeroized on drop and redacted in `Debug` output.
pub struct DiceKeyPair {
    role: String,
    signing_key: SigningKey,
}

impl ZeroizeOnDrop for DiceKeyPair {}

impl DiceKeyPair {
    fn from_secret(role: impl Into<String>, secret: &[u8; 32]) -> Self {
        Self {
            role: role.into(),
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    /// Returns the human-readable role label of this keypair (e.g. `"DeviceIdKey"`).
    #[must_use]
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Returns the public [`DicePublicKey`].
    #[must_use]
    pub fn verifying_key(&self) -> DicePublicKey {
        DicePublicKey(self.signing_key.verifying_key().to_bytes())
    }

    /// Signs `message` deterministically with Ed25519.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }
}

impl fmt::Debug for DiceKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiceKeyPair")
            .field("role", &self.role)
            .field("public_key", &self.verifying_key().to_hex())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

/// Input measurement describing a single TCG DICE boot layer (`L0`, `L1`, `L2`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiceLayerInput {
    /// Human-readable layer name (e.g., [`DICE_LAYER_0_NAME`]).
    pub layer_name: String,
    /// Combined SHA-256 digest of all firmware/OS components executing in this layer.
    #[serde(with = "serde_bytes::bytes32")]
    pub fw_digest_sha256: [u8; SHA256_DIGEST_LEN],
    /// Security Version Number (`SVN`) attested for this layer.
    pub svn: u32,
}

impl DiceLayerInput {
    /// Creates a [`DiceLayerInput`] from an already computed layer digest.
    #[must_use]
    pub fn new(
        layer_name: impl Into<String>,
        fw_digest_sha256: [u8; SHA256_DIGEST_LEN],
        svn: u32,
    ) -> Self {
        Self {
            layer_name: layer_name.into(),
            fw_digest_sha256,
            svn,
        }
    }

    /// Hashes each raw stage payload with SHA-256 and combines them deterministically into a
    /// single layer measurement digest.
    #[must_use]
    pub fn from_stage_payloads(
        layer_name: impl Into<String>,
        stage_payloads: &[&[u8]],
        svn: u32,
    ) -> Self {
        let mut stage_digests = Vec::with_capacity(stage_payloads.len());
        for payload in stage_payloads {
            let d: [u8; SHA256_DIGEST_LEN] = Sha256::digest(payload).into();
            stage_digests.push(d);
        }
        let combined = combine_stage_digests(&stage_digests);
        Self::new(layer_name, combined, svn)
    }
}

/// Combines an ordered slice of stage SHA-256 digests into a single domain-separated DICE layer
/// digest: `SHA-256("TCG-DICE-STAGE-COMBINE-v1" || d_0 || d_1 || ...)`.
#[must_use]
pub fn combine_stage_digests(digests: &[[u8; SHA256_DIGEST_LEN]]) -> [u8; SHA256_DIGEST_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(DICE_STAGE_COMBINE_DOMAIN);
    for digest in digests {
        hasher.update(digest);
    }
    hasher.finalize().into()
}

/// Builds the canonical 3-layer TCG DICE measured-boot input vector:
/// - `L0`: `H(SecRom + PeiCore)` -> `CDI_0`
/// - `L1`: `H(DxeDriver + OptionRom + Bootloader)` -> `CDI_1`
/// - `L2`: `H(OsKernel + Initramfs)` -> `CDI_2`
#[must_use]
pub fn standard_boot_layers(
    sec_pei_digest: [u8; SHA256_DIGEST_LEN],
    dxe_oprom_boot_digest: [u8; SHA256_DIGEST_LEN],
    kernel_initramfs_digest: [u8; SHA256_DIGEST_LEN],
    svns: [u32; 3],
) -> Vec<DiceLayerInput> {
    alloc::vec![
        DiceLayerInput::new(DICE_LAYER_0_NAME, sec_pei_digest, svns[0]),
        DiceLayerInput::new(DICE_LAYER_1_NAME, dxe_oprom_boot_digest, svns[1]),
        DiceLayerInput::new(DICE_LAYER_2_NAME, kernel_initramfs_digest, svns[2]),
    ]
}

/// Signed TCG DICE layer certificate binding `layer_name`, `fw_digest_sha256`,
/// `cdi_fingerprint`, `subject_pub_key`, and `svn` under the parent layer's Ed25519 key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiceLayerCert {
    /// Zero-based layer index (`0`, `1`, `2`, ...).
    pub layer_index: u32,
    /// Human-readable layer identifier.
    pub layer_name: String,
    /// SHA-256 measurement digest of the firmware/software executing at this layer.
    #[serde(with = "serde_bytes::bytes32")]
    pub fw_digest_sha256: [u8; SHA256_DIGEST_LEN],
    /// Public SHA-256 fingerprint of this layer's `CDI` secret.
    #[serde(with = "serde_bytes::bytes32")]
    pub cdi_fingerprint: [u8; SHA256_DIGEST_LEN],
    /// Parent signing key (`DeviceIdKey` for layer 0, `AliasKey_{k-1}` for layer `k > 0`).
    pub issuer_pub_key: DicePublicKey,
    /// Certified Ed25519 Alias Key public key (`AliasKey_k`) derived from `CDI_k`.
    pub subject_pub_key: DicePublicKey,
    /// Attested Security Version Number (`SVN`) for this layer.
    pub svn: u32,
    /// Ed25519 signature by `issuer_pub_key` over [`DiceLayerCert::signing_transcript`].
    #[serde(with = "serde_bytes::bytes64")]
    pub signature: [u8; 64],
}

impl DiceLayerCert {
    /// Builds the canonical binary signing transcript authenticated by `signature`.
    #[must_use]
    pub fn signing_transcript(&self) -> Vec<u8> {
        let name_bytes = self.layer_name.as_bytes();
        let name_len = match u32::try_from(name_bytes.len()) {
            Ok(len) => len,
            Err(_) => u32::MAX,
        };
        let cap = DICE_CERT_DOMAIN.len() + 4 + 4 + name_bytes.len() + 32 + 32 + 32 + 32 + 4;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(DICE_CERT_DOMAIN);
        out.extend_from_slice(&self.layer_index.to_be_bytes());
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&self.fw_digest_sha256);
        out.extend_from_slice(&self.cdi_fingerprint);
        out.extend_from_slice(self.issuer_pub_key.as_bytes());
        out.extend_from_slice(self.subject_pub_key.as_bytes());
        out.extend_from_slice(&self.svn.to_be_bytes());
        out
    }
}

/// Complete ordered TCG DICE certificate chain rooted at the hardware `DeviceIdKey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiceCertChain {
    /// Public key of the silicon-rooted `DeviceIdKey` derived directly from `UDS`.
    pub device_id_pub: DicePublicKey,
    /// Ordered signed certificates (`L0 -> L1 -> L2 -> ...`).
    pub layers: Vec<DiceLayerCert>,
}

impl DiceCertChain {
    /// Returns the certified leaf Alias Key public key (`AliasKey_{last}`), if non-empty.
    #[must_use]
    pub fn leaf_alias_pub(&self) -> Option<DicePublicKey> {
        self.layers.last().map(|cert| cert.subject_pub_key)
    }

    /// Returns the public `CDI` fingerprint of the leaf layer, if non-empty.
    #[must_use]
    pub fn leaf_cdi_fingerprint(&self) -> Option<[u8; SHA256_DIGEST_LEN]> {
        self.layers.last().map(|cert| cert.cdi_fingerprint)
    }

    /// Borrows the certificate at `layer_index`, if present.
    #[must_use]
    pub fn layer(&self, layer_index: usize) -> Option<&DiceLayerCert> {
        self.layers.get(layer_index)
    }
}

/// Complete provisioned DICE identity returned to the final booted layer: public
/// [`DiceCertChain`] plus the leaf `AliasKey` signing pair (all intermediate `CDI`s and parent
/// alias keys are already zeroized on drop).
pub struct DiceProvisionedIdentity {
    /// Complete signed certificate chain from `DeviceIdKey` to the leaf `AliasKey`.
    pub chain: DiceCertChain,
    leaf_alias_key: DiceKeyPair,
}

impl ZeroizeOnDrop for DiceProvisionedIdentity {}

impl DiceProvisionedIdentity {
    /// Borrows the hardware-derived leaf `AliasKey` signing keypair.
    #[must_use]
    pub const fn leaf_alias_key(&self) -> &DiceKeyPair {
        &self.leaf_alias_key
    }
}

impl fmt::Debug for DiceProvisionedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiceProvisionedIdentity")
            .field("device_id_pub", &self.chain.device_id_pub)
            .field("layers", &self.chain.layers.len())
            .field("leaf_alias_key", &"[REDACTED]")
            .finish()
    }
}

/// Verified outcome returned by [`verify_dice_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiceVerificationReport {
    /// `true` when every Ed25519 signature and layer digest matched expected values.
    pub verified: bool,
    /// Number of chained DICE layer certificates verified.
    pub layers_verified: usize,
    /// Verified root `DeviceIdKey` public key.
    pub device_id_pub: DicePublicKey,
    /// Verified leaf `AliasKey` public key.
    pub leaf_alias_pub: DicePublicKey,
    /// Verified leaf `CDI` public fingerprint.
    #[serde(with = "serde_bytes::bytes32")]
    pub leaf_cdi_fingerprint: [u8; SHA256_DIGEST_LEN],
    /// Verified ordered list of per-layer `CDI` fingerprints (`L0..Ln`).
    pub layer_fingerprints: Vec<[u8; SHA256_DIGEST_LEN]>,
}

/// Side-by-side comparison of a golden vs observed DICE layer showing exact `CDI` & key drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiceLayerDiff {
    /// Zero-based layer index.
    pub layer_index: usize,
    /// Layer name.
    pub layer_name: String,
    /// Whether `fw_digest_sha256` matched the golden reference.
    pub fw_digest_matches: bool,
    /// Whether `cdi_fingerprint` matched the golden reference.
    pub cdi_matches: bool,
    /// Whether the derived Ed25519 `AliasKey` public key matched the golden reference.
    pub alias_key_matches: bool,
    /// Golden `CDI` fingerprint.
    #[serde(with = "serde_bytes::bytes32")]
    pub golden_cdi_fingerprint: [u8; SHA256_DIGEST_LEN],
    /// Observed `CDI` fingerprint.
    #[serde(with = "serde_bytes::bytes32")]
    pub observed_cdi_fingerprint: [u8; SHA256_DIGEST_LEN],
    /// Golden `AliasKey` public key.
    pub golden_alias_pub: DicePublicKey,
    /// Observed `AliasKey` public key.
    pub observed_alias_pub: DicePublicKey,
}

/// Deterministically derives the silicon-rooted Ed25519 `DeviceIdKey` from `uds`.
#[must_use]
pub fn derive_device_id_key(uds: &UdsSecret) -> DiceKeyPair {
    let seed = hkdf_sha256_32(DICE_DEVICE_ID_SALT, uds.as_bytes(), DICE_DEVICE_ID_INFO);
    DiceKeyPair::from_secret("DeviceIdKey", &seed)
}

/// Derives `CDI_k = HKDF-SHA256("TCG-DICE-CDI-DERIVE-v1", parent, layer_index || fw_digest)`.
#[must_use]
pub fn derive_cdi(
    parent_secret: &[u8; 32],
    layer_index: u32,
    fw_digest_sha256: &[u8; SHA256_DIGEST_LEN],
) -> CdiSecret {
    let mut info = [0u8; 4 + SHA256_DIGEST_LEN];
    info[0..4].copy_from_slice(&layer_index.to_be_bytes());
    info[4..].copy_from_slice(fw_digest_sha256);
    let derived = hkdf_sha256_32(DICE_CDI_SALT, parent_secret, &info);
    CdiSecret(*derived)
}

/// Derives an Ed25519 `AliasKey_k` deterministically from `cdi`, `layer_name`, and `svn`.
#[must_use]
pub fn derive_alias_key(cdi: &CdiSecret, layer_name: &str, svn: u32) -> DiceKeyPair {
    let name_bytes = layer_name.as_bytes();
    let mut info = Vec::with_capacity(name_bytes.len() + 4);
    info.extend_from_slice(name_bytes);
    info.extend_from_slice(&svn.to_be_bytes());
    let seed = hkdf_sha256_32(DICE_ALIAS_SALT, cdi.as_bytes(), &info);
    DiceKeyPair::from_secret(layer_name, &seed)
}

/// Executes the full layered TCG DICE identity derivation from `uds` across `layers`, returning
/// the signed [`DiceCertChain`] and leaf `AliasKey` while automatically zeroizing all
/// intermediate `CDI`s and parent signing keys.
///
/// # Errors
///
/// Returns [`TpmError::DiceInvalidChain`] if `layers` is empty or exceeds `u32::MAX`.
pub fn derive_dice_identity(
    uds: &UdsSecret,
    layers: &[DiceLayerInput],
) -> Result<DiceProvisionedIdentity> {
    if layers.is_empty() {
        return Err(TpmError::DiceInvalidChain("DICE layer list cannot be empty"));
    }

    let device_id_key = derive_device_id_key(uds);
    let device_id_pub = device_id_key.verifying_key();

    let mut parent_cdi = Zeroizing::new(*uds.as_bytes());
    let mut current_issuer = device_id_key;
    let mut certs = Vec::with_capacity(layers.len());

    for (idx, layer) in layers.iter().enumerate() {
        let Ok(layer_index) = u32::try_from(idx) else {
            return Err(TpmError::DiceInvalidChain("DICE layer count overflow"));
        };
        let cdi = derive_cdi(&parent_cdi, layer_index, &layer.fw_digest_sha256);
        let cdi_fingerprint = cdi.fingerprint();
        let next_alias = derive_alias_key(&cdi, &layer.layer_name, layer.svn);
        let issuer_pub_key = current_issuer.verifying_key();
        let subject_pub_key = next_alias.verifying_key();

        let mut cert = DiceLayerCert {
            layer_index,
            layer_name: layer.layer_name.clone(),
            fw_digest_sha256: layer.fw_digest_sha256,
            cdi_fingerprint,
            issuer_pub_key,
            subject_pub_key,
            svn: layer.svn,
            signature: [0u8; 64],
        };
        let transcript = cert.signing_transcript();
        cert.signature = current_issuer.sign(&transcript);

        certs.push(cert);
        *parent_cdi = *cdi.as_bytes();
        current_issuer = next_alias;
    }

    Ok(DiceProvisionedIdentity {
        chain: DiceCertChain {
            device_id_pub,
            layers: certs,
        },
        leaf_alias_key: current_issuer,
    })
}

/// Stateless verifier checking every Ed25519 signature in `chain` starting from
/// `expected_root_pub` and proving that every layer's `fw_digest_sha256` matches
/// `expected_layer_digests` in constant time.
///
/// Even a 1-bit firmware patch at any layer shifts its measurement digest, `CDI`, and all
/// downstream `AliasKey`s, failing cleanly with [`TpmError::DiceIdentityDrift`].
///
/// # Errors
///
/// - [`TpmError::DiceInvalidChain`] if the chain is empty, root key mismatches, layer counts
///   differ, or issuer chaining is broken
/// - [`TpmError::DiceInvalidChainSignature`] if any strict Ed25519 certificate signature fails
/// - [`TpmError::DiceIdentityDrift`] if any layer's firmware digest diverges from
///   `expected_layer_digests`
pub fn verify_dice_chain(
    chain: &DiceCertChain,
    expected_root_pub: &DicePublicKey,
    expected_layer_digests: &[[u8; SHA256_DIGEST_LEN]],
) -> Result<DiceVerificationReport> {
    if chain.layers.is_empty() {
        return Err(TpmError::DiceInvalidChain("DICE certificate chain is empty"));
    }
    if chain.layers.len() != expected_layer_digests.len() {
        return Err(TpmError::DiceInvalidChain(
            "DICE chain layer count does not match expected layer digests",
        ));
    }
    if !ct_eq_sha256(chain.device_id_pub.as_bytes(), expected_root_pub.as_bytes()) {
        return Err(TpmError::DiceInvalidChain(
            "root DeviceIdKey public key does not match expected hardware identity",
        ));
    }

    let mut expected_issuer = *expected_root_pub;
    let mut layer_fingerprints = Vec::with_capacity(chain.layers.len());

    for (idx, cert) in chain.layers.iter().enumerate() {
        let Ok(expected_idx) = u32::try_from(idx) else {
            return Err(TpmError::DiceInvalidChain("DICE layer index overflow"));
        };
        if cert.layer_index != expected_idx {
            return Err(TpmError::DiceInvalidChain("non-sequential DICE layer_index"));
        }
        if !ct_eq_sha256(cert.issuer_pub_key.as_bytes(), expected_issuer.as_bytes()) {
            return Err(TpmError::DiceInvalidChain(
                "broken issuer public key chaining across DICE layers",
            ));
        }

        let transcript = cert.signing_transcript();
        if expected_issuer
            .verify_strict(&transcript, &cert.signature)
            .is_err()
        {
            return Err(TpmError::DiceInvalidChainSignature {
                layer_index: idx,
                layer_name: cert.layer_name.clone(),
            });
        }

        if !ct_eq_sha256(&cert.fw_digest_sha256, &expected_layer_digests[idx]) {
            return Err(TpmError::DiceIdentityDrift {
                layer_index: idx,
                layer_name: cert.layer_name.clone(),
            });
        }

        layer_fingerprints.push(cert.cdi_fingerprint);
        expected_issuer = cert.subject_pub_key;
    }

    let Some(last) = chain.layers.last() else {
        return Err(TpmError::DiceInvalidChain("DICE certificate chain is empty"));
    };

    Ok(DiceVerificationReport {
        verified: true,
        layers_verified: chain.layers.len(),
        device_id_pub: chain.device_id_pub,
        leaf_alias_pub: last.subject_pub_key,
        leaf_cdi_fingerprint: last.cdi_fingerprint,
        layer_fingerprints,
    })
}

/// Compares a golden reference [`DiceCertChain`] against an observed [`DiceCertChain`] layer by
/// layer, surfacing exact `fw_digest`, `CDI` fingerprint, and `AliasKey` drift.
#[must_use]
pub fn compare_dice_chains(golden: &DiceCertChain, observed: &DiceCertChain) -> Vec<DiceLayerDiff> {
    let count = golden.layers.len().min(observed.layers.len());
    let mut diffs = Vec::with_capacity(count);
    for idx in 0..count {
        let g = &golden.layers[idx];
        let o = &observed.layers[idx];
        let fw_digest_matches = ct_eq_sha256(&g.fw_digest_sha256, &o.fw_digest_sha256);
        let cdi_matches = ct_eq_sha256(&g.cdi_fingerprint, &o.cdi_fingerprint);
        let alias_key_matches =
            ct_eq_sha256(g.subject_pub_key.as_bytes(), o.subject_pub_key.as_bytes());
        diffs.push(DiceLayerDiff {
            layer_index: idx,
            layer_name: o.layer_name.clone(),
            fw_digest_matches,
            cdi_matches,
            alias_key_matches,
            golden_cdi_fingerprint: g.cdi_fingerprint,
            observed_cdi_fingerprint: o.cdi_fingerprint,
            golden_alias_pub: g.subject_pub_key,
            observed_alias_pub: o.subject_pub_key,
        });
    }
    diffs
}

fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    const BLOCK_LEN: usize = 64;
    let mut key_block = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5Cu8; BLOCK_LEN]);
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&*ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest: Zeroizing<[u8; 32]> = Zeroizing::new(inner.finalize().into());

    let mut outer = Sha256::new();
    outer.update(&*opad);
    outer.update(&*inner_digest);
    Zeroizing::new(outer.finalize().into())
}

fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = hmac_sha256_parts(salt, &[ikm]);
    hmac_sha256_parts(&*prk, &[info, &[0x01]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_sha256_extract_expand_is_deterministic_and_domain_separated() {
        let a = hkdf_sha256_32(b"salt-1", b"ikm-secret", b"info-A");
        let b = hkdf_sha256_32(b"salt-1", b"ikm-secret", b"info-A");
        let c = hkdf_sha256_32(b"salt-1", b"ikm-secret", b"info-B");
        let d = hkdf_sha256_32(b"salt-2", b"ikm-secret", b"info-A");
        assert_eq!(&*a, &*b);
        assert_ne!(&*a, &*c);
        assert_ne!(&*a, &*d);
    }
}
