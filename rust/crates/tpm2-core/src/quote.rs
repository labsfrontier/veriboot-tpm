//! TPM 2.0 Hardware Key Hierarchy (`EK`, `AIK`, `SRK`) and canonical binary `TPMS_ATTEST`
//! Quote generation and stateless strict Ed25519 verification engine.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::credential::{PqEkKeyPair, PqEkPublicKey};
use crate::dice::{derive_device_id_key, DicePublicKey, UdsSecret};
use crate::error::{Result, TpmError};
use crate::pcr::{ct_eq_sha256, PcrBank, PcrSelection, SHA256_DIGEST_LEN, SHA384_DIGEST_LEN};
use crate::serde_bytes;

/// Standard TPM 2.0 `TPM_GENERATED_VALUE` magic prefix (`0xFF544347`, `"\xffTCG"`).
pub const TPM2_GENERATED_VALUE: u32 = 0xFF54_4347;

/// Standard TPM 2.0 `TPM_ST_ATTEST_QUOTE` attestation structure tag (`0x8018`).
pub const TPM2_ST_ATTEST_QUOTE: u16 = 0x8018;

/// Exact canonical byte length of a serialized [`TpmsAttest`] structure (`174` bytes).
pub const TPMS_ATTEST_BINARY_LEN: usize = 4 + 2 + 32 + 32 + 8 + 4 + 8 + 4 + 32 + 48;

/// Exact canonical byte length of a wire-encoded [`TpmQuote`] (`174` attest + `64` signature).
pub const TPM_QUOTE_WIRE_LEN: usize = TPMS_ATTEST_BINARY_LEN + 64;

const EK_KDF_CONTEXT: &str = "VERIBOOT-TPM2-EK-v1";
const AIK_KDF_CONTEXT: &str = "VERIBOOT-TPM2-AIK-v1";
const SRK_KDF_CONTEXT: &str = "VERIBOOT-TPM2-SRK-v1";
const PQ_EK_KDF_CONTEXT: &str = "VERIBOOT-TPM2-PQ-EK-v1";
const UDS_KDF_CONTEXT: &str = "VERIBOOT-TPM2-UDS-v1";
const QUALIFIED_SIGNER_DOMAIN: &[u8] = b"TPM2-QUALIFIED-SIGNER-v1";

/// Public Ed25519 Endorsement Key (`EK`) identifying the hardware root of trust.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EkPublicKey(#[serde(with = "serde_bytes::bytes32")] [u8; 32]);

impl EkPublicKey {
    /// Constructs an [`EkPublicKey`] from raw 32-byte Ed25519 compressed public key bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::KeyError`] if the bytes do not represent a valid Ed25519 point.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self> {
        let _ = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| TpmError::KeyError("invalid Ed25519 EK public key"))?;
        Ok(Self(bytes))
    }

    /// Returns the raw 32-byte public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the public key as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        serde_bytes::to_hex_string(&self.0)
    }
}

impl fmt::Debug for EkPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EkPublicKey").field(&self.to_hex()).finish()
    }
}

/// Hardware Endorsement Keypair (`EK`) with automatic zeroization on drop and `[REDACTED]` debug.
pub struct EkKeyPair {
    signing_key: SigningKey,
}

impl ZeroizeOnDrop for EkKeyPair {}

impl EkKeyPair {
    /// Constructs an [`EkKeyPair`] from 32 secret seed bytes.
    #[must_use]
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    /// Returns the public [`EkPublicKey`].
    #[must_use]
    pub fn verifying_key(&self) -> EkPublicKey {
        EkPublicKey(self.signing_key.verifying_key().to_bytes())
    }
}

impl fmt::Debug for EkKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EkKeyPair")
            .field("public_key", &self.verifying_key().to_hex())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

/// Public Ed25519 Attestation Identity Key (`AIK`) used to verify TPM 2.0 quotes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AikPublicKey(#[serde(with = "serde_bytes::bytes32")] [u8; 32]);

impl AikPublicKey {
    /// Constructs an [`AikPublicKey`] from raw 32-byte Ed25519 compressed public key bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::KeyError`] if the bytes do not represent a valid Ed25519 point.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self> {
        let _ = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| TpmError::KeyError("invalid Ed25519 AIK public key"))?;
        Ok(Self(bytes))
    }

    /// Returns the raw 32-byte public key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the public key as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        serde_bytes::to_hex_string(&self.0)
    }

    /// Converts into an `ed25519_dalek::VerifyingKey` for strict signature verification.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::KeyError`] if the underlying key bytes are invalid.
    pub(crate) fn to_verifying_key(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_bytes(&self.0)
            .map_err(|_| TpmError::KeyError("invalid Ed25519 AIK public key"))
    }
}

impl fmt::Debug for AikPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AikPublicKey").field(&self.to_hex()).finish()
    }
}

/// Attestation Identity Keypair (`AIK`, Ed25519) with automatic zeroization on drop and
/// `[REDACTED]` `Debug` formatting.
pub struct AikKeyPair {
    signing_key: SigningKey,
}

impl ZeroizeOnDrop for AikKeyPair {}

impl AikKeyPair {
    /// Constructs an [`AikKeyPair`] from 32 secret seed bytes.
    #[must_use]
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    /// Returns the corresponding public [`AikPublicKey`].
    #[must_use]
    pub fn verifying_key(&self) -> AikPublicKey {
        AikPublicKey(self.signing_key.verifying_key().to_bytes())
    }

    /// Signs `message` deterministically with Ed25519.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }
}

impl fmt::Debug for AikKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AikKeyPair")
            .field("public_key", &self.verifying_key().to_hex())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

/// 32-byte Storage Root Key (`SRK`) secret used to derive `TPM2_PolicyPCR` wrapping keys.
///
/// Automatically zeroized on drop and redacted in `Debug` output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SrkSecret([u8; 32]);

impl SrkSecret {
    /// Wraps a 32-byte symmetric SRK secret.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw 32-byte SRK secret material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SrkSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SrkSecret([REDACTED])")
    }
}

/// Complete TPM 2.0 persistent hardware key hierarchy (`EK`, `PQ-EK` (`ML-KEM-1024 + X25519`),
/// `AIK`, `SRK`, TCG DICE `UDS`, and `qualified_signer_id`).
pub struct TpmKeyHierarchy {
    ek: EkKeyPair,
    pq_ek: PqEkKeyPair,
    aik: AikKeyPair,
    srk: SrkSecret,
    uds: UdsSecret,
    qualified_signer_id: [u8; 32],
}

impl ZeroizeOnDrop for TpmKeyHierarchy {}

impl TpmKeyHierarchy {
    /// Deterministically derives an isolated hardware key hierarchy (`EK`, `PQ-EK`, `AIK`, `SRK`,
    /// `UDS`) from a 32-byte provisioning seed using `ChaCha20Rng` and domain-separated `BLAKE3`
    /// KDF.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut rng = ChaCha20Rng::from_seed(seed);
        let mut master = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *master);

        let ek_seed = Zeroizing::new(blake3::derive_key(EK_KDF_CONTEXT, &*master));
        let aik_seed = Zeroizing::new(blake3::derive_key(AIK_KDF_CONTEXT, &*master));
        let srk_bytes = Zeroizing::new(blake3::derive_key(SRK_KDF_CONTEXT, &*master));
        let pq_ek_seed = Zeroizing::new(blake3::derive_key(PQ_EK_KDF_CONTEXT, &*master));
        let uds_bytes = Zeroizing::new(blake3::derive_key(UDS_KDF_CONTEXT, &*master));

        let ek = EkKeyPair::from_secret_bytes(&ek_seed);
        let pq_ek = PqEkKeyPair::from_seed(*pq_ek_seed);
        let aik = AikKeyPair::from_secret_bytes(&aik_seed);
        let srk = SrkSecret::from_bytes(*srk_bytes);
        let uds = UdsSecret::from_bytes(*uds_bytes);

        let mut qh = blake3::Hasher::new();
        qh.update(QUALIFIED_SIGNER_DOMAIN);
        qh.update(ek.verifying_key().as_bytes());
        qh.update(aik.verifying_key().as_bytes());
        let qualified_signer_id: [u8; 32] = qh.finalize().into();

        Self {
            ek,
            pq_ek,
            aik,
            srk,
            uds,
            qualified_signer_id,
        }
    }

    /// Returns a reference to the Ed25519 Endorsement Keypair (`EK`).
    #[must_use]
    pub const fn ek(&self) -> &EkKeyPair {
        &self.ek
    }

    /// Returns a reference to the Post-Quantum Hybrid (`ML-KEM-1024 + X25519`) Endorsement
    /// Keypair (`PQ-EK`).
    #[must_use]
    pub const fn pq_ek(&self) -> &PqEkKeyPair {
        &self.pq_ek
    }

    /// Returns the public [`PqEkPublicKey`] (`ML-KEM-1024 + X25519`).
    #[must_use]
    pub fn pq_ek_public(&self) -> PqEkPublicKey {
        self.pq_ek.public_key()
    }

    /// Returns a reference to the Attestation Identity Keypair (`AIK`).
    #[must_use]
    pub const fn aik(&self) -> &AikKeyPair {
        &self.aik
    }

    /// Returns a reference to the Storage Root Key secret (`SRK`).
    #[must_use]
    pub const fn srk(&self) -> &SrkSecret {
        &self.srk
    }

    /// Returns a reference to the silicon-fused TCG DICE Unique Device Secret (`UDS`).
    #[must_use]
    pub const fn uds(&self) -> &UdsSecret {
        &self.uds
    }

    /// Returns the public root TCG DICE `DeviceIdKey` derived from `UDS`.
    #[must_use]
    pub fn dice_device_id_public(&self) -> DicePublicKey {
        derive_device_id_key(&self.uds).verifying_key()
    }

    /// Returns the 32-byte `qualified_signer_id` cryptographically binding `AIK` to `EK`.
    #[must_use]
    pub const fn qualified_signer_id(&self) -> [u8; 32] {
        self.qualified_signer_id
    }
}

impl fmt::Debug for TpmKeyHierarchy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmKeyHierarchy")
            .field("ek_public_key", &self.ek.verifying_key().to_hex())
            .field("pq_ek_fingerprint", &self.pq_ek.public_key().fingerprint_hex())
            .field("aik_public_key", &self.aik.verifying_key().to_hex())
            .field(
                "qualified_signer_id",
                &serde_bytes::to_hex_string(&self.qualified_signer_id),
            )
            .field("srk", &"[REDACTED]")
            .field("pq_ek", &"[REDACTED]")
            .field("uds", &"[REDACTED]")
            .finish()
    }
}

/// Canonical TPM 2.0 `TPMS_ATTEST` attestation structure for `TPM2_Quote`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmsAttest {
    /// Must equal [`TPM2_GENERATED_VALUE`] (`0xFF544347`).
    pub magic: u32,
    /// Must equal [`TPM2_ST_ATTEST_QUOTE`] (`0x8018`).
    pub attest_type: u16,
    /// Cryptographic identifier of the qualified signing key (`BLAKE3` over `EK || AIK`).
    #[serde(with = "serde_bytes::bytes32")]
    pub qualified_signer_id: [u8; 32],
    /// Verifier-supplied freshness nonce (`extraData`), blocking quote replay attacks.
    #[serde(with = "serde_bytes::bytes32")]
    pub extra_data: [u8; 32],
    /// Monotonic TPM internal clock in milliseconds.
    pub clock_ms: u64,
    /// Persistent TPM reboot / reset counter.
    pub reset_count: u32,
    /// Hardware TPM firmware revision identifier.
    pub firmware_version: u64,
    /// 24-bit bitmap mask of PCRs included in the composite digests.
    pub pcr_selection_mask: u32,
    /// `SHA-256(concat(PCR_sha256[i] for i in selection))`.
    #[serde(with = "serde_bytes::bytes32")]
    pub pcr_composite_sha256: [u8; SHA256_DIGEST_LEN],
    /// `SHA-384(concat(PCR_sha384[i] for i in selection))`.
    #[serde(with = "serde_bytes::bytes48")]
    pub pcr_composite_sha384: [u8; SHA384_DIGEST_LEN],
}

impl TpmsAttest {
    /// Encodes this `TPMS_ATTEST` structure into its canonical 174-byte big-endian wire layout.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TPMS_ATTEST_BINARY_LEN);
        out.extend_from_slice(&self.magic.to_be_bytes());
        out.extend_from_slice(&self.attest_type.to_be_bytes());
        out.extend_from_slice(&self.qualified_signer_id);
        out.extend_from_slice(&self.extra_data);
        out.extend_from_slice(&self.clock_ms.to_be_bytes());
        out.extend_from_slice(&self.reset_count.to_be_bytes());
        out.extend_from_slice(&self.firmware_version.to_be_bytes());
        out.extend_from_slice(&self.pcr_selection_mask.to_be_bytes());
        out.extend_from_slice(&self.pcr_composite_sha256);
        out.extend_from_slice(&self.pcr_composite_sha384);
        out
    }

    /// Decodes a canonical 174-byte big-endian `TPMS_ATTEST` buffer with strict bounds checks.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::QuoteTruncated`] if `bytes.len() != TPMS_ATTEST_BINARY_LEN`,
    /// [`TpmError::InvalidMagic`] if `magic != 0xFF544347`, [`TpmError::InvalidAttestType`] if
    /// `attest_type != 0x8018`, or selection errors if `pcr_selection_mask` is invalid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TPMS_ATTEST_BINARY_LEN {
            return Err(TpmError::QuoteTruncated {
                expected: TPMS_ATTEST_BINARY_LEN,
                available: bytes.len(),
            });
        }

        let magic = read_be_u32(bytes, 0)?;
        if magic != TPM2_GENERATED_VALUE {
            return Err(TpmError::InvalidMagic {
                expected: TPM2_GENERATED_VALUE,
                actual: magic,
            });
        }

        let attest_type = read_be_u16(bytes, 4)?;
        if attest_type != TPM2_ST_ATTEST_QUOTE {
            return Err(TpmError::InvalidAttestType {
                expected: TPM2_ST_ATTEST_QUOTE,
                actual: attest_type,
            });
        }

        let qualified_signer_id = read_fixed::<32>(bytes, 6)?;
        let extra_data = read_fixed::<32>(bytes, 38)?;
        let clock_ms = read_be_u64(bytes, 70)?;
        let reset_count = read_be_u32(bytes, 78)?;
        let firmware_version = read_be_u64(bytes, 82)?;
        let pcr_selection_mask = read_be_u32(bytes, 90)?;
        let _ = PcrSelection::from_mask(pcr_selection_mask)?;
        let pcr_composite_sha256 = read_fixed::<SHA256_DIGEST_LEN>(bytes, 94)?;
        let pcr_composite_sha384 = read_fixed::<SHA384_DIGEST_LEN>(bytes, 126)?;

        Ok(Self {
            magic,
            attest_type,
            qualified_signer_id,
            extra_data,
            clock_ms,
            reset_count,
            firmware_version,
            pcr_selection_mask,
            pcr_composite_sha256,
            pcr_composite_sha384,
        })
    }
}

/// Hardware-signed TPM 2.0 Quote pairing a canonical [`TpmsAttest`] payload with its Ed25519
/// signature produced by the TPM's Attestation Identity Key (`AIK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmQuote {
    /// Canonical `TPMS_ATTEST` structure covered by `signature`.
    pub attest: TpmsAttest,
    /// 64-byte Ed25519 signature over `attest.to_bytes()`.
    #[serde(with = "serde_bytes::bytes64")]
    pub signature: [u8; 64],
}

impl TpmQuote {
    /// Encodes the full quote (`TPMS_ATTEST` || 64-byte Ed25519 signature) into 238 wire bytes.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TPM_QUOTE_WIRE_LEN);
        out.extend_from_slice(&self.attest.to_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decodes a 238-byte wire-encoded [`TpmQuote`] without yet verifying the signature.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::QuoteTruncated`], [`TpmError::InvalidMagic`],
    /// [`TpmError::InvalidAttestType`], or PCR selection errors on malformed buffers.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TPM_QUOTE_WIRE_LEN {
            return Err(TpmError::QuoteTruncated {
                expected: TPM_QUOTE_WIRE_LEN,
                available: bytes.len(),
            });
        }
        let attest_slice = bytes
            .get(0..TPMS_ATTEST_BINARY_LEN)
            .ok_or(TpmError::QuoteTruncated {
                expected: TPM_QUOTE_WIRE_LEN,
                available: bytes.len(),
            })?;
        let attest = TpmsAttest::from_bytes(attest_slice)?;
        let signature = read_fixed::<64>(bytes, TPMS_ATTEST_BINARY_LEN)?;
        Ok(Self { attest, signature })
    }
}

/// Parameters for generating a signed [`TpmQuote`] from a live [`PcrBank`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuoteContext {
    /// Qualified signer identifier binding the `AIK` to the hardware `EK`.
    pub qualified_signer_id: [u8; 32],
    /// Verifier-supplied 32-byte freshness nonce.
    pub verifier_nonce: [u8; 32],
    /// Current TPM internal clock in milliseconds.
    pub clock_ms: u64,
    /// Persistent TPM reboot / reset counter.
    pub reset_count: u32,
    /// Hardware TPM firmware revision identifier.
    pub firmware_version: u64,
}

/// Generates and signs a canonical [`TpmQuote`] over the selected PCRs of `pcr_bank`.
#[must_use]
pub fn generate_quote(
    pcr_bank: &PcrBank,
    aik: &AikKeyPair,
    selection: PcrSelection,
    ctx: QuoteContext,
) -> TpmQuote {
    let attest = TpmsAttest {
        magic: TPM2_GENERATED_VALUE,
        attest_type: TPM2_ST_ATTEST_QUOTE,
        qualified_signer_id: ctx.qualified_signer_id,
        extra_data: ctx.verifier_nonce,
        clock_ms: ctx.clock_ms,
        reset_count: ctx.reset_count,
        firmware_version: ctx.firmware_version,
        pcr_selection_mask: selection.mask(),
        pcr_composite_sha256: pcr_bank.compute_composite_digest(selection),
        pcr_composite_sha384: pcr_bank.compute_composite_sha384(selection),
    };
    let canonical = attest.to_bytes();
    let signature = aik.sign(&canonical);
    TpmQuote { attest, signature }
}

/// Proof-carrying verified TPM 2.0 Quote produced exclusively by [`verify_quote`].
///
/// Guarantees that `magic`, `attest_type`, strict Ed25519 signature, constant-time verifier
/// nonce, and PCR selection mask have all been cryptographically verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedQuote {
    quote: TpmQuote,
    aik_public_key: AikPublicKey,
    selection: PcrSelection,
}

impl VerifiedQuote {
    /// Returns the underlying verified [`TpmQuote`].
    #[must_use]
    pub const fn quote(&self) -> &TpmQuote {
        &self.quote
    }

    /// Returns the verified [`AikPublicKey`] that signed this quote.
    #[must_use]
    pub const fn aik_public_key(&self) -> AikPublicKey {
        self.aik_public_key
    }

    /// Returns the verified [`PcrSelection`].
    #[must_use]
    pub const fn selection(&self) -> PcrSelection {
        self.selection
    }

    /// Returns the verified SHA-256 PCR composite digest.
    #[must_use]
    pub const fn composite_sha256(&self) -> &[u8; SHA256_DIGEST_LEN] {
        &self.quote.attest.pcr_composite_sha256
    }

    /// Returns the verified SHA-384 PCR composite digest.
    #[must_use]
    pub const fn composite_sha384(&self) -> &[u8; SHA384_DIGEST_LEN] {
        &self.quote.attest.pcr_composite_sha384
    }

    /// Returns the verified 32-byte verifier nonce (`extra_data`).
    #[must_use]
    pub const fn nonce(&self) -> &[u8; 32] {
        &self.quote.attest.extra_data
    }
}

/// Stateless TPM 2.0 quote verifier checking structural headers, strict Ed25519 signature,
/// constant-time verifier nonce match, and exact PCR selection match.
///
/// # Errors
///
/// - [`TpmError::InvalidMagic`] if `quote.attest.magic != 0xFF544347`
/// - [`TpmError::InvalidAttestType`] if `quote.attest.attest_type != 0x8018`
/// - [`TpmError::EmptyPcrSelection`] / [`TpmError::InvalidPcrSelectionMask`] if the quote's
///   selection mask is structurally invalid
/// - [`TpmError::KeyError`] if `aik_pub` is not a valid Ed25519 public key
/// - [`TpmError::InvalidQuoteSignature`] if strict Ed25519 verification fails
/// - [`TpmError::NonceMismatch`] if `quote.attest.extra_data != *expected_nonce`
/// - [`TpmError::PcrSelectionMismatch`] if the quote's PCR selection differs from
///   `expected_selection`
pub fn verify_quote(
    quote: &TpmQuote,
    aik_pub: &AikPublicKey,
    expected_nonce: &[u8; 32],
    expected_selection: PcrSelection,
) -> Result<VerifiedQuote> {
    if quote.attest.magic != TPM2_GENERATED_VALUE {
        return Err(TpmError::InvalidMagic {
            expected: TPM2_GENERATED_VALUE,
            actual: quote.attest.magic,
        });
    }
    if quote.attest.attest_type != TPM2_ST_ATTEST_QUOTE {
        return Err(TpmError::InvalidAttestType {
            expected: TPM2_ST_ATTEST_QUOTE,
            actual: quote.attest.attest_type,
        });
    }
    let quote_selection = PcrSelection::from_mask(quote.attest.pcr_selection_mask)?;

    let verifying_key = aik_pub.to_verifying_key()?;
    let signature = Signature::from_bytes(&quote.signature);
    let canonical = quote.attest.to_bytes();
    verifying_key
        .verify_strict(&canonical, &signature)
        .map_err(|_| TpmError::InvalidQuoteSignature)?;

    if !ct_eq_sha256(&quote.attest.extra_data, expected_nonce) {
        return Err(TpmError::NonceMismatch);
    }

    if quote_selection != expected_selection {
        return Err(TpmError::PcrSelectionMismatch {
            expected: expected_selection.mask(),
            actual: quote_selection.mask(),
        });
    }

    Ok(VerifiedQuote {
        quote: quote.clone(),
        aik_public_key: *aik_pub,
        selection: quote_selection,
    })
}

fn read_fixed<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N]> {
    let end = offset.checked_add(N).ok_or(TpmError::QuoteTruncated {
        expected: TPMS_ATTEST_BINARY_LEN,
        available: bytes.len(),
    })?;
    let slice = bytes.get(offset..end).ok_or(TpmError::QuoteTruncated {
        expected: end,
        available: bytes.len(),
    })?;
    slice.try_into().map_err(|_| TpmError::QuoteTruncated {
        expected: end,
        available: bytes.len(),
    })
}

fn read_be_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    let raw = read_fixed::<2>(bytes, offset)?;
    Ok(u16::from_be_bytes(raw))
}

fn read_be_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let raw = read_fixed::<4>(bytes, offset)?;
    Ok(u32::from_be_bytes(raw))
}

fn read_be_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let raw = read_fixed::<8>(bytes, offset)?;
    Ok(u64::from_be_bytes(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tpms_attest_wire_offsets_match_canonical_layout() -> Result<()> {
        let sel = PcrSelection::from_indices(&[0, 7, 8])?;
        let attest = TpmsAttest {
            magic: TPM2_GENERATED_VALUE,
            attest_type: TPM2_ST_ATTEST_QUOTE,
            qualified_signer_id: [0x11; 32],
            extra_data: [0x22; 32],
            clock_ms: 0x0102_0304_0506_0708,
            reset_count: 0x0A0B_0C0D,
            firmware_version: 0x1122_3344_5566_7788,
            pcr_selection_mask: sel.mask(),
            pcr_composite_sha256: [0x33; 32],
            pcr_composite_sha384: [0x44; 48],
        };
        let wire = attest.to_bytes();
        assert_eq!(wire.len(), TPMS_ATTEST_BINARY_LEN);
        assert_eq!(&wire[0..4], &TPM2_GENERATED_VALUE.to_be_bytes());
        assert_eq!(&wire[4..6], &TPM2_ST_ATTEST_QUOTE.to_be_bytes());
        assert_eq!(&wire[6..38], &[0x11; 32]);
        assert_eq!(&wire[38..70], &[0x22; 32]);
        assert_eq!(&wire[70..78], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&wire[78..82], &0x0A0B_0C0Du32.to_be_bytes());
        assert_eq!(&wire[82..90], &0x1122_3344_5566_7788u64.to_be_bytes());
        assert_eq!(&wire[90..94], &sel.mask().to_be_bytes());
        assert_eq!(&wire[94..126], &[0x33; 32]);
        assert_eq!(&wire[126..174], &[0x44; 48]);
        assert_eq!(TpmsAttest::from_bytes(&wire)?, attest);
        Ok(())
    }
}
