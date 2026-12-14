//! Post-Quantum Hybrid Endorsement Key (**NIST FIPS 203 `ML-KEM-1024` + `X25519`**),
//! TPM 2.0 `MakeCredential` / `ActivateCredential` hardware-residency proof, and
//! post-attestation quantum-safe session key provisioning.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, TpmError};
use crate::pcr::{ct_eq_bytes, ct_eq_sha256, SHA256_DIGEST_LEN};
use crate::quote::AikPublicKey;
use crate::serde_bytes;
use crate::tpm::SoftTpm2;

/// Exact byte length of a NIST FIPS 203 `ML-KEM-1024` encapsulation key (`1568` bytes).
pub const ML_KEM_1024_EK_LEN: usize = 1568;

/// Exact byte length of a NIST FIPS 203 `ML-KEM-1024` ciphertext (`1568` bytes).
pub const ML_KEM_1024_CT_LEN: usize = 1568;

/// Exact byte length of an `X25519` public key (`32` bytes).
pub const X25519_KEY_LEN: usize = 32;

/// Exact byte length of the ChaCha20-Poly1305 nonce used in [`CredentialBlob`] (`12` bytes).
pub const PQ_CREDENTIAL_NONCE_LEN: usize = 12;

/// Exact byte length of a provisioned quantum-safe session key (`32` bytes).
pub const PQ_SESSION_KEY_LEN: usize = 32;

/// Maximum plaintext length permitted in [`make_credential`] (`64 KiB`).
pub const MAX_CREDENTIAL_SECRET_LEN: usize = 64 * 1024;

const PQ_EK_MLKEM_CONTEXT: &str = "VERIBOOT-TPM2-PQ-EK-MLKEM-v1";
const PQ_EK_X25519_CONTEXT: &str = "VERIBOOT-TPM2-PQ-EK-X25519-v1";
const PQ_EK_FP_DOMAIN: &[u8] = b"TPM2-PQ-EK-FP-v1";
const AIK_NAME_DOMAIN: &[u8] = b"TPM2-AIK-NAME";
const CREDENTIAL_KDF_DOMAIN: &[u8] = b"TPM2-MAKE-CREDENTIAL-v1";
const CREDENTIAL_AAD_DOMAIN: &[u8] = b"TPM2-CREDENTIAL-AAD-v1";
const SESSION_KDF_DOMAIN: &[u8] = b"TPM2-PQ-SESSION-KEY-v1";
const SESSION_CONFIRM_DOMAIN: &[u8] = b"TPM2-PQ-SESSION-CONFIRM-v1";
const SESSION_FP_DOMAIN: &[u8] = b"TPM2-PQ-SESSION-FP-v1";

/// Public Post-Quantum Hybrid Endorsement Key combining **NIST FIPS 203 `ML-KEM-1024`** (`1568`B)
/// and classical **`X25519`** (`32`B).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqEkPublicKey {
    /// Raw 1568-byte FIPS 203 `ML-KEM-1024` encapsulation key.
    #[serde(with = "serde_bytes::byte_vec")]
    pub ml_kem_ek: Vec<u8>,
    /// Raw 32-byte `X25519` Montgomery public key.
    #[serde(with = "serde_bytes::bytes32")]
    pub x25519_pub: [u8; X25519_KEY_LEN],
}

impl PqEkPublicKey {
    /// Constructs a validated [`PqEkPublicKey`] from raw `ML-KEM-1024` and `X25519` public keys.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::PqEncapsulationFailed`] if `ml_kem_ek.len() != 1568` or if
    /// `x25519_pub` is the all-zero non-contributory point.
    pub fn from_parts(ml_kem_ek: Vec<u8>, x25519_pub: [u8; X25519_KEY_LEN]) -> Result<Self> {
        if ml_kem_ek.len() != ML_KEM_1024_EK_LEN {
            return Err(TpmError::PqEncapsulationFailed(
                "invalid ML-KEM-1024 encapsulation key length",
            ));
        }
        if ct_eq_sha256(&x25519_pub, &[0u8; X25519_KEY_LEN]) {
            return Err(TpmError::PqEncapsulationFailed(
                "all-zero non-contributory X25519 public key",
            ));
        }
        Ok(Self {
            ml_kem_ek,
            x25519_pub,
        })
    }

    /// Computes a 32-byte SHA-256 public fingerprint committing to both hybrid EK components.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> [u8; SHA256_DIGEST_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(PQ_EK_FP_DOMAIN);
        hasher.update(&self.ml_kem_ek);
        hasher.update(self.x25519_pub);
        hasher.finalize().into()
    }

    /// Returns the 64-character lowercase hex fingerprint of this hybrid EK.
    #[must_use]
    pub fn fingerprint_hex(&self) -> String {
        serde_bytes::to_hex_string(&self.fingerprint_sha256())
    }
}

impl fmt::Debug for PqEkPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqEkPublicKey")
            .field("ml_kem_ek_len", &self.ml_kem_ek.len())
            .field("x25519_pub", &serde_bytes::to_hex_string(&self.x25519_pub))
            .field("fingerprint_sha256", &self.fingerprint_hex())
            .finish()
    }
}

/// Hardware Post-Quantum Hybrid Endorsement Keypair (`ML-KEM-1024` + `X25519`).
///
/// Automatically zeroizes both the `ML-KEM-1024` decapsulation key and the `X25519` static
/// secret on drop, and redacts all private material in `Debug` output.
pub struct PqEkKeyPair {
    ml_kem_dk: DecapsulationKey<MlKem1024Params>,
    ml_kem_ek_bytes: Vec<u8>,
    x25519_secret: StaticSecret,
    x25519_pub: [u8; X25519_KEY_LEN],
}

impl Drop for PqEkKeyPair {
    fn drop(&mut self) {
        self.x25519_secret.zeroize();
    }
}

impl ZeroizeOnDrop for PqEkKeyPair {}

impl PqEkKeyPair {
    /// Deterministically derives an `ML-KEM-1024` + `X25519` hybrid Endorsement Keypair from a
    /// 32-byte hardware seed.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let ml_seed = Zeroizing::new(blake3::derive_key(PQ_EK_MLKEM_CONTEXT, &seed));
        let mut ml_rng = ChaCha20Rng::from_seed(*ml_seed);
        let (ml_kem_dk, ml_kem_ek) = MlKem1024::generate(&mut ml_rng);
        let ml_kem_ek_bytes = ml_kem_ek.as_bytes().as_slice().to_vec();

        let x25519_seed = Zeroizing::new(blake3::derive_key(PQ_EK_X25519_CONTEXT, &seed));
        let x25519_secret = StaticSecret::from(*x25519_seed);
        let x25519_pub = X25519PublicKey::from(&x25519_secret).to_bytes();

        Self {
            ml_kem_dk,
            ml_kem_ek_bytes,
            x25519_secret,
            x25519_pub,
        }
    }

    /// Returns the public [`PqEkPublicKey`] (`1568`B `ML-KEM-1024` EK + `32`B `X25519` pubkey).
    #[must_use]
    pub fn public_key(&self) -> PqEkPublicKey {
        PqEkPublicKey {
            ml_kem_ek: self.ml_kem_ek_bytes.clone(),
            x25519_pub: self.x25519_pub,
        }
    }

    fn decapsulate_hybrid(
        &self,
        ml_kem_ct: &[u8],
        x25519_ephem_pub: &[u8; X25519_KEY_LEN],
        domain: &[u8],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>> {
        let ct_ref: &Ciphertext<MlKem1024> = ml_kem_ct
            .try_into()
            .map_err(|_| TpmError::CredentialActivationFailed)?;
        let mut ss_pq_arr = self
            .ml_kem_dk
            .decapsulate(ct_ref)
            .map_err(|_| TpmError::CredentialActivationFailed)?;
        let ss_pq_bytes: [u8; 32] = ss_pq_arr
            .as_slice()
            .try_into()
            .map_err(|_| TpmError::CredentialActivationFailed)?;
        ss_pq_arr.as_mut_slice().zeroize();
        let ss_pq = Zeroizing::new(ss_pq_bytes);

        let peer_pub = X25519PublicKey::from(*x25519_ephem_pub);
        let ss_x25519 = self.x25519_secret.diffie_hellman(&peer_pub);
        if !ss_x25519.was_contributory() {
            return Err(TpmError::CredentialActivationFailed);
        }

        Ok(combine_hybrid_secret(
            domain,
            &ss_pq,
            ss_x25519.as_bytes(),
            x25519_ephem_pub,
            &self.x25519_pub,
            ml_kem_ct,
            context,
        ))
    }
}

impl fmt::Debug for PqEkKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqEkKeyPair")
            .field("public_key", &self.public_key())
            .field("ml_kem_dk", &"[REDACTED]")
            .field("x25519_secret", &"[REDACTED]")
            .finish()
    }
}

/// Computes the canonical TPM 2.0 `AIK` object name: `SHA-256("TPM2-AIK-NAME" || aik_pub)`.
#[must_use]
pub fn compute_aik_name(aik_pub: &AikPublicKey) -> [u8; SHA256_DIGEST_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(AIK_NAME_DOMAIN);
    hasher.update(aik_pub.as_bytes());
    hasher.finalize().into()
}

/// Quantum-resistant hybrid credential challenge produced by [`make_credential`] and activated
/// exclusively by the hardware TPM owning both the target `EK_priv` and `AIK_pub`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialBlob {
    /// 1568-byte NIST FIPS 203 `ML-KEM-1024` encapsulated ciphertext.
    #[serde(with = "serde_bytes::byte_vec")]
    pub ml_kem_ciphertext: Vec<u8>,
    /// 32-byte ephemeral `X25519` public key for the classical hybrid DH leg.
    #[serde(with = "serde_bytes::bytes32")]
    pub x25519_ephemeral_pub: [u8; X25519_KEY_LEN],
    /// 12-byte ChaCha20-Poly1305 AEAD nonce.
    #[serde(with = "serde_bytes::bytes12")]
    pub aead_nonce: [u8; PQ_CREDENTIAL_NONCE_LEN],
    /// `SHA-256("TPM2-AIK-NAME" || aik_pub)` cryptographically bound into key derivation & AAD.
    #[serde(with = "serde_bytes::bytes32")]
    pub bound_aik_name: [u8; SHA256_DIGEST_LEN],
    /// ChaCha20-Poly1305 encrypted challenge secret + 16-byte Poly1305 tag.
    #[serde(with = "serde_bytes::byte_vec")]
    pub encrypted_secret: Vec<u8>,
}

/// Zeroizing plaintext challenge secret returned after successful [`activate_credential`].
pub struct ActivatedCredential {
    inner: Zeroizing<Vec<u8>>,
}

impl ZeroizeOnDrop for ActivatedCredential {}

impl ActivatedCredential {
    /// Borrows the recovered challenge secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_slice()
    }

    /// Returns the length in bytes of the recovered challenge secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the recovered secret has zero length.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Consumes this wrapper and returns the underlying [`Zeroizing`] buffer.
    #[must_use]
    pub fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.inner
    }
}

impl PartialEq for ActivatedCredential {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_bytes(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for ActivatedCredential {}

impl fmt::Debug for ActivatedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ActivatedCredential([REDACTED; {} bytes])",
            self.inner.len()
        )
    }
}

/// Implements TPM 2.0 `MakeCredential` using a **Post-Quantum Hybrid `ML-KEM-1024 + X25519`**
/// encapsulation to `ek_pub`, encrypting `challenge_secret` with ChaCha20-Poly1305 and binding
/// `aik_name = SHA-256("TPM2-AIK-NAME" || aik_pub)` into both the Dual-PRF KDF and AEAD AAD.
///
/// Only the genuine hardware TPM possessing the private `EK` matching `ek_pub` **and** hosting
/// `aik_pub` can activate this blob.
///
/// # Errors
///
/// Returns [`TpmError::PqEncapsulationFailed`] if `ek_pub` is invalid, `challenge_secret`
/// exceeds [`MAX_CREDENTIAL_SECRET_LEN`], or cryptographic encapsulation/encryption fails.
pub fn make_credential<R: CryptoRngCore>(
    ek_pub: &PqEkPublicKey,
    aik_pub: &AikPublicKey,
    challenge_secret: &[u8],
    rng: &mut R,
) -> Result<CredentialBlob> {
    if challenge_secret.len() > MAX_CREDENTIAL_SECRET_LEN {
        return Err(TpmError::PqEncapsulationFailed(
            "challenge_secret exceeds MAX_CREDENTIAL_SECRET_LEN",
        ));
    }

    let aik_name = compute_aik_name(aik_pub);
    let (ml_kem_ct, x25519_ephem_pub, wrapping_key) =
        encapsulate_hybrid(ek_pub, CREDENTIAL_KDF_DOMAIN, &aik_name, rng)?;

    let mut aead_nonce = [0u8; PQ_CREDENTIAL_NONCE_LEN];
    rng.fill_bytes(&mut aead_nonce);

    let aad = build_credential_aad(&aik_name, &x25519_ephem_pub, &aead_nonce, &ml_kem_ct);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*wrapping_key));
    let encrypted_secret = cipher
        .encrypt(
            Nonce::from_slice(&aead_nonce),
            Payload {
                msg: challenge_secret,
                aad: &aad,
            },
        )
        .map_err(|_| TpmError::PqEncapsulationFailed("AEAD encryption failed"))?;

    Ok(CredentialBlob {
        ml_kem_ciphertext: ml_kem_ct,
        x25519_ephemeral_pub: x25519_ephem_pub,
        aead_nonce,
        bound_aik_name: aik_name,
        encrypted_secret,
    })
}

/// Implements TPM 2.0 `ActivateCredential` on `tpm`: decapsulates the hybrid `ML-KEM-1024 +
/// X25519` secret using the TPM's private hardware `PQ EK`, verifies in constant time that
/// `blob.bound_aik_name` matches the TPM's own `AIK_pub`, and decrypts the challenge secret.
///
/// # Errors
///
/// Returns [`TpmError::CredentialActivationFailed`] if the `AIK` does not reside on `tpm`,
/// `blob` was encrypted for a different `EK`, or any bit of the ML-KEM ciphertext, X25519
/// ephemeral public key, AAD, or AEAD ciphertext was tampered with.
pub fn activate_credential(tpm: &SoftTpm2, blob: &CredentialBlob) -> Result<ActivatedCredential> {
    activate_credential_with_keys(tpm.pq_ek_keypair(), &tpm.aik_public_key(), blob)
}

/// Lower-level `ActivateCredential` operating directly on a [`PqEkKeyPair`] and [`AikPublicKey`].
///
/// # Errors
///
/// Returns [`TpmError::CredentialActivationFailed`] on AIK mismatch, wrong EK, or tampering.
pub fn activate_credential_with_keys(
    pq_ek: &PqEkKeyPair,
    local_aik_pub: &AikPublicKey,
    blob: &CredentialBlob,
) -> Result<ActivatedCredential> {
    let local_aik_name = compute_aik_name(local_aik_pub);
    if !ct_eq_sha256(&local_aik_name, &blob.bound_aik_name) {
        return Err(TpmError::CredentialActivationFailed);
    }

    let wrapping_key = pq_ek.decapsulate_hybrid(
        &blob.ml_kem_ciphertext,
        &blob.x25519_ephemeral_pub,
        CREDENTIAL_KDF_DOMAIN,
        &local_aik_name,
    )?;

    let aad = build_credential_aad(
        &local_aik_name,
        &blob.x25519_ephemeral_pub,
        &blob.aead_nonce,
        &blob.ml_kem_ciphertext,
    );
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*wrapping_key));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&blob.aead_nonce),
            Payload {
                msg: &blob.encrypted_secret,
                aad: &aad,
            },
        )
        .map_err(|_| TpmError::CredentialActivationFailed)?;

    Ok(ActivatedCredential {
        inner: Zeroizing::new(plaintext),
    })
}

/// 256-bit post-attestation quantum-safe session key established via `ML-KEM-1024 + X25519`.
///
/// Automatically zeroized on drop, constant-time `Eq`, and redacted in `Debug` output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqSessionKey([u8; PQ_SESSION_KEY_LEN]);

impl PqSessionKey {
    /// Borrows the raw 32-byte quantum-safe session key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PQ_SESSION_KEY_LEN] {
        &self.0
    }

    /// Computes a non-secret 32-byte SHA-256 fingerprint for audit logging.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> [u8; SHA256_DIGEST_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(SESSION_FP_DOMAIN);
        hasher.update(self.0);
        hasher.finalize().into()
    }
}

impl PartialEq for PqSessionKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_sha256(&self.0, &other.0)
    }
}

impl Eq for PqSessionKey {}

impl fmt::Debug for PqSessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PqSessionKey([REDACTED])")
    }
}

/// Hybrid `ML-KEM-1024 + X25519` ciphertext and key-confirmation tag produced by
/// [`provision_pq_session_key`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSessionCiphertext {
    /// 1568-byte NIST FIPS 203 `ML-KEM-1024` ciphertext.
    #[serde(with = "serde_bytes::byte_vec")]
    pub ml_kem_ciphertext: Vec<u8>,
    /// 32-byte ephemeral `X25519` public key.
    #[serde(with = "serde_bytes::bytes32")]
    pub x25519_ephemeral_pub: [u8; X25519_KEY_LEN],
    /// 32-byte `BLAKE3` keyed confirmation tag catching tampered ciphertexts or wrong EKs.
    #[serde(with = "serde_bytes::bytes32")]
    pub key_confirmation_tag: [u8; 32],
}

/// Provisions a fresh 256-bit quantum-safe session key encapsulated to the attested hardware
/// [`PqEkPublicKey`] using `ML-KEM-1024 + X25519` hybrid KEM + `BLAKE3` key confirmation.
///
/// # Errors
///
/// Returns [`TpmError::PqEncapsulationFailed`] if `ek_pub` is invalid or encapsulation fails.
pub fn provision_pq_session_key<R: CryptoRngCore>(
    ek_pub: &PqEkPublicKey,
    rng: &mut R,
) -> Result<(PqSessionKey, PqSessionCiphertext)> {
    let ek_fp = ek_pub.fingerprint_sha256();
    let (ml_kem_ct, x25519_ephem_pub, session_bytes) =
        encapsulate_hybrid(ek_pub, SESSION_KDF_DOMAIN, &ek_fp, rng)?;
    let tag = compute_session_confirm_tag(&session_bytes, &x25519_ephem_pub, &ml_kem_ct);
    let key = PqSessionKey(*session_bytes);
    let ct = PqSessionCiphertext {
        ml_kem_ciphertext: ml_kem_ct,
        x25519_ephemeral_pub: x25519_ephem_pub,
        key_confirmation_tag: tag,
    };
    Ok((key, ct))
}

/// Decapsulates a [`PqSessionCiphertext`] on `tpm` using its private `ML-KEM-1024 + X25519`
/// Endorsement Key and verifies the `BLAKE3` key-confirmation tag in constant time.
///
/// # Errors
///
/// Returns [`TpmError::CredentialActivationFailed`] if decapsulation fails, `ct` was tampered
/// with, or `ct` was provisioned for a different TPM's `EK`.
pub fn decapsulate_pq_session_key(
    tpm: &SoftTpm2,
    ct: &PqSessionCiphertext,
) -> Result<PqSessionKey> {
    let pq_ek = tpm.pq_ek_keypair();
    let ek_fp = pq_ek.public_key().fingerprint_sha256();
    let session_bytes = pq_ek.decapsulate_hybrid(
        &ct.ml_kem_ciphertext,
        &ct.x25519_ephemeral_pub,
        SESSION_KDF_DOMAIN,
        &ek_fp,
    )?;
    let expected_tag = compute_session_confirm_tag(
        &session_bytes,
        &ct.x25519_ephemeral_pub,
        &ct.ml_kem_ciphertext,
    );
    if !ct_eq_sha256(&expected_tag, &ct.key_confirmation_tag) {
        return Err(TpmError::CredentialActivationFailed);
    }
    Ok(PqSessionKey(*session_bytes))
}

fn encapsulate_hybrid<R: CryptoRngCore>(
    ek_pub: &PqEkPublicKey,
    domain: &[u8],
    context: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, [u8; X25519_KEY_LEN], Zeroizing<[u8; 32]>)> {
    let ek_enc: &Encoded<EncapsulationKey<MlKem1024Params>> = ek_pub
        .ml_kem_ek
        .as_slice()
        .try_into()
        .map_err(|_| TpmError::PqEncapsulationFailed("invalid ML-KEM-1024 EK length"))?;
    let ml_ek = EncapsulationKey::<MlKem1024Params>::from_bytes(ek_enc);

    let (ml_kem_ct_arr, mut ss_pq_arr) = ml_ek
        .encapsulate(&mut *rng)
        .map_err(|_| TpmError::PqEncapsulationFailed("ML-KEM-1024 encapsulation failed"))?;
    let ml_kem_ct = ml_kem_ct_arr.as_slice().to_vec();
    let ss_pq_bytes: [u8; 32] = ss_pq_arr
        .as_slice()
        .try_into()
        .map_err(|_| TpmError::PqEncapsulationFailed("unexpected ML-KEM shared key length"))?;
    ss_pq_arr.as_mut_slice().zeroize();
    let ss_pq = Zeroizing::new(ss_pq_bytes);

    let peer_x25519 = X25519PublicKey::from(ek_pub.x25519_pub);
    let ephem = EphemeralSecret::random_from_rng(&mut *rng);
    let ephem_pub = X25519PublicKey::from(&ephem).to_bytes();
    let ss_x25519 = ephem.diffie_hellman(&peer_x25519);
    if !ss_x25519.was_contributory() {
        return Err(TpmError::PqEncapsulationFailed("non-contributory X25519 public key"));
    }

    let combined = combine_hybrid_secret(
        domain,
        &ss_pq,
        ss_x25519.as_bytes(),
        &ephem_pub,
        &ek_pub.x25519_pub,
        &ml_kem_ct,
        context,
    );
    Ok((ml_kem_ct, ephem_pub, combined))
}

fn combine_hybrid_secret(
    domain: &[u8],
    ss_pq: &[u8; 32],
    ss_x25519: &[u8; 32],
    x25519_ephem_pub: &[u8; X25519_KEY_LEN],
    x25519_ek_pub: &[u8; X25519_KEY_LEN],
    ml_kem_ct: &[u8],
    context: &[u8],
) -> Zeroizing<[u8; 32]> {
    // Dual-PRF combiner: SHA-256 over (PQ || X25519 || transcript) fed as key into BLAKE3 keyed
    // PRF over (X25519 || PQ || context), protecting confidentiality if either leg holds.
    let mut sha = Sha256::new();
    sha.update(domain);
    sha.update(ss_pq);
    sha.update(ss_x25519);
    sha.update(x25519_ephem_pub);
    sha.update(x25519_ek_pub);
    sha.update(ml_kem_ct);
    let sha_key: Zeroizing<[u8; 32]> = Zeroizing::new(sha.finalize().into());

    let mut b3 = blake3::Hasher::new_keyed(&sha_key);
    b3.update(domain);
    b3.update(ss_x25519);
    b3.update(ss_pq);
    b3.update(context);
    Zeroizing::new(b3.finalize().into())
}

fn build_credential_aad(
    aik_name: &[u8; SHA256_DIGEST_LEN],
    x25519_ephem_pub: &[u8; X25519_KEY_LEN],
    aead_nonce: &[u8; PQ_CREDENTIAL_NONCE_LEN],
    ml_kem_ct: &[u8],
) -> Vec<u8> {
    let ct_hash: [u8; 32] = Sha256::digest(ml_kem_ct).into();
    let cap = CREDENTIAL_AAD_DOMAIN.len() + 32 + 32 + PQ_CREDENTIAL_NONCE_LEN + 32;
    let mut aad = Vec::with_capacity(cap);
    aad.extend_from_slice(CREDENTIAL_AAD_DOMAIN);
    aad.extend_from_slice(aik_name);
    aad.extend_from_slice(x25519_ephem_pub);
    aad.extend_from_slice(aead_nonce);
    aad.extend_from_slice(&ct_hash);
    aad
}

fn compute_session_confirm_tag(
    session_key: &[u8; PQ_SESSION_KEY_LEN],
    x25519_ephem_pub: &[u8; X25519_KEY_LEN],
    ml_kem_ct: &[u8],
) -> [u8; 32] {
    let ct_hash: [u8; 32] = Sha256::digest(ml_kem_ct).into();
    let mut hasher = blake3::Hasher::new_keyed(session_key);
    hasher.update(SESSION_CONFIRM_DOMAIN);
    hasher.update(x25519_ephem_pub);
    hasher.update(&ct_hash);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quote::AikKeyPair;

    #[test]
    fn aik_name_matches_documented_domain_sha256() {
        let aik = AikKeyPair::from_secret_bytes(&[0x33; 32]);
        let pub_key = aik.verifying_key();
        let derived = compute_aik_name(&pub_key);

        let mut manual = Sha256::new();
        manual.update(b"TPM2-AIK-NAME");
        manual.update(pub_key.as_bytes());
        let expected: [u8; 32] = manual.finalize().into();

        assert_eq!(derived, expected);
    }
}
