//! `TPM2_PolicyPCR` cryptographic secret sealing and unsealing backed by domain-separated
//! SHA-256 key derivation from the Storage Root Key (`SRK`) + live PCR composite digest and
//! ChaCha20-Poly1305 AEAD with policy-bound Associated Authenticated Data (AAD).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, TpmError};
use crate::pcr::{ct_eq_bytes, PcrBank, PcrSelection, PcrSnapshot, SHA256_DIGEST_LEN};
use crate::quote::SrkSecret;
use crate::serde_bytes;

/// Wire magic header for binary-serialized [`SealedBlob`] payloads (`"TSLB"`).
pub const SEALED_BLOB_MAGIC: [u8; 4] = *b"TSLB";

/// Current wire format version for [`SealedBlob`].
pub const SEALED_BLOB_VERSION: u16 = 1;

/// Byte length of the ChaCha20-Poly1305 AEAD nonce (`96` bits).
pub const SEAL_NONCE_LEN: usize = 12;

/// Maximum permitted label length in bytes for a [`SealedBlob`].
pub const MAX_SEAL_LABEL_LEN: usize = 256;

/// Maximum permitted ciphertext length in bytes when decoding an untrusted [`SealedBlob`].
pub const MAX_SEAL_CIPHERTEXT_LEN: usize = 1024 * 1024;

const SEAL_KEY_DOMAIN: &[u8] = b"TPM2-POLICY-PCR-SEAL-v1";
const SEAL_AAD_DOMAIN: &[u8] = b"TPM2-SEAL-AAD-v1";
const SEAL_HEADER_MIN_LEN: usize = 4 + 2 + 4 + SEAL_NONCE_LEN + 4 + 4;

/// Target `TPM2_PolicyPCR` authorization policy binding a sealed secret to an exact
/// `(pcr_selection, expected_composite_sha256)` state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcrPolicy {
    /// Selected PCRs whose values govern secret unsealing.
    pub selection: PcrSelection,
    /// Required SHA-256 composite digest over `selection`.
    #[serde(with = "serde_bytes::bytes32")]
    pub expected_composite_sha256: [u8; SHA256_DIGEST_LEN],
}

impl PcrPolicy {
    /// Creates an explicit [`PcrPolicy`] from a PCR selection and expected SHA-256 composite.
    #[must_use]
    pub const fn new(
        selection: PcrSelection,
        expected_composite_sha256: [u8; SHA256_DIGEST_LEN],
    ) -> Self {
        Self {
            selection,
            expected_composite_sha256,
        }
    }

    /// Captures a [`PcrPolicy`] from the current live state of `bank` for `selection`.
    #[must_use]
    pub fn from_bank(bank: &PcrBank, selection: PcrSelection) -> Self {
        Self {
            selection,
            expected_composite_sha256: bank.compute_composite_digest(selection),
        }
    }

    /// Captures a [`PcrPolicy`] from an immutable [`PcrSnapshot`] for `selection`.
    #[must_use]
    pub fn from_snapshot(snapshot: &PcrSnapshot, selection: PcrSelection) -> Self {
        Self {
            selection,
            expected_composite_sha256: snapshot.compute_composite_digest(selection),
        }
    }
}

/// Ciphertext and policy metadata produced by `TPM2_PolicyPCR` sealing.
///
/// Contains zero plaintext secret material; unsealing requires both the TPM's hardware `SRK` and
/// a live PCR bank whose composite digest over `pcr_selection` matches the sealing policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBlob {
    /// Sealing format version (currently [`SEALED_BLOB_VERSION`]).
    pub version: u16,
    /// PCR selection bitmap bound into both the derived wrapping key and AEAD AAD.
    pub pcr_selection: PcrSelection,
    /// Human-readable label identifying the sealed secret (authenticated in AEAD AAD).
    pub label: String,
    /// Unique 96-bit ChaCha20-Poly1305 AEAD nonce (also authenticated in AAD).
    #[serde(with = "serde_bytes::bytes12")]
    pub nonce: [u8; SEAL_NONCE_LEN],
    /// ChaCha20-Poly1305 ciphertext with appended 16-byte Poly1305 authentication tag.
    #[serde(with = "serde_bytes::byte_vec")]
    pub ciphertext: Vec<u8>,
}

impl SealedBlob {
    /// Serializes this [`SealedBlob`] into a compact, bounds-checked canonical binary blob.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::SealEncryptionFailed`] if `label` or `ciphertext` exceeds wire limits.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let label_bytes = self.label.as_bytes();
        if label_bytes.len() > MAX_SEAL_LABEL_LEN
            || self.ciphertext.len() > MAX_SEAL_CIPHERTEXT_LEN
        {
            return Err(TpmError::SealEncryptionFailed);
        }
        let Ok(label_len) = u32::try_from(label_bytes.len()) else {
            return Err(TpmError::SealEncryptionFailed);
        };
        let Ok(ct_len) = u32::try_from(self.ciphertext.len()) else {
            return Err(TpmError::SealEncryptionFailed);
        };

        let cap = SEAL_HEADER_MIN_LEN + label_bytes.len() + self.ciphertext.len();
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&SEALED_BLOB_MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.pcr_selection.mask().to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&label_len.to_be_bytes());
        out.extend_from_slice(label_bytes);
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        Ok(out)
    }

    /// Decodes a canonical binary [`SealedBlob`] with strict bounds validation.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::SealedBlobTruncated`] on truncated or structurally invalid inputs, or
    /// PCR selection errors if the encoded selection mask is invalid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < SEAL_HEADER_MIN_LEN {
            return Err(TpmError::SealedBlobTruncated {
                expected: SEAL_HEADER_MIN_LEN,
                available: bytes.len(),
            });
        }
        let magic = read_slice(bytes, 0, 4)?;
        if magic != SEALED_BLOB_MAGIC {
            return Err(TpmError::SealedBlobTruncated {
                expected: SEAL_HEADER_MIN_LEN,
                available: bytes.len(),
            });
        }
        let version = u16::from_be_bytes(read_fixed::<2>(bytes, 4)?);
        let mask = u32::from_be_bytes(read_fixed::<4>(bytes, 6)?);
        let pcr_selection = PcrSelection::from_mask(mask)?;
        let nonce = read_fixed::<SEAL_NONCE_LEN>(bytes, 10)?;

        let label_len = u32::from_be_bytes(read_fixed::<4>(bytes, 22)?) as usize;
        if label_len > MAX_SEAL_LABEL_LEN {
            return Err(TpmError::SealedBlobTruncated {
                expected: 26 + label_len,
                available: bytes.len(),
            });
        }
        let label_end = 26usize
            .checked_add(label_len)
            .ok_or(TpmError::SealedBlobTruncated {
                expected: usize::MAX,
                available: bytes.len(),
            })?;
        let label_slice = read_slice(bytes, 26, label_len)?;
        let label_str =
            core::str::from_utf8(label_slice).map_err(|_| TpmError::SealedBlobTruncated {
                expected: label_end,
                available: bytes.len(),
            })?;

        let ct_len_end = label_end
            .checked_add(4)
            .ok_or(TpmError::SealedBlobTruncated {
                expected: usize::MAX,
                available: bytes.len(),
            })?;
        let ct_len = u32::from_be_bytes(read_fixed::<4>(bytes, label_end)?) as usize;
        if ct_len > MAX_SEAL_CIPHERTEXT_LEN {
            return Err(TpmError::SealedBlobTruncated {
                expected: ct_len_end.saturating_add(ct_len),
                available: bytes.len(),
            });
        }
        let total_expected = ct_len_end
            .checked_add(ct_len)
            .ok_or(TpmError::SealedBlobTruncated {
                expected: usize::MAX,
                available: bytes.len(),
            })?;
        if bytes.len() != total_expected {
            return Err(TpmError::SealedBlobTruncated {
                expected: total_expected,
                available: bytes.len(),
            });
        }
        let ciphertext = read_slice(bytes, ct_len_end, ct_len)?.to_vec();

        Ok(Self {
            version,
            pcr_selection,
            label: String::from(label_str),
            nonce,
            ciphertext,
        })
    }
}

/// Zeroizing plaintext container returned after successful `TPM2_PolicyPCR` unsealing.
///
/// Automatically wipes its memory on drop and redacts contents in `Debug` output.
pub struct UnsealedSecret {
    inner: Zeroizing<Vec<u8>>,
}

impl ZeroizeOnDrop for UnsealedSecret {}

impl UnsealedSecret {
    pub(crate) const fn from_zeroizing(inner: Zeroizing<Vec<u8>>) -> Self {
        Self { inner }
    }

    /// Borrows the unsealed secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_slice()
    }

    /// Returns the byte length of the unsealed secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the unsealed secret has zero length.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Consumes this wrapper and returns the underlying [`Zeroizing`] byte buffer.
    #[must_use]
    pub fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.inner
    }
}

impl PartialEq for UnsealedSecret {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_bytes(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for UnsealedSecret {}

impl fmt::Debug for UnsealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UnsealedSecret([REDACTED; {} bytes])", self.inner.len())
    }
}

/// Seals `plaintext` under `policy` using the TPM's [`SrkSecret`] and caller-supplied 96-bit
/// AEAD `nonce`.
///
/// Derives the 256-bit ChaCha20-Poly1305 wrapping key as:
/// `SHA-256("TPM2-POLICY-PCR-SEAL-v1" || SRK || selection_mask_be || expected_composite_sha256)`
/// and authenticates all policy metadata (`version`, `selection`, `composite`, `nonce`, `label`)
/// as ChaCha20-Poly1305 AAD.
///
/// # Errors
///
/// Returns [`TpmError::SealEncryptionFailed`] if `label` exceeds [`MAX_SEAL_LABEL_LEN`], if
/// `plaintext` exceeds [`MAX_SEAL_CIPHERTEXT_LEN`], or if AEAD encryption fails.
pub fn seal_with_nonce(
    srk: &SrkSecret,
    policy: &PcrPolicy,
    label: impl Into<String>,
    plaintext: &[u8],
    nonce: [u8; SEAL_NONCE_LEN],
) -> Result<SealedBlob> {
    let label = label.into();
    if label.len() > MAX_SEAL_LABEL_LEN || plaintext.len() > MAX_SEAL_CIPHERTEXT_LEN {
        return Err(TpmError::SealEncryptionFailed);
    }

    let wrapping_key = derive_policy_wrapping_key(
        srk,
        policy.selection,
        &policy.expected_composite_sha256,
    );
    let aad = build_policy_aad(
        SEALED_BLOB_VERSION,
        policy.selection,
        &policy.expected_composite_sha256,
        &nonce,
        &label,
    )?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*wrapping_key));
    let aead_nonce = Nonce::from_slice(&nonce);
    let ciphertext = cipher
        .encrypt(
            aead_nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| TpmError::SealEncryptionFailed)?;

    Ok(SealedBlob {
        version: SEALED_BLOB_VERSION,
        pcr_selection: policy.selection,
        label,
        nonce,
        ciphertext,
    })
}

/// Unseals `blob` against the **live** [`PcrBank`] using the TPM's [`SrkSecret`].
///
/// Computes the live SHA-256 composite digest over `blob.pcr_selection` and re-derives both the
/// wrapping key and policy AAD. If even a single bit of any measured firmware/bootloader/kernel
/// component changed, or if any byte of `blob` or its metadata was tampered with, Poly1305
/// authentication fails cleanly with [`TpmError::PolicyUnsealDenied`] and zero plaintext leakage.
///
/// # Errors
///
/// Returns [`TpmError::PolicyUnsealDenied`] if `blob.version` is unsupported, the live PCR
/// composite digest diverges from the sealed policy, the `SRK` differs, or AEAD authentication
/// fails.
pub fn unseal(srk: &SrkSecret, live_pcrs: &PcrBank, blob: &SealedBlob) -> Result<UnsealedSecret> {
    if blob.version != SEALED_BLOB_VERSION {
        return Err(TpmError::PolicyUnsealDenied);
    }
    let live_composite = live_pcrs.compute_composite_digest(blob.pcr_selection);
    let wrapping_key = derive_policy_wrapping_key(srk, blob.pcr_selection, &live_composite);
    let aad = build_policy_aad(
        blob.version,
        blob.pcr_selection,
        &live_composite,
        &blob.nonce,
        &blob.label,
    )
    .map_err(|_| TpmError::PolicyUnsealDenied)?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*wrapping_key));
    let aead_nonce = Nonce::from_slice(&blob.nonce);
    let plaintext = cipher
        .decrypt(
            aead_nonce,
            Payload {
                msg: &blob.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| TpmError::PolicyUnsealDenied)?;

    Ok(UnsealedSecret {
        inner: Zeroizing::new(plaintext),
    })
}

/// Unseals `blob` against an immutable [`PcrSnapshot`] using the TPM's [`SrkSecret`].
///
/// # Errors
///
/// Returns [`TpmError::PolicyUnsealDenied`] if the snapshot's composite digest diverges from the
/// sealed policy or AEAD authentication fails.
pub fn unseal_with_snapshot(
    srk: &SrkSecret,
    live_snapshot: &PcrSnapshot,
    blob: &SealedBlob,
) -> Result<UnsealedSecret> {
    let bank = PcrBank::from_snapshot(live_snapshot);
    unseal(srk, &bank, blob)
}

fn derive_policy_wrapping_key(
    srk: &SrkSecret,
    selection: PcrSelection,
    composite_sha256: &[u8; SHA256_DIGEST_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(SEAL_KEY_DOMAIN);
    hasher.update(srk.as_bytes());
    hasher.update(selection.mask().to_be_bytes());
    hasher.update(composite_sha256);
    Zeroizing::new(hasher.finalize().into())
}

fn build_policy_aad(
    version: u16,
    selection: PcrSelection,
    composite_sha256: &[u8; SHA256_DIGEST_LEN],
    nonce: &[u8; SEAL_NONCE_LEN],
    label: &str,
) -> Result<Vec<u8>> {
    let label_bytes = label.as_bytes();
    let Ok(label_len) = u32::try_from(label_bytes.len()) else {
        return Err(TpmError::SealEncryptionFailed);
    };
    let cap = SEAL_AAD_DOMAIN.len()
        + 2
        + 4
        + SHA256_DIGEST_LEN
        + SEAL_NONCE_LEN
        + 4
        + label_bytes.len();
    let mut aad = Vec::with_capacity(cap);
    aad.extend_from_slice(SEAL_AAD_DOMAIN);
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(&selection.mask().to_be_bytes());
    aad.extend_from_slice(composite_sha256);
    aad.extend_from_slice(nonce);
    aad.extend_from_slice(&label_len.to_be_bytes());
    aad.extend_from_slice(label_bytes);
    Ok(aad)
}

fn read_slice(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    let end = offset
        .checked_add(len)
        .ok_or(TpmError::SealedBlobTruncated {
            expected: usize::MAX,
            available: bytes.len(),
        })?;
    bytes.get(offset..end).ok_or(TpmError::SealedBlobTruncated {
        expected: end,
        available: bytes.len(),
    })
}

fn read_fixed<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N]> {
    let slice = read_slice(bytes, offset, N)?;
    slice.try_into().map_err(|_| TpmError::SealedBlobTruncated {
        expected: offset.saturating_add(N),
        available: bytes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapping_key_matches_documented_domain_separated_sha256() -> Result<()> {
        let srk = SrkSecret::from_bytes([0xAB; 32]);
        let sel = PcrSelection::from_indices(&[0, 4, 7])?;
        let composite = [0xCD; SHA256_DIGEST_LEN];

        let derived = derive_policy_wrapping_key(&srk, sel, &composite);

        let mut manual = Sha256::new();
        manual.update(b"TPM2-POLICY-PCR-SEAL-v1");
        manual.update([0xAB; 32]);
        manual.update(sel.mask().to_be_bytes());
        manual.update(composite);
        let expected: [u8; 32] = manual.finalize().into();

        assert_eq!(&*derived, &expected);
        Ok(())
    }
}
