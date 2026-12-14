//! Hardware Monotonic NV-Index Counters (`NV_DefineSpace` / `NV_Increment` / `NV_Read`) and
//! Compound `TPM2_PolicyPCR + TPM2_PolicyNV` Anti-Rollback Secret Sealing.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Result, TpmError};
use crate::pcr::{PcrBank, PcrSelection, SHA256_DIGEST_LEN};
use crate::quote::SrkSecret;
use crate::seal::{
    PcrPolicy, UnsealedSecret, MAX_SEAL_CIPHERTEXT_LEN, MAX_SEAL_LABEL_LEN, SEAL_NONCE_LEN,
};
use crate::serde_bytes;

/// Standard persistent NV-Index handle tracking monotonic platform boot epochs.
pub const NV_IDX_BOOT_EPOCH: u32 = 0x0140_0001;

/// Standard persistent NV-Index handle tracking hardware minimum Security Version Number (`SVN`).
pub const NV_IDX_MIN_SVN: u32 = 0x0140_0002;

/// Standard persistent NV-Index handle tracking monotonic security policy epochs.
pub const NV_IDX_POLICY_EPOCH: u32 = 0x0140_0003;

/// Maximum number of NV-Index counter spaces permitted inside a single [`NvCounterBank`].
pub const MAX_NV_INDICES: usize = 64;

/// Wire format version for [`NvSealedBlob`].
pub const NV_SEALED_BLOB_VERSION: u16 = 1;

const NV_SEAL_KEY_DOMAIN: &[u8] = b"TPM2-POLICY-PCR-NV-SEAL-v1";
const NV_SEAL_AAD_DOMAIN: &[u8] = b"TPM2-PCR-NV-AAD-v1";

/// Serializable metadata and live value of a single persistent monotonic NV-Index counter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvCounterEntry {
    /// 32-bit TPM 2.0 NV-Index handle (e.g., [`NV_IDX_BOOT_EPOCH`]).
    pub index: u32,
    /// Human-readable counter label.
    pub label: String,
    /// Current persistent monotonic counter value (can only increment).
    pub value: u64,
}

/// Persistent bank of hardware monotonic NV-Index counters surviving platform reboots.
///
/// Enforces strict monotonicity: defined counters may only increment via [`Self::nv_increment`]
/// or advance forward via [`Self::nv_advance_to`]; any attempt to decrement or redefine an
/// existing index is rejected with typed errors.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NvCounterBank {
    entries: BTreeMap<u32, NvCounterEntry>,
}

impl NvCounterBank {
    /// Creates an empty NV counter bank.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Creates an NV counter bank pre-provisioned with the 3 standard hardware counters
    /// ([`NV_IDX_BOOT_EPOCH`], [`NV_IDX_MIN_SVN`], [`NV_IDX_POLICY_EPOCH`]) initialized to `1`.
    #[must_use]
    pub fn with_standard_counters() -> Self {
        let mut bank = Self::new();
        let _ = bank.nv_define_space(NV_IDX_BOOT_EPOCH, "boot-epoch", 1);
        let _ = bank.nv_define_space(NV_IDX_MIN_SVN, "min-svn", 1);
        let _ = bank.nv_define_space(NV_IDX_POLICY_EPOCH, "policy-epoch", 1);
        bank
    }

    /// Implements `TPM2_NV_DefineSpace`: defines a new monotonic NV counter at `index` with
    /// `initial_value`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvIndexAlreadyDefined`] if `index` is already defined, or
    /// [`TpmError::KeyError`] if [`MAX_NV_INDICES`] capacity is exceeded.
    pub fn nv_define_space(
        &mut self,
        index: u32,
        label: impl Into<String>,
        initial_value: u64,
    ) -> Result<NvCounterEntry> {
        if self.entries.contains_key(&index) {
            return Err(TpmError::NvIndexAlreadyDefined { index });
        }
        if self.entries.len() >= MAX_NV_INDICES {
            return Err(TpmError::KeyError("NV counter bank capacity reached"));
        }
        let entry = NvCounterEntry {
            index,
            label: label.into(),
            value: initial_value,
        };
        self.entries.insert(index, entry.clone());
        Ok(entry)
    }

    /// Implements `TPM2_NV_Increment`: strictly increments the counter at `index` by `1` and
    /// returns the new value.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvIndexNotDefined`] if `index` is undefined, or
    /// [`TpmError::NvCounterOverflow`] if the counter is already `u64::MAX`.
    pub fn nv_increment(&mut self, index: u32) -> Result<u64> {
        let Some(entry) = self.entries.get_mut(&index) else {
            return Err(TpmError::NvIndexNotDefined { index });
        };
        let Some(next) = entry.value.checked_add(1) else {
            return Err(TpmError::NvCounterOverflow { index });
        };
        entry.value = next;
        Ok(next)
    }

    /// Advances the counter at `index` forward to `target`, strictly rejecting any rollback
    /// (`target < current`).
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvIndexNotDefined`] if `index` is undefined, or
    /// [`TpmError::NvRollbackRejected`] if `target < current`.
    pub fn nv_advance_to(&mut self, index: u32, target: u64) -> Result<u64> {
        let Some(entry) = self.entries.get_mut(&index) else {
            return Err(TpmError::NvIndexNotDefined { index });
        };
        if target < entry.value {
            return Err(TpmError::NvRollbackRejected {
                index,
                current: entry.value,
                attempted: target,
            });
        }
        entry.value = target;
        Ok(target)
    }

    /// Implements `TPM2_NV_Read`: reads the current monotonic counter value at `index`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvIndexNotDefined`] if `index` has not been defined.
    pub fn nv_read(&self, index: u32) -> Result<u64> {
        let Some(entry) = self.entries.get(&index) else {
            return Err(TpmError::NvIndexNotDefined { index });
        };
        Ok(entry.value)
    }

    /// Returns the full [`NvCounterEntry`] metadata for `index`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvIndexNotDefined`] if `index` has not been defined.
    pub fn nv_entry(&self, index: u32) -> Result<&NvCounterEntry> {
        self.entries
            .get(&index)
            .ok_or(TpmError::NvIndexNotDefined { index })
    }

    /// Returns a deterministic, index-sorted snapshot of all defined NV counters.
    #[must_use]
    pub fn snapshot(&self) -> Vec<NvCounterEntry> {
        self.entries.values().cloned().collect()
    }

    /// Returns the number of defined NV counters.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no NV counters are defined.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Compound `TPM2_PolicyPCR + TPM2_PolicyNV` sealing policy requiring BOTH:
/// 1. Live PCR composite digest over `pcr_policy.selection` equals
///    `pcr_policy.expected_composite_sha256`
/// 2. Live hardware monotonic NV counter at `nv_index` satisfies `live_nv >= min_required_nv`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPcrNv {
    /// Target `TPM2_PolicyPCR` selection and expected SHA-256 composite digest.
    pub pcr_policy: PcrPolicy,
    /// Bound 32-bit NV-Index counter handle.
    pub nv_index: u32,
    /// Minimum monotonic NV counter value required to authorize unsealing (`live >= min`).
    pub min_required_nv: u64,
}

impl PolicyPcrNv {
    /// Creates an explicit compound [`PolicyPcrNv`] policy.
    #[must_use]
    pub const fn new(pcr_policy: PcrPolicy, nv_index: u32, min_required_nv: u64) -> Self {
        Self {
            pcr_policy,
            nv_index,
            min_required_nv,
        }
    }

    /// Captures a compound [`PolicyPcrNv`] from the current live PCR bank and NV counter value.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::NvIndexNotDefined`] if `nv_index` is not defined in `nv_bank`.
    pub fn from_live(
        pcr_bank: &PcrBank,
        selection: PcrSelection,
        nv_bank: &NvCounterBank,
        nv_index: u32,
    ) -> Result<Self> {
        let min_required_nv = nv_bank.nv_read(nv_index)?;
        let pcr_policy = PcrPolicy::from_bank(pcr_bank, selection);
        Ok(Self {
            pcr_policy,
            nv_index,
            min_required_nv,
        })
    }
}

/// Ciphertext and compound `PolicyPCR + PolicyNV` metadata produced by
/// [`seal_with_nv_policy_and_nonce`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvSealedBlob {
    /// Wire format version (currently [`NV_SEALED_BLOB_VERSION`]).
    pub version: u16,
    /// PCR selection bound into both the derived wrapping key and AEAD AAD.
    pub pcr_selection: PcrSelection,
    /// Monotonic NV-Index handle bound into both the derived wrapping key and AEAD AAD.
    pub nv_index: u32,
    /// Minimum required monotonic NV counter floor bound into wrapping key and AEAD AAD.
    pub min_required_nv: u64,
    /// Human-readable label authenticated in AEAD AAD.
    pub label: String,
    /// Unique 96-bit ChaCha20-Poly1305 AEAD nonce.
    #[serde(with = "serde_bytes::bytes12")]
    pub nonce: [u8; SEAL_NONCE_LEN],
    /// ChaCha20-Poly1305 ciphertext + 16-byte Poly1305 authentication tag.
    #[serde(with = "serde_bytes::byte_vec")]
    pub ciphertext: Vec<u8>,
}

/// Seals `plaintext` under a compound [`PolicyPcrNv`] (`PolicyPCR + PolicyNV`) using `srk` and
/// a caller-supplied 96-bit `nonce`.
///
/// # Errors
///
/// Returns [`TpmError::SealEncryptionFailed`] if `label` or `plaintext` exceeds bounds or AEAD
/// encryption fails.
pub fn seal_with_nv_policy_and_nonce(
    srk: &SrkSecret,
    policy: &PolicyPcrNv,
    label: impl Into<String>,
    plaintext: &[u8],
    nonce: [u8; SEAL_NONCE_LEN],
) -> Result<NvSealedBlob> {
    let label = label.into();
    if label.len() > MAX_SEAL_LABEL_LEN || plaintext.len() > MAX_SEAL_CIPHERTEXT_LEN {
        return Err(TpmError::SealEncryptionFailed);
    }

    let wrapping_key = derive_nv_policy_wrapping_key(
        srk,
        policy.pcr_policy.selection,
        &policy.pcr_policy.expected_composite_sha256,
        policy.nv_index,
        policy.min_required_nv,
    );
    let aad = build_nv_policy_aad(
        NV_SEALED_BLOB_VERSION,
        policy.pcr_policy.selection,
        &policy.pcr_policy.expected_composite_sha256,
        policy.nv_index,
        policy.min_required_nv,
        &nonce,
        &label,
    )?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*wrapping_key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| TpmError::SealEncryptionFailed)?;

    Ok(NvSealedBlob {
        version: NV_SEALED_BLOB_VERSION,
        pcr_selection: policy.pcr_policy.selection,
        nv_index: policy.nv_index,
        min_required_nv: policy.min_required_nv,
        label,
        nonce,
        ciphertext,
    })
}

/// Unseals `blob` against **both** the live [`PcrBank`] and live [`NvCounterBank`].
///
/// Enforces:
/// 1. `live_nv >= blob.min_required_nv` (failing with [`TpmError::NvPolicyDenied`] on rollback!)
/// 2. Live PCR composite digest + authenticated `nv_index`/`min_required_nv`/`label` AAD match
///    via ChaCha20-Poly1305 (failing with [`TpmError::PolicyUnsealDenied`] if PCRs diverged or
///    if any metadata — including `min_required_nv` — was tampered with!).
///
/// # Errors
///
/// - [`TpmError::NvIndexNotDefined`] if `blob.nv_index` is not defined in `live_nv`
/// - [`TpmError::NvPolicyDenied`] if `live_nv < blob.min_required_nv`
/// - [`TpmError::PolicyUnsealDenied`] if `blob.version` is unsupported, PCRs diverged, `srk`
///   differs, or any field/AAD/ciphertext byte was tampered with
pub fn unseal_with_nv_policy(
    srk: &SrkSecret,
    live_pcrs: &PcrBank,
    live_nv: &NvCounterBank,
    blob: &NvSealedBlob,
) -> Result<UnsealedSecret> {
    if blob.version != NV_SEALED_BLOB_VERSION {
        return Err(TpmError::PolicyUnsealDenied);
    }

    let observed_nv = live_nv.nv_read(blob.nv_index)?;
    if observed_nv < blob.min_required_nv {
        return Err(TpmError::NvPolicyDenied {
            index: blob.nv_index,
            observed: observed_nv,
            min_required: blob.min_required_nv,
        });
    }

    let live_composite = live_pcrs.compute_composite_digest(blob.pcr_selection);
    let wrapping_key = derive_nv_policy_wrapping_key(
        srk,
        blob.pcr_selection,
        &live_composite,
        blob.nv_index,
        blob.min_required_nv,
    );
    let aad = build_nv_policy_aad(
        blob.version,
        blob.pcr_selection,
        &live_composite,
        blob.nv_index,
        blob.min_required_nv,
        &blob.nonce,
        &blob.label,
    )
    .map_err(|_| TpmError::PolicyUnsealDenied)?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*wrapping_key));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&blob.nonce),
            Payload {
                msg: &blob.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| TpmError::PolicyUnsealDenied)?;

    Ok(UnsealedSecret::from_zeroizing(Zeroizing::new(plaintext)))
}

fn derive_nv_policy_wrapping_key(
    srk: &SrkSecret,
    selection: PcrSelection,
    composite_sha256: &[u8; SHA256_DIGEST_LEN],
    nv_index: u32,
    min_required_nv: u64,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(NV_SEAL_KEY_DOMAIN);
    hasher.update(srk.as_bytes());
    hasher.update(selection.mask().to_be_bytes());
    hasher.update(composite_sha256);
    hasher.update(nv_index.to_be_bytes());
    hasher.update(min_required_nv.to_be_bytes());
    Zeroizing::new(hasher.finalize().into())
}

fn build_nv_policy_aad(
    version: u16,
    selection: PcrSelection,
    composite_sha256: &[u8; SHA256_DIGEST_LEN],
    nv_index: u32,
    min_required_nv: u64,
    nonce: &[u8; SEAL_NONCE_LEN],
    label: &str,
) -> Result<Vec<u8>> {
    let label_bytes = label.as_bytes();
    let Ok(label_len) = u32::try_from(label_bytes.len()) else {
        return Err(TpmError::SealEncryptionFailed);
    };
    let cap = NV_SEAL_AAD_DOMAIN.len()
        + 2
        + 4
        + SHA256_DIGEST_LEN
        + 4
        + 8
        + SEAL_NONCE_LEN
        + 4
        + label_bytes.len();
    let mut aad = Vec::with_capacity(cap);
    aad.extend_from_slice(NV_SEAL_AAD_DOMAIN);
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(&selection.mask().to_be_bytes());
    aad.extend_from_slice(composite_sha256);
    aad.extend_from_slice(&nv_index.to_be_bytes());
    aad.extend_from_slice(&min_required_nv.to_be_bytes());
    aad.extend_from_slice(nonce);
    aad.extend_from_slice(&label_len.to_be_bytes());
    aad.extend_from_slice(label_bytes);
    Ok(aad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nv_policy_wrapping_key_binds_index_and_min_floor() -> Result<()> {
        let srk = SrkSecret::from_bytes([0x77; 32]);
        let sel = PcrSelection::from_indices(&[0, 7])?;
        let comp = [0x88; SHA256_DIGEST_LEN];

        let k1 = derive_nv_policy_wrapping_key(&srk, sel, &comp, NV_IDX_MIN_SVN, 3);
        let k2 = derive_nv_policy_wrapping_key(&srk, sel, &comp, NV_IDX_MIN_SVN, 4);
        let k3 = derive_nv_policy_wrapping_key(&srk, sel, &comp, NV_IDX_BOOT_EPOCH, 3);

        assert_ne!(&*k1, &*k2);
        assert_ne!(&*k1, &*k3);

        let mut manual = Sha256::new();
        manual.update(b"TPM2-POLICY-PCR-NV-SEAL-v1");
        manual.update([0x77; 32]);
        manual.update(sel.mask().to_be_bytes());
        manual.update(comp);
        manual.update(NV_IDX_MIN_SVN.to_be_bytes());
        manual.update(3u64.to_be_bytes());
        let expected: [u8; 32] = manual.finalize().into();
        assert_eq!(&*k1, &expected);
        Ok(())
    }
}
