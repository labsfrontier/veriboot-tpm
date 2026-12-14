//! TPM 2.0 Platform Configuration Register (PCR) bank (`PCR[0..23]`) with dual SHA-256 and
//! SHA-384 hash banks, exact extend semantics, composite digest computation, constant-time
//! verification, and TCG PC Client PCR role metadata.

use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256, Sha384};
use subtle::ConstantTimeEq;

use crate::error::{Result, TpmError};
use crate::serde_bytes;

/// Total number of standard TPM 2.0 Platform Configuration Registers (`PCR[0..23]`).
pub const PCR_COUNT: usize = 24;

/// Byte length of a SHA-256 PCR digest.
pub const SHA256_DIGEST_LEN: usize = 32;

/// Byte length of a SHA-384 PCR digest.
pub const SHA384_DIGEST_LEN: usize = 48;

/// Bitmask covering all 24 valid PCR indices (`bits 0..24`).
pub const VALID_PCR_MASK: u32 = 0x00FF_FFFF;

/// Supported TPM 2.0 PCR hash algorithm banks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PcrHashAlg {
    /// TPM_ALG_SHA256 (32-byte digests).
    Sha256,
    /// TPM_ALG_SHA384 (48-byte digests).
    Sha384,
}

/// Validated 24-bit TPM 2.0 PCR selection bitmap (`bits 0..24`, non-empty).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct PcrSelection(u32);

impl<'de> Deserialize<'de> for PcrSelection {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u32::deserialize(deserializer)?;
        Self::from_mask(raw).map_err(serde::de::Error::custom)
    }
}

impl PcrSelection {
    /// Constructs a validated [`PcrSelection`] from a raw 24-bit mask.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrSelectionMask`] if any reserved bit `>= 24` is set, or
    /// [`TpmError::EmptyPcrSelection`] if the mask is zero.
    pub fn from_mask(mask: u32) -> Result<Self> {
        if (mask & !VALID_PCR_MASK) != 0 {
            return Err(TpmError::InvalidPcrSelectionMask { mask });
        }
        if mask == 0 {
            return Err(TpmError::EmptyPcrSelection);
        }
        Ok(Self(mask))
    }

    /// Constructs a validated [`PcrSelection`] from a slice of PCR indices (`0..24`).
    ///
    /// Duplicate indices are idempotent.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if any index is `>= 24`, or
    /// [`TpmError::EmptyPcrSelection`] if `indices` is empty.
    pub fn from_indices(indices: &[u32]) -> Result<Self> {
        if indices.is_empty() {
            return Err(TpmError::EmptyPcrSelection);
        }
        let mut mask = 0u32;
        for &idx in indices {
            validate_pcr_index(idx)?;
            mask |= 1u32 << idx;
        }
        Ok(Self(mask))
    }

    /// Selects all 24 PCR registers (`0..24`).
    #[must_use]
    pub const fn all() -> Self {
        Self(VALID_PCR_MASK)
    }

    /// Selects the standard TCG PC Client measured-boot PCR set (`0, 1, 2, 4, 7, 8, 9`).
    #[must_use]
    pub const fn measured_boot_standard() -> Self {
        Self((1 << 0) | (1 << 1) | (1 << 2) | (1 << 4) | (1 << 7) | (1 << 8) | (1 << 9))
    }

    /// Returns the underlying 24-bit selection mask.
    #[must_use]
    pub const fn mask(self) -> u32 {
        self.0
    }

    /// Returns `true` if `index` (`0..24`) is present in this selection.
    #[must_use]
    pub const fn contains(self, index: u32) -> bool {
        if index >= PCR_COUNT as u32 {
            return false;
        }
        (self.0 & (1u32 << index)) != 0
    }

    /// Returns the number of selected PCR registers.
    #[must_use]
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }

    /// Returns all selected PCR indices in strictly ascending order (`0..24`).
    #[must_use]
    pub fn indices(self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.count() as usize);
        for idx in 0..(PCR_COUNT as u32) {
            if self.contains(idx) {
                out.push(idx);
            }
        }
        out
    }
}

/// Validates that `index` lies within `0..24` and returns it as `usize`.
///
/// # Errors
///
/// Returns [`TpmError::InvalidPcrIndex`] when `index >= 24`.
pub fn validate_pcr_index(index: u32) -> Result<usize> {
    if index >= PCR_COUNT as u32 {
        return Err(TpmError::InvalidPcrIndex { index });
    }
    Ok(index as usize)
}

/// Returns the standard TCG PC Client Platform Firmware Profile role description for `PCR[index]`.
///
/// # Errors
///
/// Returns [`TpmError::InvalidPcrIndex`] when `index >= 24`.
pub fn pcr_role_description(index: u32) -> Result<&'static str> {
    match index {
        0 => Ok("PCR0: Core SRTM/UEFI (CRTM, BIOS/UEFI Platform Firmware)"),
        1 => Ok("PCR1: Platform Config (SMBIOS, ACPI, UEFI Configuration)"),
        2 => Ok("PCR2: Option-ROMs & External UEFI Drivers"),
        3 => Ok("PCR3: Option-ROM Configuration & Data"),
        4 => Ok("PCR4: Bootloader/IPL (UEFI Boot Manager & EFI Applications)"),
        5 => Ok("PCR5: Boot Configuration & GPT Partition Table"),
        6 => Ok("PCR6: Host Platform State Transitions & Resume Events"),
        7 => Ok("PCR7: Secure Boot Policy (PK/KEK/db/dbx & Authorities)"),
        8 => Ok("PCR8: OS Kernel & Boot Command Line"),
        9 => Ok("PCR9: Initramfs/Hypervisor & Loaded Kernel Files"),
        10 => Ok("PCR10: OS Runtime Integrity / IMA Measurements"),
        11 => Ok("PCR11: Unified Kernel Image & Volume Access Control"),
        12..=15 => Ok("PCR12-15: Static OS & Platform-Specific Measurements"),
        16 => Ok("PCR16: Debug & Non-Persistent Testing Register"),
        17..=22 => Ok("PCR17-22: Dynamic Root of Trust for Measurement (DRTM)"),
        23 => Ok("PCR23: Application Support Register"),
        _ => Err(TpmError::InvalidPcrIndex { index }),
    }
}

/// Compares two 32-byte SHA-256 digests in constant time using [`subtle::ConstantTimeEq`].
#[must_use]
pub fn ct_eq_sha256(lhs: &[u8; SHA256_DIGEST_LEN], rhs: &[u8; SHA256_DIGEST_LEN]) -> bool {
    bool::from(lhs.ct_eq(rhs))
}

/// Compares two 48-byte SHA-384 digests in constant time using [`subtle::ConstantTimeEq`].
#[must_use]
pub fn ct_eq_sha384(lhs: &[u8; SHA384_DIGEST_LEN], rhs: &[u8; SHA384_DIGEST_LEN]) -> bool {
    bool::from(lhs.ct_eq(rhs))
}

/// Compares two arbitrary byte slices in constant time using [`subtle::ConstantTimeEq`].
#[must_use]
pub fn ct_eq_bytes(lhs: &[u8], rhs: &[u8]) -> bool {
    bool::from(lhs.ct_eq(rhs))
}

/// Computes `(SHA-256(data), SHA-384(data))` for a raw measurement payload.
#[must_use]
pub fn hash_measurement_dual(data: &[u8]) -> ([u8; SHA256_DIGEST_LEN], [u8; SHA384_DIGEST_LEN]) {
    let sha256_out: [u8; SHA256_DIGEST_LEN] = Sha256::digest(data).into();
    let sha384_out: [u8; SHA384_DIGEST_LEN] = Sha384::digest(data).into();
    (sha256_out, sha384_out)
}

/// Dual-bank TPM 2.0 Platform Configuration Register bank (`PCR[0..23]`) maintaining both
/// SHA-256 (32B) and SHA-384 (48B) irreversible hash chains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcrBank {
    sha256: [[u8; SHA256_DIGEST_LEN]; PCR_COUNT],
    sha384: [[u8; SHA384_DIGEST_LEN]; PCR_COUNT],
}

impl Default for PcrBank {
    fn default() -> Self {
        Self::new()
    }
}

impl PcrBank {
    /// Creates a power-on reset PCR bank with all 24 SHA-256 and SHA-384 registers zeroed.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sha256: [[0u8; SHA256_DIGEST_LEN]; PCR_COUNT],
            sha384: [[0u8; SHA384_DIGEST_LEN]; PCR_COUNT],
        }
    }

    /// Reconstructs a [`PcrBank`] from a [`PcrSnapshot`].
    #[must_use]
    pub const fn from_snapshot(snapshot: &PcrSnapshot) -> Self {
        Self {
            sha256: snapshot.sha256,
            sha384: snapshot.sha384,
        }
    }

    /// Resets all 24 PCR registers across both SHA-256 and SHA-384 banks to zero.
    pub fn reset(&mut self) {
        self.sha256 = [[0u8; SHA256_DIGEST_LEN]; PCR_COUNT];
        self.sha384 = [[0u8; SHA384_DIGEST_LEN]; PCR_COUNT];
    }

    /// Extends `PCR_sha256[index]` with exact TPM 2.0 semantics:
    /// `PCR_new = SHA-256(PCR_old || measurement_digest)`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `index >= 24`.
    pub fn extend_sha256(
        &mut self,
        index: u32,
        measurement_digest: &[u8; SHA256_DIGEST_LEN],
    ) -> Result<[u8; SHA256_DIGEST_LEN]> {
        let slot = validate_pcr_index(index)?;
        let mut hasher = Sha256::new();
        hasher.update(self.sha256[slot]);
        hasher.update(measurement_digest);
        let updated: [u8; SHA256_DIGEST_LEN] = hasher.finalize().into();
        self.sha256[slot] = updated;
        Ok(updated)
    }

    /// Extends `PCR_sha384[index]` with exact TPM 2.0 semantics:
    /// `PCR_new = SHA-384(PCR_old || measurement_digest)`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `index >= 24`.
    pub fn extend_sha384(
        &mut self,
        index: u32,
        measurement_digest: &[u8; SHA384_DIGEST_LEN],
    ) -> Result<[u8; SHA384_DIGEST_LEN]> {
        let slot = validate_pcr_index(index)?;
        let mut hasher = Sha384::new();
        hasher.update(self.sha384[slot]);
        hasher.update(measurement_digest);
        let updated: [u8; SHA384_DIGEST_LEN] = hasher.finalize().into();
        self.sha384[slot] = updated;
        Ok(updated)
    }

    /// Atomically extends both the SHA-256 and SHA-384 banks for `PCR[index]`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `index >= 24`.
    pub fn extend_dual(
        &mut self,
        index: u32,
        sha256_digest: &[u8; SHA256_DIGEST_LEN],
        sha384_digest: &[u8; SHA384_DIGEST_LEN],
    ) -> Result<([u8; SHA256_DIGEST_LEN], [u8; SHA384_DIGEST_LEN])> {
        let _ = validate_pcr_index(index)?;
        let new_256 = self.extend_sha256(index, sha256_digest)?;
        let new_384 = self.extend_sha384(index, sha384_digest)?;
        Ok((new_256, new_384))
    }

    /// Hashes `data` with both SHA-256 and SHA-384 and atomically extends `PCR[index]`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `index >= 24`.
    pub fn extend_data(
        &mut self,
        index: u32,
        data: &[u8],
    ) -> Result<([u8; SHA256_DIGEST_LEN], [u8; SHA384_DIGEST_LEN])> {
        let _ = validate_pcr_index(index)?;
        let (d256, d384) = hash_measurement_dual(data);
        self.extend_dual(index, &d256, &d384)
    }

    /// Reads the current 32-byte SHA-256 value of `PCR[index]`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `index >= 24`.
    pub fn read_sha256(&self, index: u32) -> Result<[u8; SHA256_DIGEST_LEN]> {
        let slot = validate_pcr_index(index)?;
        Ok(self.sha256[slot])
    }

    /// Reads the current 48-byte SHA-384 value of `PCR[index]`.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `index >= 24`.
    pub fn read_sha384(&self, index: u32) -> Result<[u8; SHA384_DIGEST_LEN]> {
        let slot = validate_pcr_index(index)?;
        Ok(self.sha384[slot])
    }

    /// Computes the TPM 2.0 SHA-256 composite digest over `selection`:
    /// `SHA-256(concat(PCR_sha256[i] for i in selection))` in ascending index order.
    #[must_use]
    pub fn compute_composite_digest(&self, selection: PcrSelection) -> [u8; SHA256_DIGEST_LEN] {
        let mut hasher = Sha256::new();
        for idx in 0..PCR_COUNT {
            if selection.contains(idx as u32) {
                hasher.update(self.sha256[idx]);
            }
        }
        hasher.finalize().into()
    }

    /// Computes the TPM 2.0 SHA-384 composite digest over `selection`:
    /// `SHA-384(concat(PCR_sha384[i] for i in selection))` in ascending index order.
    #[must_use]
    pub fn compute_composite_sha384(&self, selection: PcrSelection) -> [u8; SHA384_DIGEST_LEN] {
        let mut hasher = Sha384::new();
        for idx in 0..PCR_COUNT {
            if selection.contains(idx as u32) {
                hasher.update(self.sha384[idx]);
            }
        }
        hasher.finalize().into()
    }

    /// Captures a serializable, immutable snapshot of all 24 dual-bank PCR registers.
    #[must_use]
    pub const fn snapshot(&self) -> PcrSnapshot {
        PcrSnapshot {
            sha256: self.sha256,
            sha384: self.sha384,
        }
    }
}

/// Serializable representation of a single PCR register across both hash banks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcrRegisterEntry {
    /// PCR index (`0..24`).
    pub index: u32,
    /// TCG PC Client role description for this PCR.
    pub role: String,
    /// Current 32-byte SHA-256 register value.
    #[serde(with = "serde_bytes::bytes32")]
    pub sha256: [u8; SHA256_DIGEST_LEN],
    /// Current 48-byte SHA-384 register value.
    #[serde(with = "serde_bytes::bytes48")]
    pub sha384: [u8; SHA384_DIGEST_LEN],
}

/// Immutable snapshot of all 24 dual-bank TPM 2.0 PCR registers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcrSnapshot {
    sha256: [[u8; SHA256_DIGEST_LEN]; PCR_COUNT],
    sha384: [[u8; SHA384_DIGEST_LEN]; PCR_COUNT],
}

impl PcrSnapshot {
    /// Reads the SHA-256 digest of `PCR[index]` from this snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `index >= 24`.
    pub fn read_sha256(&self, index: u32) -> Result<[u8; SHA256_DIGEST_LEN]> {
        let slot = validate_pcr_index(index)?;
        Ok(self.sha256[slot])
    }

    /// Reads the SHA-384 digest of `PCR[index]` from this snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `index >= 24`.
    pub fn read_sha384(&self, index: u32) -> Result<[u8; SHA384_DIGEST_LEN]> {
        let slot = validate_pcr_index(index)?;
        Ok(self.sha384[slot])
    }

    /// Computes the SHA-256 composite digest over `selection`.
    #[must_use]
    pub fn compute_composite_digest(&self, selection: PcrSelection) -> [u8; SHA256_DIGEST_LEN] {
        PcrBank::from_snapshot(self).compute_composite_digest(selection)
    }

    /// Computes the SHA-384 composite digest over `selection`.
    #[must_use]
    pub fn compute_composite_sha384(&self, selection: PcrSelection) -> [u8; SHA384_DIGEST_LEN] {
        PcrBank::from_snapshot(self).compute_composite_sha384(selection)
    }

    /// Expands this snapshot into 24 annotated [`PcrRegisterEntry`] items (`0..24`).
    #[must_use]
    pub fn entries(&self) -> Vec<PcrRegisterEntry> {
        let mut out = Vec::with_capacity(PCR_COUNT);
        for idx in 0..PCR_COUNT {
            let pcr_idx = idx as u32;
            let role = match pcr_role_description(pcr_idx) {
                Ok(desc) => desc,
                Err(_) => "PCR",
            };
            out.push(PcrRegisterEntry {
                index: pcr_idx,
                role: String::from(role),
                sha256: self.sha256[idx],
                sha384: self.sha384[idx],
            });
        }
        out
    }

    /// Returns only the [`PcrRegisterEntry`] items selected by `selection`.
    #[must_use]
    pub fn selected_entries(&self, selection: PcrSelection) -> Vec<PcrRegisterEntry> {
        let mut out = Vec::with_capacity(selection.count() as usize);
        for idx in selection.indices() {
            let slot = idx as usize;
            let role = match pcr_role_description(idx) {
                Ok(desc) => desc,
                Err(_) => "PCR",
            };
            out.push(PcrRegisterEntry {
                index: idx,
                role: String::from(role),
                sha256: self.sha256[slot],
                sha384: self.sha384[slot],
            });
        }
        out
    }
}

impl Serialize for PcrSnapshot {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.entries().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PcrSnapshot {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries = Vec::<PcrRegisterEntry>::deserialize(deserializer)?;
        if entries.len() != PCR_COUNT {
            return Err(serde::de::Error::custom("expected exactly 24 PCR entries in PcrSnapshot"));
        }
        let mut sha256 = [[0u8; SHA256_DIGEST_LEN]; PCR_COUNT];
        let mut sha384 = [[0u8; SHA384_DIGEST_LEN]; PCR_COUNT];
        let mut seen = [false; PCR_COUNT];
        for entry in entries {
            let slot = validate_pcr_index(entry.index).map_err(serde::de::Error::custom)?;
            if seen[slot] {
                return Err(serde::de::Error::custom("duplicate PCR index in PcrSnapshot"));
            }
            seen[slot] = true;
            sha256[slot] = entry.sha256;
            sha384[slot] = entry.sha384;
        }
        Ok(Self { sha256, sha384 })
    }
}

/// Pinpointed per-PCR divergence between two [`PcrSnapshot`] states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcrDiff {
    /// PCR register index (`0..24`) where divergence was detected.
    pub pcr_index: u32,
    /// TCG PC Client role description of the mismatched register.
    pub role: String,
    /// Expected (attested or reference) SHA-256 register value.
    #[serde(with = "serde_bytes::bytes32")]
    pub expected_sha256: [u8; SHA256_DIGEST_LEN],
    /// Observed (replayed or candidate) SHA-256 register value.
    #[serde(with = "serde_bytes::bytes32")]
    pub actual_sha256: [u8; SHA256_DIGEST_LEN],
    /// Expected (attested or reference) SHA-384 register value.
    #[serde(with = "serde_bytes::bytes48")]
    pub expected_sha384: [u8; SHA384_DIGEST_LEN],
    /// Observed (replayed or candidate) SHA-384 register value.
    #[serde(with = "serde_bytes::bytes48")]
    pub actual_sha384: [u8; SHA384_DIGEST_LEN],
    /// Whether the SHA-256 bank matched in constant time.
    pub sha256_matches: bool,
    /// Whether the SHA-384 bank matched in constant time.
    pub sha384_matches: bool,
}

/// Compares every PCR in `selection` between `expected` and `actual` in constant time, returning
/// a [`PcrDiff`] entry for each PCR that differs in either the SHA-256 or SHA-384 bank.
#[must_use]
pub fn diff_pcr_snapshots(
    expected: &PcrSnapshot,
    actual: &PcrSnapshot,
    selection: PcrSelection,
) -> Vec<PcrDiff> {
    let mut diffs = Vec::new();
    for idx in selection.indices() {
        let slot = idx as usize;
        let exp256 = expected.sha256[slot];
        let act256 = actual.sha256[slot];
        let exp384 = expected.sha384[slot];
        let act384 = actual.sha384[slot];
        let sha256_matches = ct_eq_sha256(&exp256, &act256);
        let sha384_matches = ct_eq_sha384(&exp384, &act384);
        if !sha256_matches || !sha384_matches {
            let role = match pcr_role_description(idx) {
                Ok(desc) => desc,
                Err(_) => "PCR",
            };
            diffs.push(PcrDiff {
                pcr_index: idx,
                role: String::from(role),
                expected_sha256: exp256,
                actual_sha256: act256,
                expected_sha384: exp384,
                actual_sha384: act384,
                sha256_matches,
                sha384_matches,
            });
        }
    }
    diffs
}
