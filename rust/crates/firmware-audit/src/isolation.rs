//! Micro-Hypervisor Stage-2 EPT, IOMMU DMA, and SMM SMRAM memory-domain isolation verifier.
//!
//! Performs formal static invariant verification over physical address mappings spanning five
//! hardware privilege domains (`SmmSmram`, `Hypervisor`, `SecureEnclave`, `OsKernel`,
//! `DmaDevice`):
//!
//! 1. **Zero Unauthorized Cross-Domain Physical Frame Overlaps**: Proves no two distinct
//!    privilege domains map overlapping physical address ranges `[base, base + size)`.
//! 2. **Strict `W^X` Enforcement**: Proves `SmmSmram`, `Hypervisor`, and `SecureEnclave`
//!    contain zero simultaneously writable and executable (`write && execute`) regions.
//! 3. **DMA Isolation Invariant**: Proves no privileged non-DMA domain (`SmmSmram`,
//!    `Hypervisor`, `SecureEnclave`, `OsKernel`) is exposed with `dma_accessible == true`.
//! 4. **SMM Lock-Bit Enforcement**: Proves `smm_d_lck == true`, `smm_tseg_locked == true`,
//!    and `smm_rwx_present == false`.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::spi_image::FirmwareVolumeHeader;

/// Hardware privilege domain owning a physical address mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MemoryDomain {
    /// System Management Mode SMRAM / TSEG (`Ring -2`).
    SmmSmram,
    /// Micro-Hypervisor / VMM Stage-2 EPT domain (`Ring -1`).
    Hypervisor,
    /// Hardware Confidential Compute / Trusted Execution Environment enclave.
    SecureEnclave,
    /// Operating System kernel address space (`Ring 0`).
    OsKernel,
    /// Peripheral / PCIe IOMMU DMA aperture.
    DmaDevice,
}

impl MemoryDomain {
    /// All five supported hardware privilege domains.
    pub const ALL: [Self; 5] = [
        Self::SmmSmram,
        Self::Hypervisor,
        Self::SecureEnclave,
        Self::OsKernel,
        Self::DmaDevice,
    ];

    /// Returns the concise display name of the domain.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SmmSmram => "SmmSmram",
            Self::Hypervisor => "Hypervisor",
            Self::SecureEnclave => "SecureEnclave",
            Self::OsKernel => "OsKernel",
            Self::DmaDevice => "DmaDevice",
        }
    }

    /// Returns `true` for high-assurance domains that strictly forbid `W && X` frames.
    pub const fn requires_strict_wx(self) -> bool {
        matches!(self, Self::SmmSmram | Self::Hypervisor | Self::SecureEnclave)
    }

    /// Returns `true` for domains whose frames must never be marked `dma_accessible`.
    pub const fn forbids_dma_access(self) -> bool {
        !matches!(self, Self::DmaDevice)
    }
}

impl fmt::Display for MemoryDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Access permissions applied to a physical memory region in Stage-2 EPT / IOMMU tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryPermissions {
    /// Region permits reads.
    pub read: bool,
    /// Region permits writes.
    pub write: bool,
    /// Region permits instruction fetch / execution.
    pub execute: bool,
    /// Region is mapped in IOMMU DMA translation tables.
    pub dma_accessible: bool,
}

impl MemoryPermissions {
    /// Read + Execute (`R-X`), non-DMA code mapping.
    pub const fn rx() -> Self {
        Self {
            read: true,
            write: false,
            execute: true,
            dma_accessible: false,
        }
    }

    /// Read + Write (`RW-`), non-DMA data mapping.
    pub const fn rw() -> Self {
        Self {
            read: true,
            write: true,
            execute: false,
            dma_accessible: false,
        }
    }

    /// Read + Write + DMA (`RW-+DMA`) mapping for isolated peripheral IOMMU rings.
    pub const fn dma_rw() -> Self {
        Self {
            read: true,
            write: true,
            execute: false,
            dma_accessible: true,
        }
    }

    /// Returns `true` if the region is simultaneously writable and executable (`W && X`).
    pub const fn is_wx_violation(&self) -> bool {
        self.write && self.execute
    }

    /// Formats permissions concisely (e.g. `"R-X"`, `"RW-"`, `"RWX+DMA"`).
    pub fn flags_string(&self) -> String {
        let mut s = String::with_capacity(8);
        s.push(if self.read { 'R' } else { '-' });
        s.push(if self.write { 'W' } else { '-' });
        s.push(if self.execute { 'X' } else { '-' });
        if self.dma_accessible {
            s.push_str("+DMA");
        }
        s
    }
}

/// Physical memory mapping entry `[base, base + size)` belonging to a hardware domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRegion {
    /// Unique descriptive label for this physical memory region.
    pub label: String,
    /// Hardware privilege domain owning this region.
    pub domain: MemoryDomain,
    /// Inclusive starting physical address.
    pub base: u64,
    /// Region byte length (must be `> 0` and must not overflow `u64`).
    pub size: u64,
    /// Stage-2 EPT / IOMMU access permissions.
    pub perms: MemoryPermissions,
}

impl MemoryRegion {
    /// Returns the exclusive ending physical address `base + size`, or `None` on overflow.
    pub const fn end(&self) -> Option<u64> {
        self.base.checked_add(self.size)
    }

    /// Returns `Some((overlap_start, overlap_end))` if half-open ranges intersect.
    pub fn overlap_range(&self, other: &Self) -> Option<(u64, u64)> {
        if self.size == 0 || other.size == 0 {
            return None;
        }
        let end_a = self.end()?;
        let end_b = other.end()?;
        let start = self.base.max(other.base);
        let end = end_a.min(end_b);
        if start < end {
            Some((start, end))
        } else {
            None
        }
    }
}

/// SMM hardware lock-bit state extracted from the platform firmware header or chipset registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmmLockState {
    /// SMRAM `D_LCK` lock bit (`true` required).
    pub smm_d_lck: bool,
    /// SMM TSEG range lock bit (`true` required).
    pub smm_tseg_locked: bool,
    /// Whether an RWX SMRAM frame was reported in firmware (`false` required).
    pub smm_rwx_present: bool,
}

impl SmmLockState {
    /// Returns the healthy, fully locked SMM state.
    pub const fn locked() -> Self {
        Self {
            smm_d_lck: true,
            smm_tseg_locked: true,
            smm_rwx_present: false,
        }
    }
}

impl From<&FirmwareVolumeHeader> for SmmLockState {
    fn from(header: &FirmwareVolumeHeader) -> Self {
        Self {
            smm_d_lck: header.smm_d_lck,
            smm_tseg_locked: header.smm_tseg_locked,
            smm_rwx_present: header.smm_rwx_present,
        }
    }
}

/// Complete Stage-2 EPT, IOMMU, and SMM isolation manifest submitted for static verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationManifest {
    /// Hardware SMM lock-bit configuration.
    pub smm_locks: SmmLockState,
    /// Physical address mappings across all hardware privilege domains.
    pub regions: Vec<MemoryRegion>,
}

/// Classification of a memory-domain isolation invariant violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IsolationViolationKind {
    /// Two distinct privilege domains map overlapping physical address frames.
    DomainOverlap,
    /// A privileged non-DMA domain region has `dma_accessible == true`.
    DmaExposure,
    /// A strict `W^X` domain (`SmmSmram`, `Hypervisor`, or `SecureEnclave`) has `W && X`.
    WxViolation,
    /// SMM `D_LCK` lock bit is cleared, leaving SMRAM writable from Ring 0.
    SmmUnlocked,
    /// SMM TSEG base/limit lock bit is cleared.
    SmmTsegUnlocked,
    /// Firmware reported an RWX SMRAM mapping.
    SmmRwxPresent,
    /// Region has zero size or overflows the 64-bit physical address space.
    InvalidRegion,
}

impl IsolationViolationKind {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` violation code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DomainOverlap => "DOMAIN_OVERLAP",
            Self::DmaExposure => "DMA_EXPOSURE",
            Self::WxViolation => "WX_VIOLATION",
            Self::SmmUnlocked => "SMM_UNLOCKED",
            Self::SmmTsegUnlocked => "SMM_TSEG_UNLOCKED",
            Self::SmmRwxPresent => "SMM_RWX_PRESENT",
            Self::InvalidRegion => "INVALID_REGION",
        }
    }
}

/// Detailed isolation invariant violation emitted by [`verify_isolation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationViolation {
    /// Violation classification.
    pub kind: IsolationViolationKind,
    /// Primary hardware privilege domain involved.
    pub primary_domain: MemoryDomain,
    /// Secondary domain involved in a cross-domain overlap, if applicable.
    pub secondary_domain: Option<MemoryDomain>,
    /// Label of the primary offending region or hardware register.
    pub primary_region: String,
    /// Label of the secondary overlapping region, if applicable.
    pub secondary_region: Option<String>,
    /// Inclusive physical start address of an overlapping frame range, if applicable.
    pub overlap_base: Option<u64>,
    /// Byte length of an overlapping frame range, if applicable.
    pub overlap_size: Option<u64>,
    /// Concise human-readable description of the invariant violation.
    pub description: String,
}

/// Sorted physical memory-map entry formatted for SVG memory-domain visualization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainMapEntry {
    /// Region label.
    pub label: String,
    /// Owning hardware privilege domain.
    pub domain: MemoryDomain,
    /// Inclusive physical start address.
    pub base: u64,
    /// Exclusive physical end address.
    pub end: u64,
    /// Byte size of the region.
    pub size: u64,
    /// Hex-formatted base physical address (`"0x..."`).
    pub base_hex: String,
    /// Hex-formatted end physical address (`"0x..."`).
    pub end_hex: String,
    /// Compact permission string (e.g. `"R-X"`, `"RW-+DMA"`).
    pub perms_str: String,
    /// Whether the region is exposed to IOMMU DMA.
    pub dma_accessible: bool,
    /// `true` if any isolation violation implicated this region.
    pub has_violation: bool,
}

/// Structured output of the Stage-2 EPT / IOMMU / SMM memory-domain isolation verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationAuditReport {
    /// `true` iff zero invariant violations were detected.
    pub passed: bool,
    /// Number of distinct hardware privilege domains represented in the manifest.
    pub domains_checked: usize,
    /// Total number of physical memory regions inspected.
    pub regions_checked: usize,
    /// Hardware SMM lock-bit state audited.
    pub smm_locks: SmmLockState,
    /// All invariant violations discovered (empty iff `passed == true`).
    pub violations: Vec<IsolationViolation>,
    /// Physical address map sorted by `base`, ready for SVG visualization.
    pub domain_map: Vec<DomainMapEntry>,
}

/// Runs all formal static Stage-2 EPT, IOMMU DMA, `W^X`, and SMM lock-bit isolation checks.
pub fn verify_isolation(manifest: &IsolationManifest) -> IsolationAuditReport {
    let mut violations = Vec::new();
    let mut implicated_indices = BTreeSet::new();
    let mut domains_present = BTreeSet::new();

    // 1. SMM hardware lock-bit enforcement.
    if !manifest.smm_locks.smm_d_lck {
        violations.push(IsolationViolation {
            kind: IsolationViolationKind::SmmUnlocked,
            primary_domain: MemoryDomain::SmmSmram,
            secondary_domain: None,
            primary_region: "SMRAMC.D_LCK".to_owned(),
            secondary_region: None,
            overlap_base: None,
            overlap_size: None,
            description: "SMM D_LCK lock bit is clear; Ring-0 code can modify SMRAM".to_owned(),
        });
    }
    if !manifest.smm_locks.smm_tseg_locked {
        violations.push(IsolationViolation {
            kind: IsolationViolationKind::SmmTsegUnlocked,
            primary_domain: MemoryDomain::SmmSmram,
            secondary_domain: None,
            primary_region: "TSEGMB.LOCK".to_owned(),
            secondary_region: None,
            overlap_base: None,
            overlap_size: None,
            description: "SMM TSEG boundary lock bit is clear; TSEG window can be relocated"
                .to_owned(),
        });
    }
    if manifest.smm_locks.smm_rwx_present {
        violations.push(IsolationViolation {
            kind: IsolationViolationKind::SmmRwxPresent,
            primary_domain: MemoryDomain::SmmSmram,
            secondary_domain: None,
            primary_region: "SMRAM_PT_RWX".to_owned(),
            secondary_region: None,
            overlap_base: None,
            overlap_size: None,
            description: "SMM page tables report writable+executable (RWX) SMRAM frames".to_owned(),
        });
    }

    // 2. Per-region validity, W^X enforcement, and DMA exposure checks.
    for (idx, region) in manifest.regions.iter().enumerate() {
        domains_present.insert(region.domain);

        if region.size == 0 || region.end().is_none() {
            implicated_indices.insert(idx);
            violations.push(IsolationViolation {
                kind: IsolationViolationKind::InvalidRegion,
                primary_domain: region.domain,
                secondary_domain: None,
                primary_region: region.label.clone(),
                secondary_region: None,
                overlap_base: None,
                overlap_size: None,
                description: format!(
                    "region `{}` ({}) has invalid zero size or 64-bit address overflow",
                    region.label, region.domain
                ),
            });
            continue;
        }

        if region.domain.requires_strict_wx() && region.perms.is_wx_violation() {
            implicated_indices.insert(idx);
            violations.push(IsolationViolation {
                kind: IsolationViolationKind::WxViolation,
                primary_domain: region.domain,
                secondary_domain: None,
                primary_region: region.label.clone(),
                secondary_region: None,
                overlap_base: Some(region.base),
                overlap_size: Some(region.size),
                description: format!(
                    "strict W^X violation in {} region `{}` at 0x{:08x}..0x{:08x} ({})",
                    region.domain,
                    region.label,
                    region.base,
                    region.base.saturating_add(region.size),
                    region.perms.flags_string()
                ),
            });
        }

        if region.domain.forbids_dma_access() && region.perms.dma_accessible {
            implicated_indices.insert(idx);
            violations.push(IsolationViolation {
                kind: IsolationViolationKind::DmaExposure,
                primary_domain: region.domain,
                secondary_domain: Some(MemoryDomain::DmaDevice),
                primary_region: region.label.clone(),
                secondary_region: None,
                overlap_base: Some(region.base),
                overlap_size: Some(region.size),
                description: format!(
                    "privileged {} region `{}` is dangerously marked dma_accessible",
                    region.domain, region.label
                ),
            });
        }
    }

    // 3. Exhaustive pairwise cross-domain physical-frame overlap checks.
    for (i, a) in manifest.regions.iter().enumerate() {
        for (j, b) in manifest.regions.iter().enumerate().skip(i + 1) {
            if a.domain == b.domain {
                continue;
            }
            if let Some((start, end)) = a.overlap_range(b) {
                let overlap_size = end.saturating_sub(start);
                implicated_indices.insert(i);
                implicated_indices.insert(j);
                violations.push(IsolationViolation {
                    kind: IsolationViolationKind::DomainOverlap,
                    primary_domain: a.domain,
                    secondary_domain: Some(b.domain),
                    primary_region: a.label.clone(),
                    secondary_region: Some(b.label.clone()),
                    overlap_base: Some(start),
                    overlap_size: Some(overlap_size),
                    description: format!(
                        "cross-domain physical overlap between {} (`{}`) and {} (`{}`) \
                         at 0x{:08x}..0x{:08x} ({} bytes)",
                        a.domain, a.label, b.domain, b.label, start, end, overlap_size
                    ),
                });
            }
        }
    }

    // 4. Build sorted SVG-ready physical memory domain map.
    let mut domain_map: Vec<DomainMapEntry> = manifest
        .regions
        .iter()
        .enumerate()
        .map(|(idx, region)| {
            let end = region.base.saturating_add(region.size);
            DomainMapEntry {
                label: region.label.clone(),
                domain: region.domain,
                base: region.base,
                end,
                size: region.size,
                base_hex: format!("0x{:08x}", region.base),
                end_hex: format!("0x{:08x}", end),
                perms_str: region.perms.flags_string(),
                dma_accessible: region.perms.dma_accessible,
                has_violation: implicated_indices.contains(&idx),
            }
        })
        .collect();
    domain_map.sort_by_key(|entry| (entry.base, entry.end, entry.domain));

    IsolationAuditReport {
        passed: violations.is_empty(),
        domains_checked: domains_present.len(),
        regions_checked: manifest.regions.len(),
        smm_locks: manifest.smm_locks,
        violations,
        domain_map,
    }
}

#[cfg(test)]
mod tests {
    use super::{MemoryDomain, MemoryPermissions, MemoryRegion};

    #[test]
    fn adjacent_half_open_regions_do_not_overlap() {
        let low = MemoryRegion {
            label: "LOW".to_owned(),
            domain: MemoryDomain::OsKernel,
            base: 0x1000_0000,
            size: 0x0001_0000,
            perms: MemoryPermissions::rx(),
        };
        let high = MemoryRegion {
            label: "HIGH".to_owned(),
            domain: MemoryDomain::Hypervisor,
            base: 0x1001_0000,
            size: 0x0001_0000,
            perms: MemoryPermissions::rx(),
        };
        assert_eq!(low.overlap_range(&high), None);
        assert_eq!(high.overlap_range(&low), None);
    }
}
