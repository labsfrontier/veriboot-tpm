//! ACPI DMAR, PCIe ACS / Option-ROM Bus-Master, and Hardware Boot Guard Policy Auditor.
//!
//! Verifies silicon and platform-table DMA/boot-enforcement invariants:
//! - Active ACPI DMAR (DMA Remapping Reporting) units with Interrupt Remapping enabled.
//! - Every bus-mastering PCIe device covered by an active DMAR unit and mapped in the IOMMU.
//! - PCIe Access Control Services (ACS) enabled to block peer-to-peer DMA bypass attacks.
//! - External hot-plug / Thunderbolt PCIe ports isolated by DMAR, IOMMU, and ACS.
//! - All present PCIe Option-ROMs cryptographically signed.
//! - Hardware Boot Guard enforced at Profile-5 (`VerifiedAndMeasured`) with fuses locked and
//!   non-regressing hardware monotonic NV epoch (`observed_nv_epoch >= min_nv_epoch`).

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{FirmwareError, Result};

/// ACPI DMA Remapping Reporting (`DMAR`) hardware unit descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpiDmarUnit {
    /// Logical identifier of the DMAR / IOMMU remapping engine (e.g. `"DMAR0-ROOT-PORT"`).
    pub unit_id: String,
    /// Whether hardware DMA translation remapping is actively enabled.
    pub dmar_enabled: bool,
    /// Whether IRQ / Interrupt Remapping (`IR`) is enabled to block MSI spoofing.
    pub interrupt_remapping: bool,
    /// PCI Bus:Device.Function (`BB:DD.F`) addresses covered by this DMAR engine.
    pub covered_bdf_devices: Vec<String>,
}

/// PCIe endpoint and Option-ROM security descriptor audited for DMA isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcieDeviceDescriptor {
    /// PCI Bus:Device.Function identifier (e.g. `"01:00.0"`).
    pub bdf: String,
    /// Human-readable device label.
    pub name: String,
    /// PCI SIG 16-bit Vendor ID.
    pub vendor_id: u16,
    /// PCI 16-bit Device ID.
    pub device_id: u16,
    /// PCI Command Register Bus-Master Enable (`BME`) bit.
    pub bus_master_enabled: bool,
    /// PCIe Access Control Services (`ACS`) bit blocking peer-to-peer DMA bypass.
    pub acs_enabled: bool,
    /// Whether the port is externally hot-pluggable (e.g. Thunderbolt / USB4 PCIe tunnel).
    pub hotplug_exposed: bool,
    /// Whether an expansion Option-ROM is exposed by the PCIe endpoint.
    pub option_rom_present: bool,
    /// Whether the exposed Option-ROM carries a verified cryptographic signature.
    pub option_rom_signed: bool,
    /// Whether the device is bound to a restricted IOMMU DMA translation domain.
    pub iommu_mapped: bool,
}

/// Hardware Boot Guard enforcement profile (`0`, `3`, `4`, or `5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BootGuardProfile {
    /// Profile-0: Boot Guard disabled (no hardware anchor before mutable flash).
    Disabled,
    /// Profile-3: Measured Boot only (extends PCRs without signature enforcement).
    MeasuredOnly,
    /// Profile-4: Verified Boot only (verifies IBB without TPM PCR measurement).
    VerifiedOnly,
    /// Profile-5: Full Verified + Measured Boot hardware enforcement.
    VerifiedAndMeasured,
}

impl BootGuardProfile {
    /// Returns the numeric Boot Guard profile identifier (`0`, `3`, `4`, or `5`).
    pub const fn code(self) -> u8 {
        match self {
            Self::Disabled => 0,
            Self::MeasuredOnly => 3,
            Self::VerifiedOnly => 4,
            Self::VerifiedAndMeasured => 5,
        }
    }

    /// Decodes a numeric Boot Guard profile identifier (`0`, `3`, `4`, or `5`).
    pub fn from_code(code: u8) -> Result<Self> {
        match code {
            0 => Ok(Self::Disabled),
            3 => Ok(Self::MeasuredOnly),
            4 => Ok(Self::VerifiedOnly),
            5 => Ok(Self::VerifiedAndMeasured),
            _ => Err(FirmwareError::InvalidField {
                field: "boot_guard.enforcement_profile",
                reason: "expected Boot Guard profile code 0, 3, 4, or 5",
            }),
        }
    }

    /// Returns `true` iff both hardware Verified Boot and Measured Boot are enforced.
    pub const fn is_full_enforcement(self) -> bool {
        matches!(self, Self::VerifiedAndMeasured)
    }

    /// Returns a concise static display label for this Boot Guard profile.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "Profile-0 (Disabled)",
            Self::MeasuredOnly => "Profile-3 (MeasuredOnly)",
            Self::VerifiedOnly => "Profile-4 (VerifiedOnly)",
            Self::VerifiedAndMeasured => "Profile-5 (VerifiedAndMeasured)",
        }
    }
}

impl fmt::Display for BootGuardProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Hardware Boot Guard policy fuses and monotonic NV epoch state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootGuardPolicy {
    /// Hardware Verified Boot enforcement bit.
    pub verified_boot_enabled: bool,
    /// Hardware Measured Boot enforcement bit.
    pub measured_boot_enabled: bool,
    /// Active Boot Guard enforcement profile (`Profile-5` required).
    pub enforcement_profile: BootGuardProfile,
    /// Field Programmable Fuses (`FPF`) / silicon OTP lock state (`true` required).
    pub fused_locked: bool,
    /// Minimum required monotonic hardware NV anti-rollback epoch.
    pub min_nv_epoch: u64,
    /// Observed hardware NV monotonic counter epoch on the platform.
    pub observed_nv_epoch: u64,
}

impl BootGuardPolicy {
    /// Returns a hardened, fully locked Profile-5 Boot Guard policy at the given NV epoch.
    pub const fn hardened(nv_epoch: u64) -> Self {
        Self {
            verified_boot_enabled: true,
            measured_boot_enabled: true,
            enforcement_profile: BootGuardProfile::VerifiedAndMeasured,
            fused_locked: true,
            min_nv_epoch: nv_epoch,
            observed_nv_epoch: nv_epoch,
        }
    }
}

/// Combined ACPI DMAR, PCIe topology, and Boot Guard hardware platform manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpiPcieManifest {
    /// ACPI DMAR hardware remapping units.
    pub dmar_units: Vec<AcpiDmarUnit>,
    /// Enumerated PCIe endpoints and Option-ROM states.
    pub pcie_devices: Vec<PcieDeviceDescriptor>,
    /// Hardware Boot Guard fuse policy and NV monotonic epoch state.
    pub boot_guard: BootGuardPolicy,
}

/// Classification of an ACPI DMAR, PCIe ACS, Option-ROM, or Boot Guard violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PlatformHardwareFindingKind {
    /// ACPI DMAR table is absent or a DMAR remapping engine is disabled.
    AcpiDmarDisabled,
    /// ACPI DMAR interrupt remapping is disabled, leaving MSI interrupts spoofable.
    AcpiIntrRemapDisabled,
    /// Bus-mastering PCIe device lacks active DMAR coverage or IOMMU mapping.
    PcieDmaUnmapped,
    /// Bus-mastering PCIe device has ACS disabled, allowing peer-to-peer DMA bypass.
    PcieAcsDisabled,
    /// Hot-plug / Thunderbolt PCIe endpoint lacks full DMAR + IOMMU + ACS isolation.
    PcieHotplugDmaExposed,
    /// PCIe endpoint exposes an unsigned Option-ROM image.
    PcieUnsignedOprom,
    /// Boot Guard enforcement profile downgraded below Profile-5 or fuses unlocked.
    BootGuardPolicyDowngrade,
    /// Observed hardware monotonic NV epoch is lower than required `min_nv_epoch`.
    BootGuardNvRollback,
}

impl PlatformHardwareFindingKind {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` machine-readable finding code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::AcpiDmarDisabled => "ACPI_DMAR_DISABLED",
            Self::AcpiIntrRemapDisabled => "ACPI_INTR_REMAP_DISABLED",
            Self::PcieDmaUnmapped => "PCIE_DMA_UNMAPPED",
            Self::PcieAcsDisabled => "PCIE_ACS_DISABLED",
            Self::PcieHotplugDmaExposed => "PCIE_HOTPLUG_DMA_EXPOSED",
            Self::PcieUnsignedOprom => "PCIE_UNSIGNED_OPROM",
            Self::BootGuardPolicyDowngrade => "BOOTGUARD_POLICY_DOWNGRADE",
            Self::BootGuardNvRollback => "BOOTGUARD_NV_ROLLBACK",
        }
    }

    /// Returns `true` if this violation is a `CRITICAL`-severity hardware breach.
    pub const fn is_critical(self) -> bool {
        !matches!(self, Self::AcpiIntrRemapDisabled)
    }
}

/// Individual platform hardware policy violation reported by [`audit_acpi_pcie_bootguard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformHardwareViolation {
    /// Violation classification.
    pub kind: PlatformHardwareFindingKind,
    /// Machine-readable finding code (e.g. `"PCIE_DMA_UNMAPPED"`).
    pub code: String,
    /// Affected DMAR unit ID, PCIe BDF address, or `"BootGuard"`.
    pub subject: String,
    /// Concise forensic explanation of the hardware policy failure.
    pub description: String,
}

/// Structured result of auditing ACPI DMAR, PCIe ACS / Option-ROMs, and Boot Guard policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpiPcieAuditReport {
    /// `true` iff zero ACPI DMAR, PCIe, Option-ROM, or Boot Guard violations were found.
    pub passed: bool,
    /// Total number of ACPI DMAR units inspected.
    pub dmar_units_checked: usize,
    /// Number of ACPI DMAR units with remapping enabled.
    pub dmar_active_count: usize,
    /// Total number of PCIe devices inspected.
    pub pcie_devices_checked: usize,
    /// Observed Boot Guard enforcement profile.
    pub boot_guard_profile: BootGuardProfile,
    /// Numeric Boot Guard enforcement profile code (`0`, `3`, `4`, or `5`).
    pub boot_guard_profile_code: u8,
    /// Whether hardware Boot Guard fuses are locked.
    pub boot_guard_locked: bool,
    /// Whether `observed_nv_epoch >= min_nv_epoch`.
    pub nv_epoch_ok: bool,
    /// All platform hardware violations discovered (empty iff `passed == true`).
    pub violations: Vec<PlatformHardwareViolation>,
}

/// Audits ACPI DMAR tables, PCIe bus-master / ACS / Option-ROM descriptors, and Boot Guard.
pub fn audit_acpi_pcie_bootguard(manifest: &AcpiPcieManifest) -> AcpiPcieAuditReport {
    let mut violations = Vec::new();
    let mut covered_bdfs = BTreeSet::new();
    let mut dmar_active_count = 0usize;

    // 1. Audit ACPI DMAR units & interrupt remapping.
    if manifest.dmar_units.is_empty() {
        push_hw_violation(
            &mut violations,
            PlatformHardwareFindingKind::AcpiDmarDisabled,
            "ACPI.DMAR",
            "ACPI DMAR table defines zero hardware DMA remapping units".to_owned(),
        );
    } else {
        for unit in &manifest.dmar_units {
            if unit.dmar_enabled {
                dmar_active_count += 1;
                for bdf in &unit.covered_bdf_devices {
                    covered_bdfs.insert(bdf.as_str());
                }
            } else {
                push_hw_violation(
                    &mut violations,
                    PlatformHardwareFindingKind::AcpiDmarDisabled,
                    &unit.unit_id,
                    format!(
                        "ACPI DMAR unit `{}` has DMA remapping disabled",
                        unit.unit_id
                    ),
                );
            }

            if !unit.interrupt_remapping {
                push_hw_violation(
                    &mut violations,
                    PlatformHardwareFindingKind::AcpiIntrRemapDisabled,
                    &unit.unit_id,
                    format!(
                        "ACPI DMAR unit `{}` has Interrupt Remapping disabled",
                        unit.unit_id
                    ),
                );
            }
        }
    }

    // 2. Audit PCIe endpoints for unmapped DMA, disabled ACS, hot-plug exposure, and Option-ROMs.
    for dev in &manifest.pcie_devices {
        let dmar_covered = covered_bdfs.contains(dev.bdf.as_str());
        let label = format!("{} ({})", dev.bdf, dev.name);

        if dev.bus_master_enabled && (!dev.iommu_mapped || !dmar_covered) {
            push_hw_violation(
                &mut violations,
                PlatformHardwareFindingKind::PcieDmaUnmapped,
                &dev.bdf,
                format!(
                    "bus-mastering PCIe device {label} lacks active DMAR/IOMMU DMA remapping \
                     (iommu_mapped={}, dmar_covered={})",
                    dev.iommu_mapped, dmar_covered
                ),
            );
        }

        if dev.bus_master_enabled && !dev.acs_enabled {
            push_hw_violation(
                &mut violations,
                PlatformHardwareFindingKind::PcieAcsDisabled,
                &dev.bdf,
                format!(
                    "bus-mastering PCIe device {label} has ACS disabled, allowing peer-to-peer \
                     DMA bypass around IOMMU isolation"
                ),
            );
        }

        if dev.hotplug_exposed && (!dev.iommu_mapped || !dmar_covered || !dev.acs_enabled) {
            push_hw_violation(
                &mut violations,
                PlatformHardwareFindingKind::PcieHotplugDmaExposed,
                &dev.bdf,
                format!(
                    "external hot-plug PCIe device {label} is exposed to untrusted DMA without \
                     full DMAR + IOMMU + ACS isolation"
                ),
            );
        }

        if dev.option_rom_present && !dev.option_rom_signed {
            push_hw_violation(
                &mut violations,
                PlatformHardwareFindingKind::PcieUnsignedOprom,
                &dev.bdf,
                format!(
                    "PCIe device {label} (VID=0x{:04x}, DID=0x{:04x}) exposes an unsigned \
                     Option-ROM",
                    dev.vendor_id, dev.device_id
                ),
            );
        }
    }

    // 3. Audit hardware Boot Guard enforcement profile, fuse lock, and monotonic NV epoch.
    let bg = &manifest.boot_guard;
    if !bg.verified_boot_enabled
        || !bg.measured_boot_enabled
        || !bg.enforcement_profile.is_full_enforcement()
        || !bg.fused_locked
    {
        push_hw_violation(
            &mut violations,
            PlatformHardwareFindingKind::BootGuardPolicyDowngrade,
            "BootGuard",
            format!(
                "hardware Boot Guard policy degraded: profile={}, verified={}, measured={}, \
                 fused_locked={}",
                bg.enforcement_profile,
                bg.verified_boot_enabled,
                bg.measured_boot_enabled,
                bg.fused_locked
            ),
        );
    }

    let nv_epoch_ok = bg.observed_nv_epoch >= bg.min_nv_epoch;
    if !nv_epoch_ok {
        push_hw_violation(
            &mut violations,
            PlatformHardwareFindingKind::BootGuardNvRollback,
            "BootGuard.NV",
            format!(
                "hardware NV monotonic epoch rollback detected: observed {} < required {}",
                bg.observed_nv_epoch, bg.min_nv_epoch
            ),
        );
    }

    AcpiPcieAuditReport {
        passed: violations.is_empty(),
        dmar_units_checked: manifest.dmar_units.len(),
        dmar_active_count,
        pcie_devices_checked: manifest.pcie_devices.len(),
        boot_guard_profile: bg.enforcement_profile,
        boot_guard_profile_code: bg.enforcement_profile.code(),
        boot_guard_locked: bg.fused_locked,
        nv_epoch_ok,
        violations,
    }
}

/// Builds a hardened, fully compliant ACPI DMAR, PCIe ACS, and Boot Guard Profile-5 manifest.
pub fn build_clean_acpi_pcie_manifest() -> AcpiPcieManifest {
    AcpiPcieManifest {
        dmar_units: vec![
            AcpiDmarUnit {
                unit_id: "DMAR0-ROOT-PORT".to_owned(),
                dmar_enabled: true,
                interrupt_remapping: true,
                covered_bdf_devices: vec!["01:00.0".to_owned(), "02:00.0".to_owned()],
            },
            AcpiDmarUnit {
                unit_id: "DMAR1-EXTERNAL-TB4".to_owned(),
                dmar_enabled: true,
                interrupt_remapping: true,
                covered_bdf_devices: vec!["03:00.0".to_owned()],
            },
        ],
        pcie_devices: vec![
            PcieDeviceDescriptor {
                bdf: "01:00.0".to_owned(),
                name: "NVMe Gen4 Storage Controller".to_owned(),
                vendor_id: 0x144D,
                device_id: 0xA80A,
                bus_master_enabled: true,
                acs_enabled: true,
                hotplug_exposed: false,
                option_rom_present: true,
                option_rom_signed: true,
                iommu_mapped: true,
            },
            PcieDeviceDescriptor {
                bdf: "02:00.0".to_owned(),
                name: "25GbE SR-IOV Network Adapter".to_owned(),
                vendor_id: 0x8086,
                device_id: 0x159B,
                bus_master_enabled: true,
                acs_enabled: true,
                hotplug_exposed: false,
                option_rom_present: true,
                option_rom_signed: true,
                iommu_mapped: true,
            },
            PcieDeviceDescriptor {
                bdf: "03:00.0".to_owned(),
                name: "Thunderbolt4 External Root Port".to_owned(),
                vendor_id: 0x8086,
                device_id: 0x9A1F,
                bus_master_enabled: true,
                acs_enabled: true,
                hotplug_exposed: true,
                option_rom_present: false,
                option_rom_signed: false,
                iommu_mapped: true,
            },
        ],
        boot_guard: BootGuardPolicy::hardened(5),
    }
}

fn push_hw_violation(
    out: &mut Vec<PlatformHardwareViolation>,
    kind: PlatformHardwareFindingKind,
    subject: &str,
    description: String,
) {
    out.push(PlatformHardwareViolation {
        kind,
        code: kind.code().to_owned(),
        subject: subject.to_owned(),
        description,
    });
}

#[cfg(test)]
mod tests {
    use super::{audit_acpi_pcie_bootguard, build_clean_acpi_pcie_manifest, BootGuardProfile};

    #[test]
    fn boot_guard_profile_code_roundtrip() {
        for profile in [
            BootGuardProfile::Disabled,
            BootGuardProfile::MeasuredOnly,
            BootGuardProfile::VerifiedOnly,
            BootGuardProfile::VerifiedAndMeasured,
        ] {
            assert_eq!(BootGuardProfile::from_code(profile.code()), Ok(profile));
        }
        assert!(BootGuardProfile::from_code(2).is_err());
    }

    #[test]
    fn clean_acpi_pcie_manifest_passes_all_checks() {
        let manifest = build_clean_acpi_pcie_manifest();
        let report = audit_acpi_pcie_bootguard(&manifest);
        assert!(report.passed);
        assert_eq!(report.dmar_active_count, 2);
        assert_eq!(report.pcie_devices_checked, 3);
        assert_eq!(report.boot_guard_profile_code, 5);
        assert!(report.violations.is_empty());
    }
}
