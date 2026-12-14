#![forbid(unsafe_code)]
//! `firmware-audit` — Pure-Rust Defensive UEFI/SPI-Flash Firmware Volume Parser,
//! Secure Boot `PK/KEK/db/dbx` Chain-of-Trust Auditor, Bootkit/Tamper Forensics Engine,
//! Micro-Hypervisor EPT/IOMMU Isolation Verifier, ACPI DMAR / PCIe ACS / Boot Guard Auditor,
//! Confidential VM (`SEV-SNP`/`Intel TDX`) Attestation Verifier, and Signed SBOM Generator.
//!
//! Operates strictly on synthetic SPI-flash firmware volumes (`FVH1`) and hardware platform
//! manifests for defensive silicon-to-cloud assurance:
//!
//! - [`error`]: Typed [`FirmwareError`] definitions with zero panics and zero `.unwrap()`.
//! - [`spi_image`]: Bounds-checked binary `FVH1` SPI-flash firmware volume codec with IEEE
//!   CRC-32 header integrity, dual SHA-256/SHA-384 + SHA3-256/BLAKE3 digests, and explicit
//!   trailing unreferenced flash padding parsing.
//! - [`secure_boot`]: Cryptographic `PK -> KEK -> db` Ed25519 endorsement chain verifier,
//!   `dbx` digest/key revocation database, and hardware monotonic anti-rollback (`min_svn`).
//! - [`isolation`]: Formal static verifier proving zero cross-domain physical frame overlaps,
//!   strict `W^X` enforcement across `SmmSmram`/`Hypervisor`/`SecureEnclave`, DMA boundary
//!   isolation, and SMM lock-bit compliance (`D_LCK`, `TSEG`, zero RWX).
//! - [`acpi_pcie`]: ACPI DMAR remapping, PCIe ACS peer-to-peer DMA isolation, hot-plug DMA,
//!   Option-ROM signature, and Hardware Boot Guard Profile-5 / NV monotonic epoch auditing.
//! - [`confidential`]: Signed Confidential Computing (`AMD SEV-SNP` / `Intel TDX`) enclave
//!   attestation verifier enforcing `VCEK` Ed25519 signatures, challenge nonces, SHA-384 launch
//!   measurements, disabled debug mode, and minimum silicon TCB SVNs.
//! - [`sbom`]: Signed canonical hardware/firmware SBOM (`veriboot-sbom-v2`) generator/verifier
//!   and byte-level side-by-side forensic hex-dump diffing (`HexDiffHunk`).
//! - [`auditor`]: Unified forensics engine combining all audit layers into a 0–100 Hardware
//!   Assurance Score, structured findings, and ordered `Vec<BootMeasurement>` vectors ready
//!   for `tpm2-core`.
//! - [`scenarios`]: Twelve deterministic hardware-assurance scenarios synthesized via
//!   `ChaCha20Rng`.
//!
//! # Quick Start
//!
//! ```
//! use firmware_audit::{build_scenario, AssuranceVerdict, SCENARIO_HEALTHY};
//!
//! # fn main() -> Result<(), firmware_audit::FirmwareError> {
//! let bundle = build_scenario(SCENARIO_HEALTHY, 2026)?;
//! assert_eq!(bundle.audit_report.assurance_score, 100);
//! assert_eq!(bundle.audit_report.verdict, AssuranceVerdict::Assured);
//! assert!(bundle.audit_report.secure_boot.passed);
//! assert!(bundle.audit_report.isolation.passed);
//! # Ok(())
//! # }
//! ```

pub mod acpi_pcie;
pub mod auditor;
pub mod confidential;
pub mod error;
pub mod isolation;
pub mod sbom;
pub mod scenarios;
pub mod secure_boot;
pub mod spi_image;

pub use acpi_pcie::{
    audit_acpi_pcie_bootguard, build_clean_acpi_pcie_manifest, AcpiDmarUnit, AcpiPcieAuditReport,
    AcpiPcieManifest, BootGuardPolicy, BootGuardProfile, PcieDeviceDescriptor,
    PlatformHardwareFindingKind, PlatformHardwareViolation,
};
pub use auditor::{
    audit_decoded_image, audit_flash_padding, audit_full_platform, audit_spi_image,
    audit_with_event_log_claim, build_boot_measurements, compare_event_logs, diff_against_golden,
    shannon_entropy_bits_per_byte, AssuranceVerdict, AuditFinding, BootMeasurement, CvmAuditInput,
    EventLogDesyncReport, EventLogMismatch, FindingCategory, FindingSeverity, FirmwareAuditReport,
    FullPlatformAuditInput, GoldenDiffKind, GoldenDiffReport, GoldenManifest, GoldenModuleRecord,
    ModuleByteDiff, PaddingEntropyReport, ENTROPY_ALERT_THRESHOLD, MIN_ENTROPY_AUDIT_BYTES,
};
pub use confidential::{
    cvm_signing_transcript, sign_cvm_report, verify_cvm_report, CvmArchitecture,
    CvmAttestationReport, CvmFailureKind, CvmMinTcbPolicy, CvmVerificationReport, CvmViolation,
};
pub use error::{FirmwareError, Result};
pub use isolation::{
    verify_isolation, DomainMapEntry, IsolationAuditReport, IsolationManifest, IsolationViolation,
    IsolationViolationKind, MemoryDomain, MemoryPermissions, MemoryRegion, SmmLockState,
};
pub use sbom::{
    build_module_hex_diffs, forensic_hex_diff, generate_firmware_sbom,
    generate_signed_firmware_sbom, sbom_canonical_bytes, sign_firmware_sbom, verify_firmware_sbom,
    FirmwareSbom, HexDiffHunk, SbomComponent, DEFAULT_SBOM_AUTHOR, SBOM_SCHEMA_VERSION,
};
pub use scenarios::{
    build_clean_isolation_manifest, build_golden_baseline, build_scenario, list_scenario_ids,
    run_all_scenarios, BaselineFixture, ScenarioBundle, SCENARIO_BOOTGUARD_DOWNGRADE,
    SCENARIO_CVM_DEBUG_LEAK, SCENARIO_DBX_ROLLBACK, SCENARIO_DICE_IDENTITY_DRIFT,
    SCENARIO_EVENTLOG_SPOOF, SCENARIO_EVIL_MAID, SCENARIO_FAKE_AIK_SPOOF, SCENARIO_HEALTHY,
    SCENARIO_IDS, SCENARIO_PCIE_DMA_ACS_BYPASS, SCENARIO_ROGUE_DXE, SCENARIO_SMM_IOMMU_BREACH,
    SCENARIO_SUPPLY_CHAIN_MULTI,
};
pub use secure_boot::{
    KeystoreChainStatus, ModuleVerificationResult, RevocationDatabase, RevokedDigestEntry,
    SecureBootKeystore, SecureBootReport, SigningKeyPair, StageVerdict, TrustedKeyRecord,
};
pub use spi_image::{
    blake3_digest, decode_spi_image, encode_spi_image, module_signing_transcript, sha256_digest,
    sha384_digest, sha3_256_digest, FirmwareModule, FirmwareStage, FirmwareVolumeHeader,
    SpiFirmwareImage, ERASED_FLASH_BYTE, EV_EFI_BOOT_SERVICES_APPLICATION,
    EV_EFI_BOOT_SERVICES_DRIVER, EV_EFI_VARIABLE_DRIVER_CONFIG, EV_IPL, EV_PLATFORM_CONFIG_FLAGS,
    EV_POST_CODE, EV_S_CRTM_CONTENTS, FVH_MAGIC, FVH_VERSION, MAX_IMAGE_BYTES, MAX_MODULES,
    MAX_PCR_INDEX, MAX_STRING_BYTES,
};
