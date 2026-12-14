//! Twelve built-in deterministic hardware-assurance scenarios synthesized via `ChaCha20Rng`.
//!
//! All synthetic SPI-flash firmware images, keys, EPT/IOMMU memory manifests, ACPI DMAR / PCIe
//! descriptors, Boot Guard fuse policies, Confidential VM attestation reports, and signed SBOMs
//! are 100% defensive test fixtures covering the complete silicon-to-cloud assurance lifecycle.

use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::acpi_pcie::{
    build_clean_acpi_pcie_manifest, AcpiPcieManifest, BootGuardPolicy, BootGuardProfile,
    PcieDeviceDescriptor,
};
use crate::auditor::{
    audit_full_platform, build_boot_measurements, BootMeasurement, CvmAuditInput,
    FirmwareAuditReport, FullPlatformAuditInput, GoldenManifest,
};
use crate::confidential::{sign_cvm_report, CvmArchitecture, CvmAttestationReport, CvmMinTcbPolicy};
use crate::error::{FirmwareError, Result};
use crate::isolation::{
    IsolationManifest, MemoryDomain, MemoryPermissions, MemoryRegion, SmmLockState,
};
use crate::sbom::{generate_signed_firmware_sbom, FirmwareSbom, HexDiffHunk, DEFAULT_SBOM_AUTHOR};
use crate::secure_boot::{RevocationDatabase, SecureBootKeystore, SigningKeyPair};
use crate::spi_image::{
    encode_spi_image, serde_hex, sha384_digest, FirmwareModule, FirmwareStage,
    FirmwareVolumeHeader, SpiFirmwareImage, ERASED_FLASH_BYTE,
};

/// Canonical scenario slug: healthy clean measured boot (`100/100 ASSURED`).
pub const SCENARIO_HEALTHY: &str = "healthy-measured-boot";

/// Canonical scenario slug: 1-bit silent Evil-Maid SPI-flash patch in `OsKernel`.
pub const SCENARIO_EVIL_MAID: &str = "evil-maid-spi-patch";

/// Canonical scenario slug: unsigned rogue DXE driver (`evil_dxe_hook.efi`) injected.
pub const SCENARIO_ROGUE_DXE: &str = "rogue-unsigned-dxe";

/// Canonical scenario slug: validly signed older bootloader revoked in `dbx` + `SVN < min_svn`.
pub const SCENARIO_DBX_ROLLBACK: &str = "dbx-rollback-attack";

/// Canonical scenario slug: unlocked SMM, RWX SMRAM, DMA overlap, and high-entropy flash blob.
pub const SCENARIO_SMM_IOMMU_BREACH: &str = "smm-iommu-dma-breach";

/// Canonical scenario slug: clean-looking spoofed Event Log paired with tampered DXE boot.
pub const SCENARIO_EVENTLOG_SPOOF: &str = "eventlog-spoof-desync";

/// Canonical scenario slug: disabled ACPI DMAR, disabled PCIe ACS, and unsigned Option-ROM DMA.
pub const SCENARIO_PCIE_DMA_ACS_BYPASS: &str = "pcie-dma-acs-bypass";

/// Canonical scenario slug: Boot Guard Profile-0 downgrade, unlocked fuses, and NV rollback.
pub const SCENARIO_BOOTGUARD_DOWNGRADE: &str = "bootguard-profile-downgrade";

/// Canonical scenario slug: Confidential VM with `DEBUG_ALLOWED`, stale TCB, and bad measurement.
pub const SCENARIO_CVM_DEBUG_LEAK: &str = "cvm-debug-enclave-leak";

/// Canonical scenario slug: 1-bit silent PEI patch shifting the entire TCG DICE `CDI` chain.
pub const SCENARIO_DICE_IDENTITY_DRIFT: &str = "dice-cdi-identity-drift";

/// Canonical scenario slug: software MitM spoofed AIK rejected by PQ `MakeCredential` proof.
pub const SCENARIO_FAKE_AIK_SPOOF: &str = "fake-aik-mitm-spoof";

/// Canonical scenario slug: compound multi-vector supply-chain breach (`0/100 COMPROMISED`).
pub const SCENARIO_SUPPLY_CHAIN_MULTI: &str = "supply-chain-multi-fault";

/// Ordered list of all twelve built-in hardware-assurance scenario identifiers (6 v1 + 6 v2).
pub const SCENARIO_IDS: [&str; 12] = [
    SCENARIO_HEALTHY,
    SCENARIO_EVIL_MAID,
    SCENARIO_ROGUE_DXE,
    SCENARIO_DBX_ROLLBACK,
    SCENARIO_SMM_IOMMU_BREACH,
    SCENARIO_EVENTLOG_SPOOF,
    SCENARIO_PCIE_DMA_ACS_BYPASS,
    SCENARIO_BOOTGUARD_DOWNGRADE,
    SCENARIO_CVM_DEBUG_LEAK,
    SCENARIO_DICE_IDENTITY_DRIFT,
    SCENARIO_FAKE_AIK_SPOOF,
    SCENARIO_SUPPLY_CHAIN_MULTI,
];

/// Baseline healthy platform fixture containing signed SPI image, keys, and hardware manifests.
#[derive(Debug, Clone)]
pub struct BaselineFixture {
    /// Clean signed SPI-flash firmware image.
    pub image: SpiFirmwareImage,
    /// Platform Key (`PK`) signing pair.
    pub pk_key: SigningKeyPair,
    /// Key Exchange Key (`KEK`) signing pair.
    pub kek_key: SigningKeyPair,
    /// Production Allowed Signature Database (`db`) signing pair.
    pub db_key: SigningKeyPair,
    /// Untrusted external signing pair (not enrolled in `db`).
    pub untrusted_key: SigningKeyPair,
    /// Hardware silicon `VCEK` Ed25519 key pair for signing Confidential VM reports.
    pub vcek_key: SigningKeyPair,
    /// Secure Boot keystore (`PK/KEK/db/dbx`) with hardware `min_svn = 3`.
    pub keystore: SecureBootKeystore,
    /// Clean non-overlapping Stage-2 EPT / IOMMU / SMM isolation manifest.
    pub isolation: IsolationManifest,
    /// Clean hardened ACPI DMAR, PCIe ACS, and Boot Guard Profile-5 manifest.
    pub acpi_pcie: AcpiPcieManifest,
    /// Clean signed AMD SEV-SNP Confidential VM attestation report.
    pub cvm_report: CvmAttestationReport,
    /// Strict production Confidential VM TCB minimum policy.
    pub cvm_min_tcb: CvmMinTcbPolicy,
    /// Deterministic 64-byte verifier challenge nonce bound into `cvm_report`.
    pub cvm_nonce: [u8; 64],
    /// Golden reference manifest retaining payload bytes for byte-offset forensics.
    pub golden_manifest: GoldenManifest,
    /// Pre-built validly signed older bootloader (`SVN = 1`) whose digest is revoked in `dbx`.
    pub revoked_old_bootloader: FirmwareModule,
}

/// Self-contained hardware-assurance scenario artifact ready for CLI, Web Studio, or TPM replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioBundle {
    /// Canonical scenario slug.
    pub id: String,
    /// Human-readable scenario title.
    pub title: String,
    /// Defensive assurance description of what the scenario verifies.
    pub description: String,
    /// Deterministic PRNG seed used to synthesize keys and firmware volumes.
    pub seed: u64,
    /// Encoded `FVH1` raw SPI-flash binary bytes.
    pub raw_spi_image: Vec<u8>,
    /// Decoded SPI-flash firmware volume.
    pub image: SpiFirmwareImage,
    /// Secure Boot `PK/KEK/db/dbx` keystore and monotonic `min_svn`.
    pub keystore: SecureBootKeystore,
    /// Micro-Hypervisor Stage-2 EPT, IOMMU DMA, and SMM lock manifest.
    pub isolation: IsolationManifest,
    /// ACPI DMAR, PCIe ACS / Option-ROM, and Boot Guard policy manifest.
    pub acpi_pcie_manifest: AcpiPcieManifest,
    /// Signed Confidential VM attestation report (`SEV-SNP` / `Intel TDX`).
    pub cvm_report: CvmAttestationReport,
    /// Minimum silicon TCB SVN policy applied when verifying `cvm_report`.
    pub cvm_min_tcb: CvmMinTcbPolicy,
    /// Expected 64-byte verifier challenge nonce for `cvm_report`.
    #[serde(
        serialize_with = "serde_hex::serialize_64",
        deserialize_with = "serde_hex::deserialize_64"
    )]
    pub cvm_expected_nonce: [u8; 64],
    /// Trusted 32-byte Ed25519 silicon `VCEK` verifying key for `cvm_report`.
    #[serde(
        serialize_with = "serde_hex::serialize_32",
        deserialize_with = "serde_hex::deserialize_32"
    )]
    pub cvm_trusted_vcek_pub: [u8; 32],
    /// Known-good Golden Reference Manifest.
    pub golden_manifest: GoldenManifest,
    /// Optional claimed (potentially spoofed) Event Log measurements for replay verification.
    pub claimed_event_log: Option<Vec<BootMeasurement>>,
    /// Signed canonical hardware/firmware SBOM (`veriboot-sbom-v2`).
    pub sbom: FirmwareSbom,
    /// Side-by-side byte-level forensic hex-dump diff hunks against `golden_manifest`.
    pub hex_diffs: Vec<HexDiffHunk>,
    /// Signals live TPM 2.0 `MakeCredential/ActivateCredential` MitM fake-AIK simulation.
    pub simulate_fake_aik: bool,
    /// Required monotonic hardware NV anti-rollback epoch from Boot Guard policy.
    pub expected_nv_epoch: u64,
    /// Observed hardware NV monotonic epoch for TPM `PolicyPcrNv` compound checks.
    pub observed_nv_epoch: u64,
    /// Complete defensive firmware assurance audit report.
    pub audit_report: FirmwareAuditReport,
}

/// Returns the canonical slice of all twelve built-in hardware-assurance scenario identifiers.
pub fn list_scenario_ids() -> &'static [&'static str] {
    &SCENARIO_IDS
}

/// Synthesizes a deterministic healthy baseline firmware image, keystore, and hardware manifests.
pub fn build_golden_baseline(seed: u64) -> BaselineFixture {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);

    let pk_key = SigningKeyPair::generate(
        "veriboot-pk-root-2026",
        "VeriBoot Platform Root Key (PK)",
        &mut rng,
    );
    let kek_key = SigningKeyPair::generate(
        "veriboot-kek-auth-2026",
        "VeriBoot UEFI Key Exchange Key (KEK)",
        &mut rng,
    );
    let db_key = SigningKeyPair::generate(
        "veriboot-db-prod-2026",
        "VeriBoot Production Firmware Signer (db)",
        &mut rng,
    );
    let untrusted_key = SigningKeyPair::generate(
        "external-untrusted-2026",
        "Unenrolled Third-Party Signer",
        &mut rng,
    );

    let pk_rec = pk_key.self_signed_record();
    let kek_rec = pk_key.endorse_subordinate("KEK", &kek_key);
    let db_rec = kek_key.endorse_subordinate("db", &db_key);

    // Synthesize a legacy SVN=1 bootloader validly signed by db_key, then revoke it in dbx.
    let mut revoked_old_bootloader = FirmwareModule::new_unsigned(
        "4b9f2c11d0844e65a811000000000005",
        "VeriBootLoader.efi",
        FirmwareStage::Bootloader,
        1,
        synth_payload(&mut rng, b"VERIBOOT-LEGACY-BOOTLOADER-SVN1-REVOKED", 512),
    );
    db_key.sign_module(&mut revoked_old_bootloader);

    let mut revoked_dbx = RevocationDatabase::default();
    revoked_dbx.revoke_sha256(
        &revoked_old_bootloader.actual_sha256(),
        "CVE-2022-21894 / BlackLotus-class revoked signed legacy bootloader (SVN=1)",
    );

    let min_svn = 3u32;
    let keystore = SecureBootKeystore {
        platform_key: pk_rec,
        key_exchange_keys: vec![kek_rec],
        allowed_db: vec![db_rec],
        revoked_dbx,
        min_svn,
    };

    let stage_specs: [(&str, &str, FirmwareStage, u32, &[u8], usize); 7] = [
        (
            "1a000001c0de40008000000000000001",
            "SecResetRom.fv",
            FirmwareStage::SecRom,
            4,
            b"VERIBOOT-SYNTH-SECROM-CRTM-V4",
            384,
        ),
        (
            "1a000002c0de40008000000000000002",
            "PeiCore.efi",
            FirmwareStage::PeiCore,
            4,
            b"VERIBOOT-SYNTH-PEICORE-DRAM-V4",
            448,
        ),
        (
            "1a000003c0de40008000000000000003",
            "DxeCore.efi",
            FirmwareStage::DxeDriver,
            4,
            b"VERIBOOT-SYNTH-DXECORE-SERVICES-V4",
            640,
        ),
        (
            "1a000004c0de40008000000000000004",
            "NvmeOpRom.efi",
            FirmwareStage::OptionRom,
            3,
            b"VERIBOOT-SYNTH-NVME-OPROM-V3",
            384,
        ),
        (
            "4b9f2c11d0844e65a811000000000005",
            "VeriBootLoader.efi",
            FirmwareStage::Bootloader,
            4,
            b"VERIBOOT-SYNTH-BOOTLOADER-SVN4",
            576,
        ),
        (
            "1a000006c0de40008000000000000006",
            "vmlinuz-veriboot",
            FirmwareStage::OsKernel,
            4,
            b"VERIBOOT-SYNTH-OSKERNEL-X86_64-V4",
            768,
        ),
        (
            "1a000007c0de40008000000000000007",
            "initramfs-microhv.img",
            FirmwareStage::Initramfs,
            4,
            b"VERIBOOT-SYNTH-INITRAMFS-MICROHV-V4",
            512,
        ),
    ];

    let mut modules = Vec::with_capacity(stage_specs.len());
    for (guid, name, stage, svn, tag, len) in stage_specs {
        let mut module = FirmwareModule::new_unsigned(
            guid,
            name,
            stage,
            svn,
            synth_payload(&mut rng, tag, len),
        );
        db_key.sign_module(&mut module);
        modules.push(module);
    }

    let header = FirmwareVolumeHeader::new("VERIBOOT-Q35-X86_64", min_svn);
    let trailing_padding = vec![ERASED_FLASH_BYTE; 2048];
    let image = SpiFirmwareImage::new(header, modules, trailing_padding);
    let isolation = build_clean_isolation_manifest();
    let acpi_pcie = build_clean_acpi_pcie_manifest();
    let golden_manifest = GoldenManifest::from_image(&image, true);

    // Derive v2 CVM silicon VCEK key & nonce on a domain-separated stream to preserve v1 bytes.
    let mut v2_rng = ChaCha20Rng::seed_from_u64(seed ^ 0xC04F_0002);
    let vcek_key = SigningKeyPair::generate(
        "veriboot-silicon-vcek-2026",
        "VeriBoot Silicon VCEK Root (SEV-SNP/TDX)",
        &mut v2_rng,
    );
    let mut cvm_nonce = [0u8; 64];
    v2_rng.fill_bytes(&mut cvm_nonce);
    let mut chip_id = [0u8; 16];
    v2_rng.fill_bytes(&mut chip_id);

    let encoded_golden = encode_spi_image(&image);
    let golden_launch_meas = sha384_digest(&encoded_golden);
    let cvm_min_tcb = CvmMinTcbPolicy::strict_production();
    let mut cvm_report = CvmAttestationReport {
        architecture: CvmArchitecture::SevSnp,
        tcb_bootloader_svn: 5,
        tcb_tee_svn: 7,
        tcb_microcode_svn: 20,
        policy_debug_allowed: false,
        policy_migrate_ma: false,
        policy_smt_allowed: false,
        launch_measurement_sha384: golden_launch_meas,
        expected_measurement_sha384: golden_launch_meas,
        report_data_nonce: cvm_nonce,
        chip_id_hex: hex::encode(chip_id),
        vcek_pub_key: [0u8; 32],
        signature: [0u8; 64],
    };
    sign_cvm_report(&mut cvm_report, &vcek_key);

    BaselineFixture {
        image,
        pk_key,
        kek_key,
        db_key,
        untrusted_key,
        vcek_key,
        keystore,
        isolation,
        acpi_pcie,
        cvm_report,
        cvm_min_tcb,
        cvm_nonce,
        golden_manifest,
        revoked_old_bootloader,
    }
}

struct ScenarioMutation {
    title: &'static str,
    description: &'static str,
    image: SpiFirmwareImage,
    isolation: IsolationManifest,
    acpi_pcie: AcpiPcieManifest,
    cvm_report: CvmAttestationReport,
    claimed_event_log: Option<Vec<BootMeasurement>>,
    simulate_fake_aik: bool,
}

/// Builds and audits a single deterministic built-in hardware-assurance scenario.
pub fn build_scenario(id: &str, seed: u64) -> Result<ScenarioBundle> {
    let base = build_golden_baseline(seed);
    let mutation = synthesize_scenario_mutation(id, seed, &base)?;

    let raw_spi_image = encode_spi_image(&mutation.image);
    let cvm_trusted_vcek_pub = base.vcek_key.verifying_key_bytes();
    let input = FullPlatformAuditInput {
        raw_image: &raw_spi_image,
        keystore: &base.keystore,
        isolation: &mutation.isolation,
        golden: Some(&base.golden_manifest),
        claimed_event_log: mutation.claimed_event_log.as_deref(),
        acpi_pcie: Some(&mutation.acpi_pcie),
        cvm_check: Some(CvmAuditInput {
            report: &mutation.cvm_report,
            min_tcb: &base.cvm_min_tcb,
            expected_nonce: &base.cvm_nonce,
            trusted_vcek_pub: &cvm_trusted_vcek_pub,
        }),
        sbom_signer: Some(&base.db_key),
        generate_sbom: true,
        simulate_fake_aik: mutation.simulate_fake_aik,
    };
    let audit_report = audit_full_platform(&input)?;

    let sbom = match &audit_report.sbom {
        Some(existing) => existing.clone(),
        None => generate_signed_firmware_sbom(
            &mutation.image,
            &audit_report.secure_boot,
            DEFAULT_SBOM_AUTHOR,
            &base.db_key,
        ),
    };
    let hex_diffs = audit_report.hex_diffs.clone();
    let expected_nv_epoch = mutation.acpi_pcie.boot_guard.min_nv_epoch;
    let observed_nv_epoch = mutation.acpi_pcie.boot_guard.observed_nv_epoch;

    Ok(ScenarioBundle {
        id: id.to_owned(),
        title: mutation.title.to_owned(),
        description: mutation.description.to_owned(),
        seed,
        raw_spi_image,
        image: mutation.image,
        keystore: base.keystore,
        isolation: mutation.isolation,
        acpi_pcie_manifest: mutation.acpi_pcie,
        cvm_report: mutation.cvm_report,
        cvm_min_tcb: base.cvm_min_tcb,
        cvm_expected_nonce: base.cvm_nonce,
        cvm_trusted_vcek_pub,
        golden_manifest: base.golden_manifest,
        claimed_event_log: mutation.claimed_event_log,
        sbom,
        hex_diffs,
        simulate_fake_aik: mutation.simulate_fake_aik,
        expected_nv_epoch,
        observed_nv_epoch,
        audit_report,
    })
}

/// Runs and returns all twelve deterministic hardware-assurance scenarios in canonical order.
pub fn run_all_scenarios(seed: u64) -> Result<Vec<ScenarioBundle>> {
    SCENARIO_IDS
        .iter()
        .map(|id| build_scenario(id, seed))
        .collect()
}

/// Builds the canonical clean non-overlapping physical memory manifest across all five domains.
pub fn build_clean_isolation_manifest() -> IsolationManifest {
    IsolationManifest {
        smm_locks: SmmLockState::locked(),
        regions: vec![
            MemoryRegion {
                label: "KERNEL_TEXT".to_owned(),
                domain: MemoryDomain::OsKernel,
                base: 0x1000_0000,
                size: 0x0100_0000,
                perms: MemoryPermissions::rx(),
            },
            MemoryRegion {
                label: "KERNEL_DATA".to_owned(),
                domain: MemoryDomain::OsKernel,
                base: 0x1100_0000,
                size: 0x0200_0000,
                perms: MemoryPermissions::rw(),
            },
            MemoryRegion {
                label: "IOMMU_NVME_RING".to_owned(),
                domain: MemoryDomain::DmaDevice,
                base: 0x4000_0000,
                size: 0x0020_0000,
                perms: MemoryPermissions::dma_rw(),
            },
            MemoryRegion {
                label: "IOMMU_NIC_BUFFERS".to_owned(),
                domain: MemoryDomain::DmaDevice,
                base: 0x4020_0000,
                size: 0x0020_0000,
                perms: MemoryPermissions::dma_rw(),
            },
            MemoryRegion {
                label: "TSEG_SMRAM_CODE".to_owned(),
                domain: MemoryDomain::SmmSmram,
                base: 0x7F00_0000,
                size: 0x0040_0000,
                perms: MemoryPermissions::rx(),
            },
            MemoryRegion {
                label: "TSEG_SMRAM_DATA".to_owned(),
                domain: MemoryDomain::SmmSmram,
                base: 0x7F40_0000,
                size: 0x0040_0000,
                perms: MemoryPermissions::rw(),
            },
            MemoryRegion {
                label: "MICROHV_EPT_CODE".to_owned(),
                domain: MemoryDomain::Hypervisor,
                base: 0x8000_0000,
                size: 0x0080_0000,
                perms: MemoryPermissions::rx(),
            },
            MemoryRegion {
                label: "MICROHV_EPT_DATA".to_owned(),
                domain: MemoryDomain::Hypervisor,
                base: 0x8080_0000,
                size: 0x0080_0000,
                perms: MemoryPermissions::rw(),
            },
            MemoryRegion {
                label: "ENCLAVE_TEE_CODE".to_owned(),
                domain: MemoryDomain::SecureEnclave,
                base: 0x9000_0000,
                size: 0x0040_0000,
                perms: MemoryPermissions::rx(),
            },
            MemoryRegion {
                label: "ENCLAVE_TEE_VAULT".to_owned(),
                domain: MemoryDomain::SecureEnclave,
                base: 0x9040_0000,
                size: 0x0040_0000,
                perms: MemoryPermissions::rw(),
            },
        ],
    }
}

fn synthesize_scenario_mutation(
    id: &str,
    seed: u64,
    base: &BaselineFixture,
) -> Result<ScenarioMutation> {
    let mut img = base.image.clone();
    let mut iso = base.isolation.clone();
    let mut acpi = base.acpi_pcie.clone();
    let mut cvm = base.cvm_report.clone();
    let mut claimed_event_log = None;
    let mut simulate_fake_aik = false;

    let (title, description) = match id {
        SCENARIO_HEALTHY => (
            "Healthy Measured Boot & Isolated Micro-Hypervisor",
            "Clean Ed25519-signed SPI-flash volume with valid PK->KEK->db chain, SVN >= min_svn, \
             locked SMM, erased 0xFF padding, zero-overlap EPT/IOMMU, ACPI DMAR + Boot Guard \
             Profile-5, verified SEV-SNP enclave, and signed SBOM.",
        ),
        SCENARIO_EVIL_MAID => {
            if let Some(kernel) = img
                .modules
                .iter_mut()
                .find(|m| m.stage == FirmwareStage::OsKernel)
            {
                if kernel.payload.len() > 64 {
                    kernel.payload[64] ^= 0x01;
                }
                kernel.recompute_digests();
            }
            img.finalize_header();
            (
                "Evil-Maid 1-Bit SPI-Flash Patch",
                "Single-bit silent modification at offset 0x40 inside OsKernel payload with \
                 recomputed header digests, caught by Ed25519 signature failure, Golden Manifest \
                 byte/bit diff, forensic hex dump, and TPM PCR[8] divergence.",
            )
        }
        SCENARIO_ROGUE_DXE => {
            let mut rng = ChaCha20Rng::seed_from_u64(seed ^ 0xD4E0_0003);
            let rogue = FirmwareModule::new_unsigned(
                "deadbeef000040008000000000000099",
                "evil_dxe_hook.efi",
                FirmwareStage::DxeDriver,
                4,
                synth_payload(&mut rng, b"VERIBOOT-BENIGN-SYNTH-ROGUE-DXE-AUDIT", 320),
            );
            let insert_pos = img
                .modules
                .iter()
                .position(|m| m.stage == FirmwareStage::OptionRom)
                .unwrap_or(img.modules.len());
            img.modules.insert(insert_pos, rogue);
            img.finalize_header();
            (
                "Rogue Unsigned DXE Driver Injection",
                "Unsigned synthetic DXE driver (`evil_dxe_hook.efi`) injected into the UEFI \
                 firmware volume, caught as CRITICAL UNSIGNED_MODULE plus Golden Manifest \
                 unexpected-module alert and PCR[0] divergence.",
            )
        }
        SCENARIO_DBX_ROLLBACK => {
            if let Some(slot) = img
                .modules
                .iter_mut()
                .find(|m| m.stage == FirmwareStage::Bootloader)
            {
                *slot = base.revoked_old_bootloader.clone();
            }
            img.finalize_header();
            (
                "dbx Revoked & Anti-Rollback Bootloader Downgrade",
                "Validly signed legacy bootloader (SVN=1 < min_svn=3) whose SHA-256 digest is \
                 explicitly revoked in dbx (BlackLotus/BootHole class), caught as CRITICAL \
                 REVOKED_DBX and CRITICAL SVN_ROLLBACK.",
            )
        }
        SCENARIO_SMM_IOMMU_BREACH => {
            img.header.smm_d_lck = false;
            img.header.smm_tseg_locked = false;
            img.header.smm_rwx_present = true;

            let mut rng = ChaCha20Rng::seed_from_u64(seed ^ 0xE470_0005);
            let mut hidden_blob = vec![0u8; 4096];
            rng.fill_bytes(&mut hidden_blob);
            img.trailing_padding = hidden_blob;
            img.finalize_header();

            iso.smm_locks = SmmLockState {
                smm_d_lck: false,
                smm_tseg_locked: false,
                smm_rwx_present: true,
            };
            if let Some(smm_code) = iso
                .regions
                .iter_mut()
                .find(|r| r.label == "TSEG_SMRAM_CODE")
            {
                smm_code.perms.write = true;
                smm_code.perms.execute = true;
            }
            iso.regions.push(MemoryRegion {
                label: "ROGUE_DMA_KERNEL_WINDOW".to_owned(),
                domain: MemoryDomain::DmaDevice,
                base: 0x1100_0000,
                size: 0x0010_0000,
                perms: MemoryPermissions::dma_rw(),
            });
            iso.regions.push(MemoryRegion {
                label: "ROGUE_DMA_ENCLAVE_WINDOW".to_owned(),
                domain: MemoryDomain::DmaDevice,
                base: 0x9040_0000,
                size: 0x0010_0000,
                perms: MemoryPermissions::dma_rw(),
            });
            (
                "SMM Lock Bypass, IOMMU DMA Overlap & High-Entropy Flash Blob",
                "Unlocked SMM D_LCK/TSEG, RWX SMRAM code frame, rogue DMA apertures overlapping \
                 OsKernel and SecureEnclave, plus a high-entropy unreferenced flash padding blob.",
            )
        }
        SCENARIO_EVENTLOG_SPOOF => {
            claimed_event_log = Some(build_boot_measurements(&base.image, &base.keystore));
            if let Some(dxe) = img
                .modules
                .iter_mut()
                .find(|m| m.stage == FirmwareStage::DxeDriver)
            {
                if dxe.payload.len() > 48 {
                    dxe.payload[48] ^= 0x80;
                }
                dxe.recompute_digests();
            }
            img.finalize_header();
            (
                "Spoofed TCG Event Log Desynchronization",
                "Tampered DxeCore.efi measurement in real hardware PCR[0] paired with a \
                 clean-looking forged OS Event Log claiming golden digests, caught by PCR replay \
                 desync detection, Ed25519 signature verification, and Golden Manifest diff.",
            )
        }
        SCENARIO_PCIE_DMA_ACS_BYPASS => {
            if let Some(tb4_dmar) = acpi.dmar_units.get_mut(1) {
                tb4_dmar.dmar_enabled = false;
                tb4_dmar.interrupt_remapping = false;
            }
            acpi.pcie_devices.push(PcieDeviceDescriptor {
                bdf: "04:00.0".to_owned(),
                name: "Unisolated External PCIe Capture Card".to_owned(),
                vendor_id: 0x10EE,
                device_id: 0x9038,
                bus_master_enabled: true,
                acs_enabled: false,
                hotplug_exposed: true,
                option_rom_present: true,
                option_rom_signed: false,
                iommu_mapped: false,
            });
            (
                "ACPI DMAR Bypass, PCIe ACS Disabled & Unsigned Option-ROM DMA",
                "Disabled ACPI DMAR & Interrupt Remapping paired with a hot-plug bus-mastering \
                 PCIe endpoint lacking IOMMU mapping, ACS P2P isolation, and Option-ROM signature.",
            )
        }
        SCENARIO_BOOTGUARD_DOWNGRADE => {
            acpi.boot_guard = BootGuardPolicy {
                verified_boot_enabled: false,
                measured_boot_enabled: false,
                enforcement_profile: BootGuardProfile::Disabled,
                fused_locked: false,
                min_nv_epoch: 5,
                observed_nv_epoch: 2,
            };
            (
                "Boot Guard Profile-0 Downgrade & Hardware NV Epoch Rollback",
                "Hardware Boot Guard downgraded to Profile-0 with unlocked OTP fuses and a \
                 regressed monotonic NV counter (observed epoch 2 < required 5).",
            )
        }
        SCENARIO_CVM_DEBUG_LEAK => {
            cvm.policy_debug_allowed = true;
            cvm.tcb_microcode_svn = 12;
            cvm.launch_measurement_sha384[0] ^= 0xFF;
            sign_cvm_report(&mut cvm, &base.vcek_key);
            (
                "Confidential VM Debug Exposure & Stale Silicon TCB",
                "Hardware-signed SEV-SNP enclave launched with DEBUG_ALLOWED=true, stale CPU \
                 microcode SVN (12 < 18), and tampered SHA-384 launch measurement.",
            )
        }
        SCENARIO_DICE_IDENTITY_DRIFT => {
            if let Some(pei) = img
                .modules
                .iter_mut()
                .find(|m| m.stage == FirmwareStage::PeiCore)
            {
                if pei.payload.len() > 36 {
                    pei.payload[36] ^= 0x01;
                }
                pei.recompute_digests();
            }
            img.finalize_header();
            (
                "TCG DICE CDI & Hardware Alias Key Identity Drift",
                "Subtle 1-bit silent patch at offset 0x24 inside PeiCore.efi shifting the entire \
                 TCG DICE CDI_0->CDI_1->CDI_2 hardware identity chain, Ed25519 signature, Golden \
                 Manifest, forensic hex diff, and PCR[0].",
            )
        }
        SCENARIO_FAKE_AIK_SPOOF => {
            simulate_fake_aik = true;
            (
                "Software MitM Spoofed AIK Credential Rejection",
                "Clean firmware image paired with a software MitM attacker presenting a forged \
                 TPM AIK rejected by PQ ML-KEM-1024 + X25519 MakeCredential/ActivateCredential.",
            )
        }
        SCENARIO_SUPPLY_CHAIN_MULTI => {
            let mut rng = ChaCha20Rng::seed_from_u64(seed ^ 0x5011_0012);
            // 1. Replace OptionRom with unsigned tampered binary.
            if let Some(oprom) = img
                .modules
                .iter_mut()
                .find(|m| m.stage == FirmwareStage::OptionRom)
            {
                let tag = b"VERIBOOT-UNSIGNED-SUPPLY-CHAIN-OPROM";
                oprom.payload = synth_payload(&mut rng, tag, 384);
                oprom.signed = false;
                oprom.signer_key_id.clear();
                oprom.ed25519_sig = None;
                oprom.recompute_digests();
            }
            // 2. High-entropy hidden blob in unreferenced SPI flash padding.
            let mut hidden_blob = vec![0u8; 4096];
            rng.fill_bytes(&mut hidden_blob);
            img.trailing_padding = hidden_blob;
            img.finalize_header();

            // 3. PCIe device exposing unsigned Option-ROM.
            if let Some(nvme) = acpi.pcie_devices.first_mut() {
                nvme.option_rom_signed = false;
            }
            // 4. IOMMU DMA overlap into OsKernel data pages.
            iso.regions.push(MemoryRegion {
                label: "SUPPLY_CHAIN_DMA_OVERLAP".to_owned(),
                domain: MemoryDomain::DmaDevice,
                base: 0x1120_0000,
                size: 0x0010_0000,
                perms: MemoryPermissions::dma_rw(),
            });
            // 5. Confidential VM TCB microcode downgrade.
            cvm.tcb_microcode_svn = 10;
            sign_cvm_report(&mut cvm, &base.vcek_key);
            (
                "Compound Supply-Chain Multi-Vector Compromise",
                "Coordinated multi-layer breach combining unsigned Option-ROM injection, hidden \
                 high-entropy flash blob, IOMMU DMA kernel overlap, and CVM TCB downgrade.",
            )
        }
        other => return Err(FirmwareError::UnknownScenario(other.to_owned())),
    };

    Ok(ScenarioMutation {
        title,
        description,
        image: img,
        isolation: iso,
        acpi_pcie: acpi,
        cvm_report: cvm,
        claimed_event_log,
        simulate_fake_aik,
    })
}

fn synth_payload(rng: &mut ChaCha20Rng, banner: &[u8], total_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; total_len.max(banner.len())];
    out[..banner.len()].copy_from_slice(banner);
    if out.len() > banner.len() {
        rng.fill_bytes(&mut out[banner.len()..]);
    }
    out
}
