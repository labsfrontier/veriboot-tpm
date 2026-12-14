//! Complete defensive firmware forensics, golden-manifest diffing, flash entropy auditing,
//! and TPM 2.0 PCR measurement vector generation.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::acpi_pcie::{
    audit_acpi_pcie_bootguard, AcpiPcieAuditReport, AcpiPcieManifest, PlatformHardwareFindingKind,
};
use crate::confidential::{
    verify_cvm_report, CvmAttestationReport, CvmMinTcbPolicy, CvmVerificationReport,
};
use crate::error::Result;
use crate::isolation::{
    verify_isolation, IsolationAuditReport, IsolationManifest, IsolationViolationKind,
    SmmLockState,
};
use crate::sbom::{
    build_module_hex_diffs, generate_firmware_sbom, generate_signed_firmware_sbom, FirmwareSbom,
    HexDiffHunk, DEFAULT_SBOM_AUTHOR,
};
use crate::secure_boot::{SecureBootKeystore, SecureBootReport, SigningKeyPair, StageVerdict};
use crate::spi_image::{
    blake3_digest, decode_spi_image, encode_spi_image, serde_hex, sha256_digest, sha384_digest,
    sha3_256_digest, FirmwareStage, SpiFirmwareImage, ERASED_FLASH_BYTE,
    EV_EFI_VARIABLE_DRIVER_CONFIG, EV_PLATFORM_CONFIG_FLAGS,
};

/// Shannon entropy threshold (bits/byte) above which unreferenced flash padding is flagged.
pub const ENTROPY_ALERT_THRESHOLD: f64 = 7.2;

/// Minimum padding byte length required before triggering a high-entropy hidden-blob alert.
pub const MIN_ENTROPY_AUDIT_BYTES: usize = 32;

/// Forensic severity level attached to every [`AuditFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingSeverity {
    /// Immediate root-of-trust, signature, anti-rollback, or memory-isolation compromise.
    Critical,
    /// Significant integrity anomaly such as golden-manifest divergence or hidden flash blob.
    High,
    /// Configuration drift or non-critical policy mismatch.
    Medium,
    /// Informational audit telemetry.
    Info,
}

impl FindingSeverity {
    /// Returns the default Hardware Assurance Score deduction for this severity.
    pub const fn default_deduction(self) -> u8 {
        match self {
            Self::Critical => 35,
            Self::High => 20,
            Self::Medium => 10,
            Self::Info => 0,
        }
    }

    /// Returns the canonical `SCREAMING_SNAKE_CASE` string label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Info => "INFO",
        }
    }
}

impl fmt::Display for FindingSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Functional category of an [`AuditFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingCategory {
    /// Binary `FVH1` SPI-flash framing or header CRC-32 integrity.
    SpiIntegrity,
    /// Byte-level divergence against a known-good Golden Reference Manifest.
    GoldenDiff,
    /// UEFI Secure Boot `PK/KEK/db/dbx` cryptographic verification.
    SecureBoot,
    /// Hardware monotonic anti-rollback (`min_svn`) enforcement.
    AntiRollback,
    /// Unreferenced SPI-flash trailing padding Shannon entropy inspection.
    FlashEntropy,
    /// Micro-Hypervisor Stage-2 EPT, IOMMU DMA, `W^X`, and SMM lock verification.
    MemoryIsolation,
    /// TCG Event Log replay mismatch against actual hardware PCR measurements.
    EventLogDesync,
    /// ACPI DMAR remapping, PCIe ACS, or Option-ROM DMA isolation violation.
    AcpiPcie,
    /// Hardware Boot Guard enforcement profile, fuse lock, or NV epoch rollback violation.
    BootGuard,
    /// Confidential VM (AMD SEV-SNP / Intel TDX) attestation or TCB violation.
    ConfidentialVm,
    /// Hardware identity (TCG DICE / TPM AIK credential activation) failure.
    HardwareIdentity,
}

/// Structured defensive finding produced by [`audit_spi_image`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    /// Stable machine-readable finding code (e.g. `"SB_UNSIGNED_MODULE"`).
    pub code: String,
    /// Audit subsystem that produced this finding.
    pub category: FindingCategory,
    /// Forensic severity level.
    pub severity: FindingSeverity,
    /// Module name, physical region label, or subsystem subject.
    pub subject: String,
    /// Concise forensic explanation.
    pub message: String,
    /// Points deducted from the 0–100 Hardware Assurance Score.
    pub score_deduction: u8,
}

/// Overall hardware-assurance verdict derived from the score and finding severities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AssuranceVerdict {
    /// Perfect 100/100 assurance with zero security findings.
    Assured,
    /// Non-critical drift detected (`score >= 70`, zero `CRITICAL` findings).
    Degraded,
    /// One or more `CRITICAL` findings or score below 70.
    Compromised,
}

impl AssuranceVerdict {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` verdict string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Assured => "ASSURED",
            Self::Degraded => "DEGRADED",
            Self::Compromised => "COMPROMISED",
        }
    }
}

impl fmt::Display for AssuranceVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reference baseline metadata and optional payload bytes for one firmware module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenModuleRecord {
    /// Module GUID in lowercase hexadecimal.
    pub guid_hex: String,
    /// Module image name.
    pub name: String,
    /// Expected boot stage.
    pub stage: FirmwareStage,
    /// Expected TPM 2.0 PCR index.
    pub pcr_target: u32,
    /// Expected security version number.
    pub security_version: u32,
    /// Expected payload byte length.
    pub payload_len: usize,
    /// Expected lowercase hex SHA-256 digest of `payload`.
    pub sha256_hex: String,
    /// Expected lowercase hex SHA-384 digest of `payload`.
    pub sha384_hex: String,
    /// Expected lowercase hex BLAKE3 digest of `payload`.
    pub blake3_hex: String,
    /// Optional golden payload bytes enabling exact byte-offset and bit-delta forensics.
    pub reference_payload: Option<Vec<u8>>,
}

/// Known-good Golden Reference Manifest used to pinpoint Evil-Maid SPI-flash patches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenManifest {
    /// Target platform identifier.
    pub platform_id: String,
    /// Expected minimum security version number.
    pub min_security_version: u32,
    /// Expected BLAKE3-256 digest of the complete encoded `FVH1` binary image.
    pub expected_image_blake3: String,
    /// Expected SHA3-256 digest of the complete encoded `FVH1` binary image.
    pub expected_image_sha3_256: String,
    /// Expected ordered firmware module records.
    pub modules: Vec<GoldenModuleRecord>,
}

impl GoldenManifest {
    /// Constructs a [`GoldenManifest`] directly from a known-good [`SpiFirmwareImage`].
    ///
    /// Pass `retain_payloads = true` to retain reference module payloads so
    /// [`diff_against_golden`] can pinpoint exact byte offsets and bit-flip counts.
    pub fn from_image(image: &SpiFirmwareImage, retain_payloads: bool) -> Self {
        let encoded = encode_spi_image(image);
        let modules = image
            .modules
            .iter()
            .map(|m| GoldenModuleRecord {
                guid_hex: m.guid_hex.clone(),
                name: m.name.clone(),
                stage: m.stage,
                pcr_target: m.pcr_target,
                security_version: m.security_version,
                payload_len: m.payload.len(),
                sha256_hex: hex::encode(m.actual_sha256()),
                sha384_hex: hex::encode(m.actual_sha384()),
                blake3_hex: hex::encode(blake3_digest(&m.payload)),
                reference_payload: if retain_payloads {
                    Some(m.payload.clone())
                } else {
                    None
                },
            })
            .collect();

        Self {
            platform_id: image.header.platform_id.clone(),
            min_security_version: image.header.min_security_version,
            expected_image_blake3: hex::encode(blake3_digest(&encoded)),
            expected_image_sha3_256: hex::encode(sha3_256_digest(&encoded)),
            modules,
        }
    }
}

/// Classification of a difference found against a [`GoldenManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GoldenDiffKind {
    /// Module payload bytes diverged from the golden reference.
    PayloadModified,
    /// Unexpected module not present in the golden reference was injected.
    UnexpectedModule,
    /// Expected golden module is missing from the audited SPI image.
    MissingModule,
    /// Module metadata (name, stage, PCR target, or SVN) diverged from golden.
    MetadataChanged,
}

/// Byte-accurate forensic diff record for a single module compared to a [`GoldenManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleByteDiff {
    /// Module name.
    pub module_name: String,
    /// Module GUID in hexadecimal.
    pub guid_hex: String,
    /// Module boot stage.
    pub stage: FirmwareStage,
    /// Difference classification.
    pub kind: GoldenDiffKind,
    /// Zero-based byte offset of the first modified payload byte, if reference bytes exist.
    pub first_diff_offset: Option<usize>,
    /// Number of payload bytes differing from the golden reference.
    pub changed_bytes: usize,
    /// Exact Hamming distance in differing bits across the payload.
    pub changed_bits: usize,
    /// Expected golden byte at `first_diff_offset`, if available.
    pub expected_byte: Option<u8>,
    /// Actual byte found at `first_diff_offset`, if available.
    pub actual_byte: Option<u8>,
    /// Expected golden SHA-256 hex digest, if applicable.
    pub expected_sha256: Option<String>,
    /// Actual audited SHA-256 hex digest, if applicable.
    pub actual_sha256: Option<String>,
}

/// Result of diffing a decoded SPI-flash image against a [`GoldenManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenDiffReport {
    /// `true` iff every module matches the golden reference with zero diffs.
    pub matches_golden: bool,
    /// `true` iff the complete binary image BLAKE3 digest equals `expected_image_blake3`.
    pub image_blake3_match: bool,
    /// All module-level and byte-level divergences found.
    pub diffs: Vec<ModuleByteDiff>,
}

/// Result of auditing unreferenced trailing SPI-flash padding bytes for hidden payloads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PaddingEntropyReport {
    /// Total number of trailing padding bytes inspected.
    pub padding_bytes: usize,
    /// Count of padding bytes differing from canonical erased SPI-NOR flash (`0xFF`).
    pub non_erased_bytes: usize,
    /// Exact Shannon entropy $H$ in bits per byte (`0.0..=8.0`).
    pub shannon_entropy: f64,
    /// Alert threshold applied (default `7.2` bits/byte).
    pub threshold: f64,
    /// `true` iff `padding_bytes >= MIN_ENTROPY_AUDIT_BYTES` and `shannon_entropy > threshold`.
    pub suspicious: bool,
    /// BLAKE3-256 fingerprint of the trailing padding region.
    pub blake3_hex: String,
}

/// Exact TPM 2.0 PCR measurement entry ready to be extended directly into `tpm2-core`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootMeasurement {
    /// Zero-based sequence index in measured-boot order.
    pub sequence: usize,
    /// Target TPM 2.0 PCR register index (`0..=23`).
    pub pcr_index: u32,
    /// Standard TCG PC Client event type code (`EV_*`).
    pub event_type: u32,
    /// Firmware stage if derived from a firmware module, or `None` for platform/policy events.
    pub stage: Option<FirmwareStage>,
    /// Human-readable event description matching TCG Event Log conventions.
    pub description: String,
    /// Actual SHA-256 measurement digest (32 bytes).
    #[serde(
        serialize_with = "serde_hex::serialize_32",
        deserialize_with = "serde_hex::deserialize_32"
    )]
    pub sha256: [u8; 32],
    /// Actual SHA-384 measurement digest (48 bytes).
    #[serde(
        serialize_with = "serde_hex::serialize_48",
        deserialize_with = "serde_hex::deserialize_48"
    )]
    pub sha384: [u8; 48],
    /// Lowercase hexadecimal encoding of `sha256`.
    pub sha256_hex: String,
    /// Lowercase hexadecimal encoding of `sha384`.
    pub sha384_hex: String,
}

/// Single event-log divergence detected when comparing actual measurements to a claimed log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventLogMismatch {
    /// Event sequence index where divergence occurred.
    pub sequence: usize,
    /// TPM PCR index affected by the spoofed or omitted measurement.
    pub pcr_index: u32,
    /// Event description from the actual or claimed measurement stream.
    pub description: String,
    /// Actual SHA-256 digest extended into hardware PCRs (or `None` if extra claimed entry).
    pub actual_sha256_hex: Option<String>,
    /// Claimed SHA-256 digest reported in the event log (or `None` if omitted).
    pub claimed_sha256_hex: Option<String>,
}

/// Result of cross-checking a claimed TCG Event Log against actual measured-boot extensions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventLogDesyncReport {
    /// `true` iff the claimed event log replays to the exact same PCR state as actual boot.
    pub synchronized: bool,
    /// Sorted list of TPM PCR indices whose replayed SHA-256 digests diverge.
    pub diverged_pcrs: Vec<u32>,
    /// Per-event mismatches between actual hardware extensions and claimed log entries.
    pub mismatches: Vec<EventLogMismatch>,
}

/// Complete defensive firmware, Secure Boot, isolation, and forensics audit report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirmwareAuditReport {
    /// Target platform identifier from the decoded `FVH1` header.
    pub platform_id: String,
    /// Total SPI-flash binary image size in bytes.
    pub image_size_bytes: usize,
    /// IEEE CRC-32 header checksum verified during binary decoding.
    pub header_crc32: u32,
    /// BLAKE3-256 digest of the complete raw SPI-flash image.
    pub image_blake3_hex: String,
    /// SHA3-256 digest of the complete raw SPI-flash image.
    pub image_sha3_256_hex: String,
    /// Overall Hardware Assurance Score (`0..=100`).
    pub assurance_score: u8,
    /// Aggregate assurance verdict (`ASSURED`, `DEGRADED`, or `COMPROMISED`).
    pub verdict: AssuranceVerdict,
    /// Structured forensic findings across all audit subsystems.
    pub findings: Vec<AuditFinding>,
    /// UEFI Secure Boot `PK/KEK/db/dbx` and anti-rollback verification report.
    pub secure_boot: SecureBootReport,
    /// Stage-2 EPT, IOMMU DMA, `W^X`, and SMM lock-bit isolation report.
    pub isolation: IsolationAuditReport,
    /// Unreferenced SPI-flash padding Shannon entropy report.
    pub padding_entropy: PaddingEntropyReport,
    /// Optional Golden Reference Manifest diff report.
    pub golden_diff: Option<GoldenDiffReport>,
    /// Optional Event Log replay desync report when a claimed event log was supplied.
    pub event_log_desync: Option<EventLogDesyncReport>,
    /// Optional ACPI DMAR, PCIe ACS / Option-ROM, and Boot Guard hardware audit report.
    #[serde(default)]
    pub acpi_pcie: Option<AcpiPcieAuditReport>,
    /// Optional Confidential VM (SEV-SNP / TDX) attestation verification report.
    #[serde(default)]
    pub confidential_vm: Option<CvmVerificationReport>,
    /// Optional canonical signed hardware/firmware SBOM (`veriboot-sbom-v2`).
    #[serde(default)]
    pub sbom: Option<FirmwareSbom>,
    /// Side-by-side forensic hex-dump diff hunks pinpointing byte/bit payload mutations.
    #[serde(default)]
    pub hex_diffs: Vec<HexDiffHunk>,
    /// Exact ordered TPM 2.0 PCR measurement vector ready for `tpm2-core`.
    pub boot_measurements: Vec<BootMeasurement>,
}

/// Confidential VM attestation inputs bundled for [`audit_full_platform`].
#[derive(Debug, Clone, Copy)]
pub struct CvmAuditInput<'a> {
    /// Hardware-signed Confidential VM attestation report.
    pub report: &'a CvmAttestationReport,
    /// Minimum silicon TCB SVN and guest policy baseline.
    pub min_tcb: &'a CvmMinTcbPolicy,
    /// Expected 64-byte verifier challenge nonce.
    pub expected_nonce: &'a [u8; 64],
    /// Trusted 32-byte Ed25519 silicon `VCEK` public verifying key.
    pub trusted_vcek_pub: &'a [u8; 32],
}

/// Unified v2.0 input bundle for [`audit_full_platform`].
#[derive(Debug, Clone, Copy)]
pub struct FullPlatformAuditInput<'a> {
    /// Raw encoded `FVH1` SPI-flash firmware binary bytes.
    pub raw_image: &'a [u8],
    /// Secure Boot `PK/KEK/db/dbx` keystore and monotonic `min_svn`.
    pub keystore: &'a SecureBootKeystore,
    /// Stage-2 EPT, IOMMU DMA, and SMM isolation manifest.
    pub isolation: &'a IsolationManifest,
    /// Optional known-good Golden Reference Manifest.
    pub golden: Option<&'a GoldenManifest>,
    /// Optional claimed TCG Event Log measurements for replay cross-checking.
    pub claimed_event_log: Option<&'a [BootMeasurement]>,
    /// Optional ACPI DMAR, PCIe ACS / Option-ROM, and Boot Guard policy manifest.
    pub acpi_pcie: Option<&'a AcpiPcieManifest>,
    /// Optional Confidential VM attestation inputs (`SEV-SNP` / `Intel TDX`).
    pub cvm_check: Option<CvmAuditInput<'a>>,
    /// Optional Ed25519 signing key used to sign the generated `FirmwareSbom`.
    pub sbom_signer: Option<&'a SigningKeyPair>,
    /// Whether to generate a `FirmwareSbom` (always generated if `sbom_signer.is_some()`).
    pub generate_sbom: bool,
    /// Whether to flag a simulated MitM spoofed AIK rejection finding.
    pub simulate_fake_aik: bool,
}

/// Computes the exact Shannon entropy $H$ in bits per byte (`0.0..=8.0`) over `data`.
///
/// Uniform buffers (such as erased `0xFF` SPI-NOR flash) yield `0.0`, while encrypted or
/// compressed hidden payloads yield values near `8.0`.
pub fn shannon_entropy_bits_per_byte(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0f64;
    for count in counts {
        if count > 0 {
            let p = (count as f64) / total;
            entropy -= p * p.log2();
        }
    }
    entropy.max(0.0)
}

/// Audits trailing unreferenced SPI-flash padding bytes for high-entropy hidden blobs.
pub fn audit_flash_padding(padding: &[u8]) -> PaddingEntropyReport {
    let non_erased_bytes = padding.iter().filter(|&&b| b != ERASED_FLASH_BYTE).count();
    let shannon_entropy = shannon_entropy_bits_per_byte(padding);
    let suspicious =
        padding.len() >= MIN_ENTROPY_AUDIT_BYTES && shannon_entropy > ENTROPY_ALERT_THRESHOLD;
    PaddingEntropyReport {
        padding_bytes: padding.len(),
        non_erased_bytes,
        shannon_entropy,
        threshold: ENTROPY_ALERT_THRESHOLD,
        suspicious,
        blake3_hex: hex::encode(blake3_digest(padding)),
    }
}

/// Diffs a decoded SPI-flash image against a [`GoldenManifest`], pinpointing exact byte offsets.
pub fn diff_against_golden(
    image: &SpiFirmwareImage,
    raw_bytes: Option<&[u8]>,
    golden: &GoldenManifest,
) -> GoldenDiffReport {
    let encoded_fallback;
    let raw = match raw_bytes {
        Some(slice) => slice,
        None => {
            encoded_fallback = encode_spi_image(image);
            &encoded_fallback
        }
    };
    let actual_blake3 = hex::encode(blake3_digest(raw));
    let image_blake3_match = ct_eq_str(&actual_blake3, &golden.expected_image_blake3);

    let mut diffs = Vec::new();
    let mut matched_guids = BTreeSet::new();

    for expected in &golden.modules {
        let found = image.modules.iter().find(|m| m.guid_hex == expected.guid_hex);
        let Some(actual) = found else {
            diffs.push(ModuleByteDiff {
                module_name: expected.name.clone(),
                guid_hex: expected.guid_hex.clone(),
                stage: expected.stage,
                kind: GoldenDiffKind::MissingModule,
                first_diff_offset: None,
                changed_bytes: expected.payload_len,
                changed_bits: expected.payload_len.saturating_mul(8),
                expected_byte: None,
                actual_byte: None,
                expected_sha256: Some(expected.sha256_hex.clone()),
                actual_sha256: None,
            });
            continue;
        };

        matched_guids.insert(actual.guid_hex.as_str());
        let actual_sha256_hex = hex::encode(actual.actual_sha256());
        let hash_matches = ct_eq_str(&actual_sha256_hex, &expected.sha256_hex);

        if !hash_matches {
            let (first_diff_offset, changed_bytes, changed_bits, expected_byte, actual_byte) =
                match &expected.reference_payload {
                    Some(ref_bytes) => compute_byte_bit_diff(ref_bytes, &actual.payload),
                    None => (
                        None,
                        actual.payload.len().abs_diff(expected.payload_len).max(1),
                        0,
                        None,
                        None,
                    ),
                };

            diffs.push(ModuleByteDiff {
                module_name: actual.name.clone(),
                guid_hex: actual.guid_hex.clone(),
                stage: actual.stage,
                kind: GoldenDiffKind::PayloadModified,
                first_diff_offset,
                changed_bytes,
                changed_bits,
                expected_byte,
                actual_byte,
                expected_sha256: Some(expected.sha256_hex.clone()),
                actual_sha256: Some(actual_sha256_hex),
            });
        } else if actual.name != expected.name
            || actual.stage != expected.stage
            || actual.pcr_target != expected.pcr_target
            || actual.security_version != expected.security_version
        {
            diffs.push(ModuleByteDiff {
                module_name: actual.name.clone(),
                guid_hex: actual.guid_hex.clone(),
                stage: actual.stage,
                kind: GoldenDiffKind::MetadataChanged,
                first_diff_offset: None,
                changed_bytes: 0,
                changed_bits: 0,
                expected_byte: None,
                actual_byte: None,
                expected_sha256: Some(expected.sha256_hex.clone()),
                actual_sha256: Some(actual_sha256_hex),
            });
        }
    }

    for actual in &image.modules {
        if !matched_guids.contains(actual.guid_hex.as_str()) {
            diffs.push(ModuleByteDiff {
                module_name: actual.name.clone(),
                guid_hex: actual.guid_hex.clone(),
                stage: actual.stage,
                kind: GoldenDiffKind::UnexpectedModule,
                first_diff_offset: Some(0),
                changed_bytes: actual.payload.len(),
                changed_bits: actual.payload.len().saturating_mul(8),
                expected_byte: None,
                actual_byte: actual.payload.first().copied(),
                expected_sha256: None,
                actual_sha256: Some(hex::encode(actual.actual_sha256())),
            });
        }
    }

    GoldenDiffReport {
        matches_golden: diffs.is_empty(),
        image_blake3_match,
        diffs,
    }
}

/// Builds the exact ordered TPM 2.0 measured-boot PCR measurement vector for `image`.
///
/// Emits:
/// - `PCR[1]`: Canonical platform configuration & SMM lock flags.
/// - `PCR[7]`: Canonical Secure Boot `PK/KEK/db/dbx/min_svn` policy digest.
/// - Per-module actual payload digests into each module's `pcr_target` (`PCR[0,2,4,8,9]`).
pub fn build_boot_measurements(
    image: &SpiFirmwareImage,
    keystore: &SecureBootKeystore,
) -> Vec<BootMeasurement> {
    let mut measurements = Vec::with_capacity(image.modules.len() + 2);

    // PCR[1]: Platform configuration & SMM lock state.
    let cfg_bytes = image.header.canonical_config_bytes();
    let cfg_256 = sha256_digest(&cfg_bytes);
    let cfg_384 = sha384_digest(&cfg_bytes);
    measurements.push(BootMeasurement {
        sequence: 0,
        pcr_index: 1,
        event_type: EV_PLATFORM_CONFIG_FLAGS,
        stage: None,
        description: format!(
            "PlatformConfig:{} (d_lck={}, tseg={}, rwx={}, min_svn={})",
            image.header.platform_id,
            image.header.smm_d_lck,
            image.header.smm_tseg_locked,
            image.header.smm_rwx_present,
            image.header.min_security_version
        ),
        sha256: cfg_256,
        sha384: cfg_384,
        sha256_hex: hex::encode(cfg_256),
        sha384_hex: hex::encode(cfg_384),
    });

    // PCR[7]: Secure Boot PK/KEK/db/dbx policy state.
    let sb_256 = keystore.policy_digest_sha256();
    let sb_384 = keystore.policy_digest_sha384();
    measurements.push(BootMeasurement {
        sequence: 1,
        pcr_index: 7,
        event_type: EV_EFI_VARIABLE_DRIVER_CONFIG,
        stage: None,
        description: format!(
            "SecureBootPolicy:pk={} (kek={}, db={}, dbx={}, min_svn={})",
            keystore.platform_key.key_id,
            keystore.key_exchange_keys.len(),
            keystore.allowed_db.len(),
            keystore.revoked_dbx.total_entries(),
            keystore.min_svn
        ),
        sha256: sb_256,
        sha384: sb_384,
        sha256_hex: hex::encode(sb_256),
        sha384_hex: hex::encode(sb_384),
    });

    // Ordered firmware stages measured directly from executed payload bytes.
    for module in &image.modules {
        let actual_256 = module.actual_sha256();
        let actual_384 = module.actual_sha384();
        measurements.push(BootMeasurement {
            sequence: measurements.len(),
            pcr_index: module.pcr_target,
            event_type: module.stage.tcg_event_type(),
            stage: Some(module.stage),
            description: format!(
                "{}:{} (svn={})",
                module.stage.as_str(),
                module.name,
                module.security_version
            ),
            sha256: actual_256,
            sha384: actual_384,
            sha256_hex: hex::encode(actual_256),
            sha384_hex: hex::encode(actual_384),
        });
    }

    measurements
}

/// Cross-checks actual measured-boot PCR extensions against a claimed TCG Event Log.
///
/// Replays both streams through standard TPM 2.0 SHA-256 PCR extend chains
/// (`PCR_new = SHA-256(PCR_old || digest)`) and reports every diverged PCR and event entry.
pub fn compare_event_logs(
    actual: &[BootMeasurement],
    claimed: &[BootMeasurement],
) -> EventLogDesyncReport {
    let actual_pcrs = simulate_sha256_pcr_bank(actual);
    let claimed_pcrs = simulate_sha256_pcr_bank(claimed);

    let mut diverged_pcrs = Vec::new();
    for (pcr, (act, clm)) in actual_pcrs.iter().zip(claimed_pcrs.iter()).enumerate() {
        if !bool::from(act.ct_eq(clm)) {
            diverged_pcrs.push(pcr as u32);
        }
    }

    let mut mismatches = Vec::new();
    let max_len = actual.len().max(claimed.len());
    for idx in 0..max_len {
        match (actual.get(idx), claimed.get(idx)) {
            (Some(act), Some(clm)) => {
                let same_pcr = act.pcr_index == clm.pcr_index;
                let same_256 = bool::from(act.sha256.ct_eq(&clm.sha256));
                let same_384 = bool::from(act.sha384.ct_eq(&clm.sha384));
                if !same_pcr || !same_256 || !same_384 {
                    mismatches.push(EventLogMismatch {
                        sequence: idx,
                        pcr_index: act.pcr_index,
                        description: act.description.clone(),
                        actual_sha256_hex: Some(act.sha256_hex.clone()),
                        claimed_sha256_hex: Some(clm.sha256_hex.clone()),
                    });
                }
            }
            (Some(act), None) => mismatches.push(EventLogMismatch {
                sequence: idx,
                pcr_index: act.pcr_index,
                description: act.description.clone(),
                actual_sha256_hex: Some(act.sha256_hex.clone()),
                claimed_sha256_hex: None,
            }),
            (None, Some(clm)) => mismatches.push(EventLogMismatch {
                sequence: idx,
                pcr_index: clm.pcr_index,
                description: clm.description.clone(),
                actual_sha256_hex: None,
                claimed_sha256_hex: Some(clm.sha256_hex.clone()),
            }),
            (None, None) => {}
        }
    }

    EventLogDesyncReport {
        synchronized: diverged_pcrs.is_empty() && mismatches.is_empty(),
        diverged_pcrs,
        mismatches,
    }
}

/// Runs the full v2.0 silicon-to-cloud defensive audit pipeline across SPI flash, Secure Boot,
/// EPT/IOMMU isolation, ACPI DMAR / PCIe ACS / Boot Guard, Confidential VM attestation, signed
/// SBOM generation, and byte-level forensic hex-dump diffing.
pub fn audit_full_platform(input: &FullPlatformAuditInput<'_>) -> Result<FirmwareAuditReport> {
    let decoded = decode_spi_image(input.raw_image)?;
    Ok(audit_decoded_image_internal(&decoded, input))
}

/// Runs the full defensive audit pipeline over raw `FVH1` SPI-flash binary bytes.
pub fn audit_spi_image(
    raw_image: &[u8],
    keystore: &SecureBootKeystore,
    isolation: &IsolationManifest,
    golden: Option<&GoldenManifest>,
) -> Result<FirmwareAuditReport> {
    audit_with_event_log_claim(raw_image, keystore, isolation, golden, None)
}

/// Runs the full defensive audit pipeline, optionally cross-checking a claimed TCG Event Log.
pub fn audit_with_event_log_claim(
    raw_image: &[u8],
    keystore: &SecureBootKeystore,
    isolation: &IsolationManifest,
    golden: Option<&GoldenManifest>,
    claimed_event_log: Option<&[BootMeasurement]>,
) -> Result<FirmwareAuditReport> {
    let input = FullPlatformAuditInput {
        raw_image,
        keystore,
        isolation,
        golden,
        claimed_event_log,
        acpi_pcie: None,
        cvm_check: None,
        sbom_signer: None,
        generate_sbom: false,
        simulate_fake_aik: false,
    };
    audit_full_platform(&input)
}

/// Runs the full defensive audit pipeline over an already-decoded [`SpiFirmwareImage`].
pub fn audit_decoded_image(
    image: &SpiFirmwareImage,
    keystore: &SecureBootKeystore,
    isolation: &IsolationManifest,
    golden: Option<&GoldenManifest>,
    claimed_event_log: Option<&[BootMeasurement]>,
) -> FirmwareAuditReport {
    let encoded = encode_spi_image(image);
    let input = FullPlatformAuditInput {
        raw_image: &encoded,
        keystore,
        isolation,
        golden,
        claimed_event_log,
        acpi_pcie: None,
        cvm_check: None,
        sbom_signer: None,
        generate_sbom: false,
        simulate_fake_aik: false,
    };
    audit_decoded_image_internal(image, &input)
}

fn audit_decoded_image_internal(
    image: &SpiFirmwareImage,
    input: &FullPlatformAuditInput<'_>,
) -> FirmwareAuditReport {
    let raw_image = input.raw_image;
    let keystore = input.keystore;
    let isolation = input.isolation;
    let golden = input.golden;
    let claimed_event_log = input.claimed_event_log;
    let mut findings = Vec::new();

    // 1. Header anti-rollback consistency against hardware keystore min_svn.
    if image.header.min_security_version < keystore.min_svn {
        push_finding(
            &mut findings,
            "HEADER_MIN_SVN_DRIFT",
            FindingCategory::AntiRollback,
            FindingSeverity::Medium,
            "FVH1 header",
            format!(
                "SPI header min_security_version ({}) is lower than hardware keystore min_svn ({})",
                image.header.min_security_version, keystore.min_svn
            ),
        );
    }

    // 2. Secure Boot PK/KEK/db/dbx + anti-rollback verification.
    let secure_boot = keystore.verify_image(image);
    if !secure_boot.chain_status.valid {
        push_finding(
            &mut findings,
            "SB_TRUST_CHAIN_INVALID",
            FindingCategory::SecureBoot,
            FindingSeverity::Critical,
            &secure_boot.pk_key_id,
            format!(
                "Secure Boot PK/KEK/db trust chain failed: {}",
                secure_boot.chain_status.errors.join("; ")
            ),
        );
    }
    for stage in &secure_boot.stage_results {
        for &failure in &stage.failures {
            let (code, category, msg) = match failure {
                StageVerdict::Verified => continue,
                StageVerdict::UnsignedModule => (
                    "SB_UNSIGNED_MODULE",
                    FindingCategory::SecureBoot,
                    format!(
                        "unsigned {} module `{}` has no valid Ed25519 Secure Boot signature",
                        stage.stage, stage.module_name
                    ),
                ),
                StageVerdict::UntrustedSigner => (
                    "SB_UNTRUSTED_SIGNER",
                    FindingCategory::SecureBoot,
                    format!(
                        "module `{}` signed by untrusted key `{}` not endorsed in db",
                        stage.module_name, stage.signer_key_id
                    ),
                ),
                StageVerdict::InvalidSignature => (
                    "SB_INVALID_SIGNATURE",
                    FindingCategory::SecureBoot,
                    format!(
                        "module `{}` failed strict Ed25519 signature verification against `{}`",
                        stage.module_name, stage.signer_key_id
                    ),
                ),
                StageVerdict::RevokedDbx => (
                    "SB_REVOKED_DBX",
                    FindingCategory::SecureBoot,
                    format!(
                        "module `{}` matched revocation database dbx ({})",
                        stage.module_name,
                        stage
                            .dbx_match_reason
                            .as_deref()
                            .unwrap_or("revoked digest or key")
                    ),
                ),
                StageVerdict::SvnRollback => (
                    "SB_SVN_ROLLBACK",
                    FindingCategory::AntiRollback,
                    format!(
                        "module `{}` security_version {} violates hardware min_svn {}",
                        stage.module_name, stage.security_version, stage.effective_min_svn
                    ),
                ),
                StageVerdict::HashMismatch => (
                    "SB_HASH_MISMATCH",
                    FindingCategory::SpiIntegrity,
                    format!(
                        "module `{}` payload digest does not match declared SPI header digest",
                        stage.module_name
                    ),
                ),
            };
            push_finding(
                &mut findings,
                code,
                category,
                FindingSeverity::Critical,
                &stage.module_name,
                msg,
            );
        }
    }

    // 3. Golden Reference Manifest diffing.
    let golden_diff = golden.map(|manifest| {
        let diff_report = diff_against_golden(image, Some(raw_image), manifest);
        for diff in &diff_report.diffs {
            let (code, severity, msg) = match diff.kind {
                GoldenDiffKind::PayloadModified => {
                    let loc = match (diff.first_diff_offset, diff.expected_byte, diff.actual_byte) {
                        (Some(off), Some(exp), Some(act)) => format!(
                            "at payload offset 0x{off:x} (expected 0x{exp:02x}, got 0x{act:02x}; \
                             {} byte(s), {} bit(s) modified)",
                            diff.changed_bytes, diff.changed_bits
                        ),
                        _ => format!("({} byte(s) modified)", diff.changed_bytes),
                    };
                    (
                        "GOLDEN_PAYLOAD_PATCH",
                        FindingSeverity::High,
                        format!(
                            "module `{}` ({}) diverged from Golden Manifest {loc}",
                            diff.module_name, diff.stage
                        ),
                    )
                }
                GoldenDiffKind::UnexpectedModule => (
                    "GOLDEN_UNEXPECTED_MODULE",
                    FindingSeverity::High,
                    format!(
                        "unexpected {} module `{}` ({} bytes) absent from Golden Manifest",
                        diff.stage, diff.module_name, diff.changed_bytes
                    ),
                ),
                GoldenDiffKind::MissingModule => (
                    "GOLDEN_MISSING_MODULE",
                    FindingSeverity::High,
                    format!(
                        "expected golden {} module `{}` is missing from SPI image",
                        diff.stage, diff.module_name
                    ),
                ),
                GoldenDiffKind::MetadataChanged => (
                    "GOLDEN_METADATA_DRIFT",
                    FindingSeverity::Medium,
                    format!(
                        "module `{}` metadata diverged from Golden Manifest",
                        diff.module_name
                    ),
                ),
            };
            push_finding(
                &mut findings,
                code,
                FindingCategory::GoldenDiff,
                severity,
                &diff.module_name,
                msg,
            );
        }
        diff_report
    });

    // 4. Unreferenced Flash Padding Shannon Entropy Audit.
    let padding_entropy = audit_flash_padding(&image.trailing_padding);
    if padding_entropy.suspicious {
        push_finding(
            &mut findings,
            "FLASH_PADDING_HIGH_ENTROPY",
            FindingCategory::FlashEntropy,
            FindingSeverity::High,
            "trailing_padding",
            format!(
                "unreferenced SPI flash padding ({} bytes) has high Shannon entropy \
                 {:.3} bits/byte (> {:.1}), indicating a hidden encrypted or compressed blob",
                padding_entropy.padding_bytes,
                padding_entropy.shannon_entropy,
                padding_entropy.threshold
            ),
        );
    }

    // 5. EPT / IOMMU / SMM Hardware Memory-Domain Isolation Audit.
    let effective_manifest = IsolationManifest {
        smm_locks: SmmLockState {
            smm_d_lck: image.header.smm_d_lck && isolation.smm_locks.smm_d_lck,
            smm_tseg_locked: image.header.smm_tseg_locked && isolation.smm_locks.smm_tseg_locked,
            smm_rwx_present: image.header.smm_rwx_present || isolation.smm_locks.smm_rwx_present,
        },
        regions: isolation.regions.clone(),
    };
    let isolation_report = verify_isolation(&effective_manifest);
    for violation in &isolation_report.violations {
        let (code, severity) = match violation.kind {
            IsolationViolationKind::DomainOverlap => {
                ("ISO_DOMAIN_OVERLAP", FindingSeverity::Critical)
            }
            IsolationViolationKind::DmaExposure => ("ISO_DMA_EXPOSURE", FindingSeverity::High),
            IsolationViolationKind::WxViolation => ("ISO_WX_VIOLATION", FindingSeverity::Critical),
            IsolationViolationKind::SmmUnlocked => ("ISO_SMM_UNLOCKED", FindingSeverity::Critical),
            IsolationViolationKind::SmmTsegUnlocked => {
                ("ISO_SMM_TSEG_UNLOCKED", FindingSeverity::High)
            }
            IsolationViolationKind::SmmRwxPresent => {
                ("ISO_SMM_RWX_PRESENT", FindingSeverity::Critical)
            }
            IsolationViolationKind::InvalidRegion => {
                ("ISO_INVALID_REGION", FindingSeverity::Critical)
            }
        };
        push_finding(
            &mut findings,
            code,
            FindingCategory::MemoryIsolation,
            severity,
            &violation.primary_region,
            violation.description.clone(),
        );
    }

    // 6. Measured-boot PCR measurement vector + optional Event Log replay cross-check.
    let boot_measurements = build_boot_measurements(image, keystore);
    let event_log_desync = claimed_event_log.map(|claimed| {
        let desync = compare_event_logs(&boot_measurements, claimed);
        if !desync.synchronized {
            let pcr_list: Vec<String> = desync
                .diverged_pcrs
                .iter()
                .map(|p| format!("PCR[{p}]"))
                .collect();
            push_finding(
                &mut findings,
                "EVENTLOG_REPLAY_DESYNC",
                FindingCategory::EventLogDesync,
                FindingSeverity::Critical,
                "tcg_event_log",
                format!(
                    "claimed TCG Event Log failed PCR replay verification ({} mismatch(es); \
                     diverged registers: {})",
                    desync.mismatches.len(),
                    pcr_list.join(", ")
                ),
            );
        }
        desync
    });

    // 7. Optional ACPI DMAR, PCIe ACS / Option-ROM, and Boot Guard hardware policy audit.
    let acpi_pcie = input.acpi_pcie.map(|manifest| {
        let rep = audit_acpi_pcie_bootguard(manifest);
        for v in &rep.violations {
            let category = match v.kind {
                PlatformHardwareFindingKind::BootGuardPolicyDowngrade
                | PlatformHardwareFindingKind::BootGuardNvRollback => FindingCategory::BootGuard,
                _ => FindingCategory::AcpiPcie,
            };
            let severity = if v.kind.is_critical() {
                FindingSeverity::Critical
            } else {
                FindingSeverity::High
            };
            push_finding(
                &mut findings,
                &v.code,
                category,
                severity,
                &v.subject,
                v.description.clone(),
            );
        }
        rep
    });

    // 8. Optional Confidential Computing (SEV-SNP / Intel TDX) attestation verification.
    let confidential_vm = input.cvm_check.map(|cvm| {
        let rep = verify_cvm_report(
            cvm.report,
            cvm.min_tcb,
            cvm.expected_nonce,
            cvm.trusted_vcek_pub,
        );
        for v in &rep.violations {
            let severity = if v.kind.is_critical() {
                FindingSeverity::Critical
            } else {
                FindingSeverity::High
            };
            push_finding(
                &mut findings,
                &v.code,
                FindingCategory::ConfidentialVm,
                severity,
                &rep.chip_id_hex,
                v.description.clone(),
            );
        }
        rep
    });

    // 9. Optional simulated MitM spoofed AIK hardware-identity finding.
    if input.simulate_fake_aik {
        push_finding(
            &mut findings,
            "HARDWARE_AIK_SPOOF_DETECTED",
            FindingCategory::HardwareIdentity,
            FindingSeverity::Critical,
            "tpm2_aik",
            "software MitM spoofed AIK rejected by hardware PQ MakeCredential/ActivateCredential \
             endorsement verification"
                .to_owned(),
        );
    }

    // 10. Byte-level forensic hex-dump diffs & canonical signed Firmware SBOM.
    let hex_diffs = golden
        .map(|manifest| build_module_hex_diffs(image, manifest, 8))
        .unwrap_or_default();

    let sbom = match input.sbom_signer {
        Some(key) => Some(generate_signed_firmware_sbom(
            image,
            &secure_boot,
            DEFAULT_SBOM_AUTHOR,
            key,
        )),
        None if input.generate_sbom => Some(generate_firmware_sbom(
            image,
            &secure_boot,
            DEFAULT_SBOM_AUTHOR,
        )),
        None => None,
    };

    // 11. Compute bounded Hardware Assurance Score (0..=100) and overall verdict.
    let total_deduction: u8 = findings
        .iter()
        .fold(0u8, |acc, f| acc.saturating_add(f.score_deduction));
    let assurance_score = 100u8.saturating_sub(total_deduction);
    let has_critical = findings
        .iter()
        .any(|f| f.severity == FindingSeverity::Critical);
    let has_non_info = findings.iter().any(|f| f.severity != FindingSeverity::Info);

    let verdict = if assurance_score == 100 && !has_non_info {
        AssuranceVerdict::Assured
    } else if has_critical || assurance_score < 70 {
        AssuranceVerdict::Compromised
    } else {
        AssuranceVerdict::Degraded
    };

    FirmwareAuditReport {
        platform_id: image.header.platform_id.clone(),
        image_size_bytes: raw_image.len(),
        header_crc32: image.header.header_crc32,
        image_blake3_hex: hex::encode(blake3_digest(raw_image)),
        image_sha3_256_hex: hex::encode(sha3_256_digest(raw_image)),
        assurance_score,
        verdict,
        findings,
        secure_boot,
        isolation: isolation_report,
        padding_entropy,
        golden_diff,
        event_log_desync,
        acpi_pcie,
        confidential_vm,
        sbom,
        hex_diffs,
        boot_measurements,
    }
}

fn push_finding(
    findings: &mut Vec<AuditFinding>,
    code: &str,
    category: FindingCategory,
    severity: FindingSeverity,
    subject: &str,
    message: String,
) {
    findings.push(AuditFinding {
        code: code.to_owned(),
        category,
        severity,
        subject: subject.to_owned(),
        message,
        score_deduction: severity.default_deduction(),
    });
}

fn compute_byte_bit_diff(
    expected: &[u8],
    actual: &[u8],
) -> (Option<usize>, usize, usize, Option<u8>, Option<u8>) {
    let common_len = expected.len().min(actual.len());
    let mut first_diff = None;
    let mut changed_bytes = 0usize;
    let mut changed_bits = 0usize;

    for (idx, (&exp_b, &act_b)) in expected.iter().zip(actual.iter()).enumerate() {
        let diff = exp_b ^ act_b;
        if diff != 0 {
            if first_diff.is_none() {
                first_diff = Some(idx);
            }
            changed_bytes += 1;
            changed_bits += diff.count_ones() as usize;
        }
    }

    if expected.len() != actual.len() {
        let tail_diff = expected.len().abs_diff(actual.len());
        if first_diff.is_none() {
            first_diff = Some(common_len);
        }
        changed_bytes = changed_bytes.saturating_add(tail_diff);
        changed_bits = changed_bits.saturating_add(tail_diff.saturating_mul(8));
    }

    let exp_byte = first_diff.and_then(|off| expected.get(off).copied());
    let act_byte = first_diff.and_then(|off| actual.get(off).copied());
    (first_diff, changed_bytes, changed_bits, exp_byte, act_byte)
}

fn simulate_sha256_pcr_bank(measurements: &[BootMeasurement]) -> [[u8; 32]; 24] {
    let mut bank = [[0u8; 32]; 24];
    for entry in measurements {
        let idx = entry.pcr_index as usize;
        if idx < 24 {
            let mut hasher = Sha256::new();
            hasher.update(bank[idx]);
            hasher.update(entry.sha256);
            bank[idx] = hasher.finalize().into();
        }
    }
    bank
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::shannon_entropy_bits_per_byte;

    #[test]
    fn shannon_entropy_matches_exact_analytical_distributions() {
        // Uniform single-symbol distribution -> 0.0 bits/byte.
        assert_eq!(shannon_entropy_bits_per_byte(&[0xFF; 64]), 0.0);

        // Exact 50/50 two-symbol distribution -> 1.0 bits/byte.
        let mut two_sym = [0u8; 128];
        for (idx, slot) in two_sym.iter_mut().enumerate() {
            *slot = (idx & 1) as u8;
        }
        assert!((shannon_entropy_bits_per_byte(&two_sym) - 1.0).abs() < 1e-12);

        // Exact uniform distribution over all 256 byte values -> 8.0 bits/byte.
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        assert!((shannon_entropy_bits_per_byte(&all_bytes) - 8.0).abs() < 1e-12);
    }
}
