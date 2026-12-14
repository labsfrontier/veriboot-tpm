//! Locked `snake_case` JSON wire schema (v1 + v2.0 backwards-compatible) shared across
//! `veriboot-core` (Rust), `veriboot-ctl` (Go), and the VeriBoot-TPM Web Console.

use std::fmt;

use firmware_audit::{
    AcpiDmarUnit, AssuranceVerdict, AuditFinding, BootGuardPolicy, BootGuardProfile,
    CvmArchitecture, CvmViolation, FirmwareSbom, GoldenDiffReport, HexDiffHunk,
    IsolationAuditReport, PaddingEntropyReport, PcieDeviceDescriptor, PlatformHardwareViolation,
    SecureBootReport,
};
use serde::{Deserialize, Serialize};

use crate::error::{CoreResult, VeribootError};
use crate::policy::{PolicyEvaluation, ZeroTrustPolicyProfile};

/// Canonical service identifier reported in `/api/v1/health` and `/health`.
pub const SERVICE_NAME: &str = "veriboot-core";

/// Crate semantic version reported in `/api/v1/health` and `/health` (`"2.0.0"`).
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Author attribution embedded across API health, SBOMs, CLI reports, and compliance dossiers.
pub const AUTHOR_ATTRIBUTION: &str = "LIMITLESS (Barbu Mario-Mihael)";

/// Default deterministic PRNG seed for reproducible hardware-assurance scenarios and fleet demos.
pub const DEFAULT_SEED: u64 = 2026;

/// Default v2.0 multi-zone classified fleet size (`16` nodes; `8` supported for v1 compat).
pub const DEFAULT_FLEET_SIZE: usize = 16;

/// Maximum permitted raw SPI-flash upload size for `POST /api/v1/audit/custom-spi` (`256 KiB`).
pub const MAX_CUSTOM_SPI_BYTES: usize = 256 * 1024;

/// Canonical Post-Quantum hybrid Endorsement Key algorithm suite label.
pub const PQ_EK_ALGORITHM: &str = "ML-KEM-1024+X25519+ChaCha20Poly1305";

/// Label bound into the `TPM2_PolicyPCR` ChaCha20-Poly1305 AEAD AAD for the mission key.
pub const MISSION_KEY_SEAL_LABEL: &str = "veriboot-classified-mission-key-v1";

/// Label bound into the compound `TPM2_PolicyPCR + PolicyNV` AEAD AAD.
pub const NV_MISSION_KEY_SEAL_LABEL: &str = "veriboot-policypcr-policynv-key-v2";

/// Final zero-trust remote-attestation admission decision for a host or scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdmissionDecision {
    /// Host satisfied every required Zero-Trust policy gate.
    Admitted,
    /// Host failed one or more required cryptographic or isolation gates and is quarantined.
    Quarantined,
}

impl AdmissionDecision {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` admission label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "ADMITTED",
            Self::Quarantined => "QUARANTINED",
        }
    }
}

impl fmt::Display for AdmissionDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Response returned by `GET /api/v1/health` and `GET /health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Health status string (`"ok"`).
    pub status: String,
    /// Service name (`"veriboot-core"`).
    pub service: String,
    /// Semantic version string (`"2.0.0"`).
    pub version: String,
    /// Author attribution (`"LIMITLESS (Barbu Mario-Mihael)"`).
    pub author: String,
    /// Emulated TPM 2.0 firmware version formatted as `0x...`.
    pub tpm_firmware_version: String,
    /// 24-bit TPM 2.0 measured-boot PCR selection bitmap (`919` for `PCR[0,1,2,4,7,8,9]`).
    pub pcr_selection_mask: u32,
    /// Ordered list of PCR indices attested by default (`[0, 1, 2, 4, 7, 8, 9]`).
    pub pcr_selection_indices: Vec<u32>,
    /// Number of built-in firmware-audit attestation scenarios (`12`, v1 key preserved).
    pub scenarios_available: usize,
    /// Number of built-in firmware-audit attestation scenarios (`12`, v2 key).
    pub scenario_count: usize,
    /// Default number of nodes in the classified bare-metal fleet topology (`16`).
    pub fleet_nodes_configured: usize,
    /// Supported Zero-Trust admission policy profiles.
    pub policy_profiles: Vec<ZeroTrustPolicyProfile>,
    /// Post-Quantum hybrid Endorsement Key algorithm suite.
    pub pq_ek_algorithm: String,
    /// Current number of sealed verdicts in the BLAKE3/Ed25519 transparency ledger.
    pub ledger_tree_size: usize,
    /// Current RFC 6962 BLAKE3 Merkle root digest (64-char hex).
    pub ledger_root_hash: String,
    /// Ed25519 verifying key of the transparency ledger signer (64-char hex).
    pub ledger_signer_public_key: String,
    /// Monotonic server uptime in whole seconds.
    pub uptime_secs: u64,
}

/// Metadata entry describing one built-in hardware-assurance scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioDescriptor {
    /// Canonical scenario slug (e.g. `"healthy-measured-boot"`).
    pub id: String,
    /// Concise scenario title.
    pub title: String,
    /// Defensive assurance summary.
    pub description: String,
    /// Expected admission decision under `CLASSIFIED_TOP_SECRET`.
    pub expected_decision: AdmissionDecision,
    /// Expected baseline Hardware Assurance Score (`0..=100`).
    pub expected_score: u8,
    /// Concise threat vector classification.
    pub threat_vector: String,
}

/// Response returned by `GET /api/v1/scenarios`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenariosListResponse {
    /// Total number of scenarios returned (`12`).
    pub count: usize,
    /// Ordered scenario descriptors.
    pub scenarios: Vec<ScenarioDescriptor>,
}

/// Request payload for `POST /api/v1/attest/scenario`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestScenarioRequest {
    /// Built-in scenario slug (`healthy-measured-boot`, `evil-maid-spi-patch`, etc.).
    pub scenario_id: String,
    /// Optional deterministic seed (defaults to `2026`).
    #[serde(default)]
    pub seed: Option<u64>,
    /// Optional 32-byte verifier challenge nonce encoded as 64 hexadecimal characters.
    #[serde(default)]
    pub nonce_hex: Option<String>,
    /// When `true`, forces a stale nonce into the TPM quote to verify anti-replay rejection.
    #[serde(default)]
    pub simulate_nonce_replay: bool,
    /// Optional Zero-Trust policy profile name (defaults to `"CLASSIFIED_TOP_SECRET"`).
    #[serde(default)]
    pub policy_profile: Option<String>,
}

/// Request payload for `POST /api/v1/fleet/attest` and `POST /api/v1/attest/fleet`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestFleetRequest {
    /// Optional deterministic seed (defaults to `2026`).
    #[serde(default)]
    pub seed: Option<u64>,
    /// Optional Zero-Trust policy profile name (defaults to `"CLASSIFIED_TOP_SECRET"`).
    #[serde(default)]
    pub policy_profile: Option<String>,
    /// Optional fleet size (`16` default for v2 multi-zone; `8` supported for v1 compat).
    #[serde(default)]
    pub fleet_size: Option<usize>,
}

/// Request payload for `POST /api/v1/remediate/fleet`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediateFleetRequest {
    /// Optional deterministic seed (defaults to `2026`).
    #[serde(default)]
    pub seed: Option<u64>,
    /// Optional Zero-Trust policy profile name (defaults to `"CLASSIFIED_TOP_SECRET"`).
    #[serde(default)]
    pub policy_profile: Option<String>,
    /// Optional fleet size (`16` default; `8` supported).
    #[serde(default)]
    pub fleet_size: Option<usize>,
}

/// Request payload for `POST /api/v1/remediate/node`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediateNodeRequest {
    /// Optional node identifier (defaults to `"standalone-host"`).
    #[serde(default)]
    pub node_id: Option<String>,
    /// Initial scenario slug to audit and remediate.
    pub scenario_id: String,
    /// Optional deterministic seed (defaults to `2026`).
    #[serde(default)]
    pub seed: Option<u64>,
    /// Optional Zero-Trust policy profile name (defaults to `"CLASSIFIED_TOP_SECRET"`).
    #[serde(default)]
    pub policy_profile: Option<String>,
}

/// Request payload for `POST /api/v1/audit/custom-spi`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSpiAuditRequest {
    /// Raw hexadecimal-encoded SPI-flash firmware volume bytes (max 256 KiB).
    pub spi_image_hex: String,
    /// Optional Zero-Trust policy profile name (defaults to `"CLASSIFIED_TOP_SECRET"`).
    #[serde(default)]
    pub policy_profile: Option<String>,
    /// Optional expected monotonic hardware NV epoch (defaults to `5`).
    #[serde(default)]
    pub expected_nv_epoch: Option<u64>,
    /// Optional deterministic seed used for the golden SPI reference (defaults to `2026`).
    #[serde(default)]
    pub seed: Option<u64>,
}

/// TPM 2.0 `TPMS_ATTEST` quote generation and stateless verification telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmQuoteSummary {
    /// `true` iff strict Ed25519 signature, magic, type, selection, and verifier nonce matched.
    pub verified: bool,
    /// Machine-readable verification status (`VERIFIED`, `REJECTED_STALE_NONCE`, etc.).
    pub status: String,
    /// Canonical `TPM_GENERATED_VALUE` magic (`"0xff544347"`).
    pub magic_hex: String,
    /// Canonical `TPM_ST_ATTEST_QUOTE` tag (`"0x8018"`).
    pub attest_type_hex: String,
    /// Hardware Endorsement Key (`EK`) public key (64-char hex).
    pub ek_public_key_hex: String,
    /// Hardware Attestation Identity Key (`AIK`) public key (64-char hex).
    pub aik_public_key_hex: String,
    /// Qualified signer identifier binding `AIK` to `EK` (64-char hex).
    pub qualified_signer_id_hex: String,
    /// Verifier-expected 32-byte freshness nonce (64-char hex).
    pub expected_nonce_hex: String,
    /// Actual 32-byte `extra_data` nonce signed inside `TPMS_ATTEST` (64-char hex).
    pub quote_nonce_hex: String,
    /// Whether the caller requested a simulated stale-nonce replay attack.
    pub nonce_replay_simulated: bool,
    /// 24-bit PCR selection bitmap covered by the quote.
    pub pcr_selection_mask: u32,
    /// Ordered PCR indices covered by the quote.
    pub pcr_selection_indices: Vec<u32>,
    /// Live quoted SHA-256 PCR composite digest (64-char hex).
    pub composite_sha256_hex: String,
    /// Live quoted SHA-384 PCR composite digest (96-char hex).
    pub composite_sha384_hex: String,
    /// Golden reference SHA-256 PCR composite digest (64-char hex).
    pub golden_composite_sha256_hex: String,
    /// Golden reference SHA-384 PCR composite digest (96-char hex).
    pub golden_composite_sha384_hex: String,
    /// Monotonic TPM internal clock in milliseconds.
    pub clock_ms: u64,
    /// Persistent TPM power-cycle reset counter.
    pub reset_count: u32,
    /// Hardware TPM firmware revision (`0x...`).
    pub firmware_version_hex: String,
    /// Canonical wire length of the serialized `TpmQuote` (`238` bytes).
    pub quote_wire_bytes: usize,
    /// 64-byte Ed25519 AIK signature over canonical `TPMS_ATTEST` (128-char hex).
    pub signature_hex: String,
    /// Verification error detail when `verified == false`.
    pub error: Option<String>,
}

/// `TPM2_PolicyPCR` mission-key sealing and live unseal gate telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySealSummary {
    /// Human-readable AAD-bound label of the sealed mission key.
    pub label: String,
    /// 24-bit PCR selection bitmap enforced by the `TPM2_PolicyPCR` policy.
    pub pcr_selection_mask: u32,
    /// Golden SHA-256 composite digest under which the mission key was sealed (64-char hex).
    pub sealed_policy_sha256_hex: String,
    /// Live SHA-256 composite digest presented during unseal attempt (64-char hex).
    pub live_composite_sha256_hex: String,
    /// `true` iff `SoftTpm2::unseal_secret` decrypted and authenticated the mission key cleanly.
    pub key_unsealed: bool,
    /// Machine-readable unseal outcome (`"UNSEALED"` or `"DENIED_PCR_MISMATCH"`).
    pub unseal_status: String,
    /// Non-secret BLAKE3 fingerprint of the unsealed key when `key_unsealed == true`, else `None`.
    pub unsealed_key_fingerprint_hex: Option<String>,
    /// Canonical wire byte length of the `SealedBlob`.
    pub sealed_blob_bytes: usize,
}

/// Persistent monotonic NV-Index counter entry exported in [`NvPolicySummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvCounterSnapshotEntry {
    /// 32-bit TPM 2.0 NV-Index handle.
    pub index: u32,
    /// Hex-formatted NV-Index handle (e.g. `"0x01400001"`).
    pub index_hex: String,
    /// Counter label (`"boot-epoch"`, `"min-svn"`, `"policy-epoch"`).
    pub label: String,
    /// Current persistent monotonic counter value.
    pub value: u64,
}

/// Compound `TPM2_PolicyPCR + PolicyNV` monotonic anti-rollback telemetry (v2.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvPolicySummary {
    /// `true` iff `observed_nv_epoch >= expected_nv_epoch`.
    pub nv_anti_rollback_ok: bool,
    /// `true` iff compound `SoftTpm2::unseal_secret_with_nv_policy` succeeded cleanly.
    pub compound_policy_unsealed: bool,
    /// Machine-readable status (`UNSEALED`, `DENIED_NV_ROLLBACK`, `DENIED_PCR_MISMATCH`).
    pub status: String,
    /// Hex-formatted NV-Index handle bound into the compound policy (`"0x01400003"`).
    pub nv_index_hex: String,
    /// Observed value of `NV_IDX_BOOT_EPOCH` (`0x01400001`).
    pub boot_epoch: u64,
    /// Observed value of `NV_IDX_MIN_SVN` (`0x01400002`).
    pub min_svn_counter: u64,
    /// Observed value of `NV_IDX_POLICY_EPOCH` (`0x01400003`).
    pub policy_epoch: u64,
    /// Minimum required monotonic hardware NV epoch.
    pub expected_nv_epoch: u64,
    /// Observed hardware NV epoch audited against `expected_nv_epoch`.
    pub observed_nv_epoch: u64,
    /// Complete sorted snapshot of all persistent NV counters in the TPM.
    pub counters: Vec<NvCounterSnapshotEntry>,
    /// Non-secret BLAKE3 fingerprint of the compound-unsealed secret, if unsealed.
    pub unsealed_key_fingerprint_hex: Option<String>,
    /// Diagnostic error detail when unseal or anti-rollback fails.
    pub error: Option<String>,
}

/// Per-layer TCG DICE hardware identity certificate and golden drift telemetry (v2.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiceLayerSummary {
    /// Zero-based layer index (`0`, `1`, `2`).
    pub layer_index: usize,
    /// Canonical layer name (`L0-SRTM-PEI`, `L1-DXE-OPROM-BOOT`, `L2-KERNEL-INITRAMFS`).
    pub layer_name: String,
    /// Layer Security Version Number (`SVN`).
    pub svn: u32,
    /// Measured SHA-256 layer digest (64-char hex).
    pub fw_digest_sha256_hex: String,
    /// Public SHA-256 fingerprint of this layer's derived `CDI` secret (64-char hex).
    pub cdi_fingerprint_hex: String,
    /// Expected golden `CDI` fingerprint for comparison (64-char hex).
    pub golden_cdi_fingerprint_hex: String,
    /// Issuer Ed25519 public key (`DeviceIdKey` or parent `AliasKey`, 64-char hex).
    pub issuer_pub_hex: String,
    /// Certified subject `AliasKey` Ed25519 public key (64-char hex).
    pub alias_pub_hex: String,
    /// Expected golden `AliasKey` Ed25519 public key (64-char hex).
    pub golden_alias_pub_hex: String,
    /// Strict Ed25519 layer certificate signature (128-char hex).
    pub signature_hex: String,
    /// Whether `fw_digest_sha256` matched the golden baseline.
    pub fw_digest_matches: bool,
    /// Whether `CDI` fingerprint matched the golden baseline.
    pub cdi_matches: bool,
    /// Whether derived `AliasKey` matched the golden baseline.
    pub alias_key_matches: bool,
}

/// Complete TCG DICE layered hardware identity verification & drift report (v2.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiceIdentityReport {
    /// `true` iff every Ed25519 signature and layer digest matched expected golden values.
    pub verified: bool,
    /// Machine-readable status (`VERIFIED`, `IDENTITY_DRIFT_DETECTED`, `INVALID_CHAIN`).
    pub status: String,
    /// Silicon-rooted `DeviceIdKey` Ed25519 public key derived from `UDS` (64-char hex).
    pub device_id_pub_hex: String,
    /// Final leaf `AliasKey_2` Ed25519 public key (64-char hex).
    pub leaf_alias_pub_hex: String,
    /// Final leaf `CDI_2` public SHA-256 fingerprint (64-char hex).
    pub leaf_cdi_fingerprint_hex: String,
    /// Number of chained DICE layers inspected (`3`).
    pub layers_verified: usize,
    /// Names of layers whose `CDI` or `AliasKey` drifted from golden (empty iff `verified`).
    pub drifted_layers: Vec<String>,
    /// Ordered per-layer DICE certificate and golden comparison details (`L0..L2`).
    pub layers: Vec<DiceLayerSummary>,
    /// Verification error detail when `verified == false`.
    pub error: Option<String>,
}

/// Post-Quantum Hybrid `ML-KEM-1024 + X25519` EK/AIK credential activation & session report (v2.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqEkActivationReport {
    /// Cryptographic suite (`"ML-KEM-1024+X25519+ChaCha20Poly1305"`).
    pub algorithm: String,
    /// `true` iff `ActivateCredential` succeeded and matched the verifier challenge secret.
    pub verified: bool,
    /// Machine-readable status (`ACTIVATED` or `REJECTED_FAKE_AIK`).
    pub status: String,
    /// `true` when the scenario simulated a software MitM presenting a spoofed AIK.
    pub fake_aik_simulated: bool,
    /// Public SHA-256 fingerprint of the hardware `ML-KEM-1024 + X25519` EK (64-char hex).
    pub ek_fingerprint_hex: String,
    /// Raw byte length of the NIST FIPS 203 `ML-KEM-1024` encapsulation key (`1568`).
    pub ml_kem_ek_bytes: usize,
    /// Raw byte length of the `ML-KEM-1024` ciphertext (`1568`).
    pub ml_kem_ciphertext_bytes: usize,
    /// Raw byte length of the classical `X25519` public key (`32`).
    pub x25519_pub_bytes: usize,
    /// `SHA-256("TPM2-AIK-NAME" || presented_aik_pub)` bound into AAD & Dual-PRF KDF.
    pub bound_aik_name_hex: String,
    /// `true` iff recovered challenge secret matched the verifier secret in constant time.
    pub challenge_matched: bool,
    /// `true` iff a post-attestation quantum-safe 256-bit session key was provisioned & confirmed.
    pub session_key_provisioned: bool,
    /// Non-secret SHA-256 fingerprint of the provisioned quantum-safe session key.
    pub session_key_fingerprint_hex: Option<String>,
    /// BLAKE3 keyed confirmation tag verifying both parties derived the identical PQ session key.
    pub session_confirmation_tag_hex: Option<String>,
    /// Diagnostic error detail when activation fails.
    pub error: Option<String>,
}

/// Detailed ACPI DMAR, PCIe ACS / Option-ROM, and Hardware Boot Guard audit report (v2.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpiPcieDetails {
    /// `true` iff zero ACPI DMAR, PCIe ACS, hotplug, Option-ROM, or Boot Guard violations exist.
    pub passed: bool,
    /// Number of ACPI DMAR units audited.
    pub dmar_units_checked: usize,
    /// Number of active ACPI DMAR units.
    pub dmar_active_count: usize,
    /// Number of PCIe endpoints audited.
    pub pcie_devices_checked: usize,
    /// Observed Hardware Boot Guard profile (`VERIFIED_AND_MEASURED` / `DISABLED` / etc.).
    pub boot_guard_profile: BootGuardProfile,
    /// Numeric Boot Guard profile code (`0`, `3`, `4`, or `5`).
    pub boot_guard_profile_code: u8,
    /// Whether Hardware Boot Guard OTP fuses are locked.
    pub boot_guard_locked: bool,
    /// Whether `observed_nv_epoch >= min_nv_epoch`.
    pub nv_epoch_ok: bool,
    /// Full Hardware Boot Guard policy state.
    pub boot_guard: BootGuardPolicy,
    /// Audited ACPI DMAR hardware remapping unit table.
    pub dmar_units: Vec<AcpiDmarUnit>,
    /// Audited PCIe device ACS / IOMMU / hotplug / Option-ROM descriptor table.
    pub pcie_devices: Vec<PcieDeviceDescriptor>,
    /// All discovered platform hardware violations (empty iff `passed`).
    pub violations: Vec<PlatformHardwareViolation>,
}

/// Detailed Confidential VM (`AMD SEV-SNP` / `Intel TDX`) attestation report (v2.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CvmDetails {
    /// `true` iff VCEK signature, nonce, SHA-384 launch measurement, TCB, and debug policy passed.
    pub passed: bool,
    /// Attested confidential computing architecture (`SEV_SNP` or `INTEL_TDX`).
    pub architecture: CvmArchitecture,
    /// Silicon chip identifier in hexadecimal.
    pub chip_id_hex: String,
    /// Strict Ed25519 VCEK signature validity.
    pub signature_valid: bool,
    /// Constant-time 64-byte challenge nonce verification status.
    pub nonce_matched: bool,
    /// Constant-time SHA-384 launch measurement match status.
    pub measurement_matched: bool,
    /// Silicon TCB bootloader/TEE/microcode compliance status.
    pub tcb_compliant: bool,
    /// `true` iff guest `DEBUG_ALLOWED` is disabled.
    pub debug_disabled: bool,
    /// Observed guest `DEBUG_ALLOWED` policy bit.
    pub policy_debug_allowed: bool,
    /// Observed guest `MIGRATE_MA` policy bit.
    pub policy_migrate_ma: bool,
    /// Observed guest `SMT_ALLOWED` policy bit.
    pub policy_smt_allowed: bool,
    /// Observed silicon bootloader TCB SVN.
    pub tcb_bootloader_svn: u16,
    /// Observed silicon TEE TCB SVN.
    pub tcb_tee_svn: u16,
    /// Observed CPU microcode patch TCB SVN.
    pub tcb_microcode_svn: u16,
    /// Observed SHA-384 launch measurement (96-char hex).
    pub launch_measurement_hex: String,
    /// Expected golden SHA-384 launch measurement (96-char hex).
    pub expected_measurement_hex: String,
    /// Attested 64-byte verifier challenge nonce (128-char hex).
    pub report_data_nonce_hex: String,
    /// Silicon VCEK Ed25519 verifying key (64-char hex).
    pub vcek_pub_key_hex: String,
    /// All Confidential VM attestation violations (empty iff `passed`).
    pub violations: Vec<CvmViolation>,
}

/// Concise summary of the signed canonical hardware/firmware SBOM (`veriboot-sbom-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomSummary {
    /// Schema version (`"veriboot-sbom-v2"`).
    pub schema: String,
    /// Issuer / author attribution (`"LIMITLESS (Barbu Mario-Mihael)"`).
    pub author: String,
    /// Platform board identifier.
    pub platform_id: String,
    /// Total number of firmware components cataloged.
    pub component_count: usize,
    /// Number of components with `VERIFIED` Secure Boot verdict.
    pub verified_components: usize,
    /// Number of components failing Secure Boot checks.
    pub failed_components: usize,
    /// SHA-256 hex digest of the full SPI-flash binary image.
    pub image_sha256_hex: String,
    /// BLAKE3-256 hex digest of the full SPI-flash binary image.
    pub image_blake3_hex: String,
    /// Key ID of the endorsed `db` key that signed this SBOM.
    pub signer_key_id: String,
    /// `true` iff strict Ed25519 SBOM verification passed against the endorsed `db` key.
    pub signature_verified: bool,
}

/// Response returned by `GET /api/v1/sbom/{scenario_id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SbomEndpointResponse {
    /// Scenario slug whose SBOM was exported.
    pub scenario_id: String,
    /// Deterministic seed used to synthesize the scenario fixture.
    pub seed: u64,
    /// Full signed canonical hardware/firmware SBOM (`veriboot-sbom-v2`).
    pub sbom: FirmwareSbom,
    /// Strict Ed25519 verification result of `sbom` against the endorsed `db` key.
    pub signature_verified: bool,
    /// Side-by-side forensic hex-dump diff hunks against the golden SPI baseline.
    pub hex_diffs: Vec<HexDiffHunk>,
    /// Author attribution (`"LIMITLESS (Barbu Mario-Mihael)"`).
    pub author: String,
}

/// Response returned by `POST /api/v1/audit/custom-spi`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomSpiAuditResponse {
    /// Firmware assurance verdict (`ASSURED`, `DEGRADED`, or `COMPROMISED`).
    pub verdict: AssuranceVerdict,
    /// Resulting Zero-Trust admission decision (`ADMITTED` or `QUARANTINED`).
    pub decision: AdmissionDecision,
    /// Overall Hardware Assurance Score (`0..=100`).
    pub assurance_score: u8,
    /// Total submitted SPI-flash bytes inspected.
    pub bytes_inspected: usize,
    /// Byte length of the golden reference SPI-flash image.
    pub golden_bytes: usize,
    /// Whether the submitted bytes parsed cleanly as an `FVH1` firmware volume.
    pub valid_fvh1_header: bool,
    /// Number of forensic hex-dump diff hunks detected against golden.
    pub diff_hunk_count: usize,
    /// Total differing bytes against the golden SPI image.
    pub total_changed_bytes: usize,
    /// Total Hamming bit-flips against the golden SPI image.
    pub total_changed_bits: usize,
    /// Maximum Shannon entropy (`0.0..=8.0` bits/byte) across flash padding or raw payload.
    pub max_padding_entropy: f64,
    /// Structured defensive audit findings.
    pub findings: Vec<AuditFinding>,
    /// Side-by-side byte-level forensic hex-dump diff hunks.
    pub hex_diffs: Vec<HexDiffHunk>,
    /// Zero-Trust policy profile applied to the audit.
    pub policy_profile: ZeroTrustPolicyProfile,
    /// Author attribution (`"LIMITLESS (Barbu Mario-Mihael)"`).
    pub author: String,
}

/// TCG binary `TCG_PCR_EVENT2` replay verification outcome against the hardware TPM quote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventLogReplaySummary {
    /// `true` iff the submitted binary TCG event log replayed identically to the signed quote.
    pub verified: bool,
    /// Replay status (`MATCHED`, `SPOOF_DESYNC_DETECTED`, or `BLOCKED_INVALID_QUOTE`).
    pub status: String,
    /// Total number of `TCG_PCR_EVENT2` records replayed.
    pub events_replayed: usize,
    /// Constant-time match status for the SHA-256 PCR bank.
    pub sha256_matched: bool,
    /// Constant-time match status for the SHA-384 PCR bank.
    pub sha384_matched: bool,
    /// `true` if a forged OS-claimed event log was supplied by the scenario.
    pub spoofed_log_supplied: bool,
    /// Exact PCR indices where replayed event log values diverged from hardware PCRs.
    pub mismatched_pcrs: Vec<u32>,
    /// Replayed SHA-256 composite digest (64-char hex).
    pub replayed_composite_sha256_hex: String,
    /// Hardware-signed quote SHA-256 composite digest (64-char hex).
    pub quote_composite_sha256_hex: String,
    /// Concise forensic explanation of the replay verdict.
    pub detail: String,
}

/// Per-PCR golden-vs-live dual-bank comparison row for measured-boot PCRs (`[0,1,2,4,7,8,9]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcrComparisonEntry {
    /// TPM 2.0 PCR register index (`0..24`).
    pub pcr_index: u32,
    /// TCG PC Client role description for this PCR register.
    pub role: String,
    /// Golden reference SHA-256 register value (64-char hex).
    pub golden_sha256_hex: String,
    /// Live target boot SHA-256 register value (64-char hex).
    pub live_sha256_hex: String,
    /// Golden reference SHA-384 register value (96-char hex).
    pub golden_sha384_hex: String,
    /// Live target boot SHA-384 register value (96-char hex).
    pub live_sha384_hex: String,
    /// Constant-time SHA-256 equality check.
    pub sha256_matches: bool,
    /// Constant-time SHA-384 equality check.
    pub sha384_matches: bool,
    /// `true` iff both SHA-256 and SHA-384 banks match the golden reference.
    pub matches_golden: bool,
}

/// Summary metadata of the audited `FVH1` SPI-flash firmware image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareImageMeta {
    /// Target platform identifier from the decoded `FVH1` header.
    pub platform_id: String,
    /// Encoded SPI-flash image byte length.
    pub image_size_bytes: usize,
    /// IEEE CRC-32 header checksum formatted as `0x...`.
    pub header_crc32_hex: String,
    /// BLAKE3-256 digest of the complete SPI-flash binary image (64-char hex).
    pub image_blake3_hex: String,
    /// SHA3-256 digest of the complete SPI-flash binary image (64-char hex).
    pub image_sha3_256_hex: String,
}

/// Ed25519 Signed Tree Head (STH) committing to the RFC 6962 BLAKE3 transparency ledger root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTreeHead {
    /// Number of sealed attestation leaves covered by this STH.
    pub tree_size: usize,
    /// RFC 6962 BLAKE3 Merkle root hash (64-char hex).
    pub root_hash: String,
    /// UTC epoch timestamp in milliseconds bound into the Ed25519 signature transcript.
    pub timestamp_ms: i64,
    /// RFC 3339 UTC timestamp string corresponding to `timestamp_ms`.
    pub timestamp: String,
    /// Ed25519 verifying key of the transparency ledger (64-char hex).
    pub signer_public_key_hex: String,
    /// Strict Ed25519 signature over `STH_DOMAIN || tree_size || root_hash || timestamp_ms`.
    pub signature_hex: String,
}

/// RFC 6962 Merkle inclusion proof authenticating one leaf against a tree root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
    /// Zero-based leaf index in the transparency log.
    pub leaf_index: usize,
    /// Tree size against which `audit_path` was generated.
    pub tree_size: usize,
    /// Domain-separated leaf hash `BLAKE3(0x00 || canonical_payload)` (64-char hex).
    pub leaf_hash: String,
    /// Sibling hashes ordered from leaf to root (each 64-char hex).
    pub audit_path: Vec<String>,
}

/// RFC 6962 Merkle consistency proof proving append-only history between two tree sizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleConsistencyProof {
    /// Earlier tree size (`first_size <= second_size`).
    pub first_size: usize,
    /// Later tree size.
    pub second_size: usize,
    /// Merkle root at `first_size` (64-char hex).
    pub first_root: String,
    /// Merkle root at `second_size` (64-char hex).
    pub second_root: String,
    /// RFC 6962 consistency proof node hashes (each 64-char hex).
    pub proof_hashes: Vec<String>,
}

/// Receipt returned whenever an attestation verdict is sealed into the transparency ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerSealReceipt {
    /// Zero-based leaf index assigned to this attestation verdict.
    pub leaf_index: usize,
    /// Domain-separated leaf hash (64-char hex).
    pub leaf_hash: String,
    /// Ledger tree size immediately after sealing this verdict.
    pub tree_size: usize,
    /// New RFC 6962 BLAKE3 Merkle root hash (64-char hex).
    pub root_hash: String,
    /// RFC 6962 inclusion proof for `leaf_index` under `root_hash`.
    pub inclusion_proof: MerkleInclusionProof,
    /// Ed25519 Signed Tree Head committing to `root_hash`.
    pub sth: SignedTreeHead,
}

/// Concise summary of one sealed entry stored in the BLAKE3/Ed25519 transparency ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntrySummary {
    /// Zero-based leaf index in the transparency ledger.
    pub leaf_index: usize,
    /// Domain-separated leaf hash (64-char hex).
    pub leaf_hash: String,
    /// RFC 3339 UTC timestamp when the verdict was sealed.
    pub timestamp: String,
    /// Record kind (`"SCENARIO_ATTESTATION"`, `"FLEET_NODE_ATTESTATION"`, `"REMEDIATION_ATTEST"`).
    pub record_type: String,
    /// Attested host/node identifier.
    pub node_id: String,
    /// Datacenter or air-gapped enclave zone.
    pub zone: String,
    /// Executed scenario slug.
    pub scenario_id: String,
    /// Sealed admission verdict (`ADMITTED` or `QUARANTINED`).
    pub decision: AdmissionDecision,
    /// Sealed overall Hardware Assurance Score (`0..=100`).
    pub assurance_score: u8,
    /// Quoted SHA-256 PCR composite digest bound into the ledger leaf (64-char hex).
    pub quote_composite_sha256_hex: String,
}

/// Full verification report returned by `GET /api/v1/ledger/verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerVerificationReport {
    /// `true` iff signature, Merkle root, every inclusion proof, and all consistency proofs pass.
    pub valid: bool,
    /// Current number of leaves in the ledger.
    pub tree_size: usize,
    /// Current RFC 6962 BLAKE3 Merkle root hash (64-char hex).
    pub root_hash: String,
    /// Ed25519 verifying key of the transparency ledger (64-char hex).
    pub signer_public_key_hex: String,
    /// Ed25519 signature of the latest Signed Tree Head (128-char hex).
    pub signature_hex: String,
    /// `true` iff strict Ed25519 STH signature verification passed on all checkpoints.
    pub signature_valid: bool,
    /// `true` iff recomputed BLAKE3 Merkle root matches the signed STH root in constant time.
    pub merkle_root_valid: bool,
    /// `true` iff RFC 6962 inclusion proofs verified cleanly for all `tree_size` leaves.
    pub all_inclusion_proofs_valid: bool,
    /// `true` iff RFC 6962 append-only consistency proofs verified across all STH checkpoints.
    pub consistency_valid: bool,
    /// Total number of leaf records verified.
    pub verified_entries: usize,
    /// Total number of historical STH checkpoints checked for append-only consistency.
    pub sth_checkpoints_verified: usize,
    /// Most recent sealed ledger records (newest last, capped at 32 for compact wire payloads).
    pub latest_entries: Vec<LedgerEntrySummary>,
    /// RFC 3339 UTC timestamp of the verification pass.
    pub timestamp: String,
    /// Diagnostic error detail when `valid == false`.
    pub error: Option<String>,
}

/// Complete unified Silicon-to-Cloud attestation report (v1 + v2.0 backwards-compatible).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioAttestationReport {
    /// Unique monotonic attestation identifier (e.g. `"att-000001"`).
    pub attestation_id: String,
    /// RFC 3339 UTC timestamp when attestation completed.
    pub timestamp: String,
    /// Logical host or bare-metal node identifier.
    pub node_id: String,
    /// Datacenter or enclave security zone.
    pub zone: String,
    /// Executed scenario slug.
    pub scenario_id: String,
    /// Human-readable scenario title.
    pub scenario_title: String,
    /// Defensive assurance scenario summary.
    pub scenario_description: String,
    /// Deterministic PRNG seed used to synthesize the platform fixture.
    pub seed: u64,
    /// Final zero-trust admission decision (`ADMITTED` or `QUARANTINED`).
    pub decision: AdmissionDecision,
    /// Overall Hardware Assurance Score (`0..=100`, including TPM quote anti-replay gate).
    pub assurance_score: u8,
    /// Raw firmware-audit assurance score (`0..=100`).
    pub firmware_assurance_score: u8,
    /// Firmware-audit aggregate verdict (`ASSURED`, `DEGRADED`, `COMPROMISED`).
    pub firmware_verdict: AssuranceVerdict,
    /// Explicit cryptographic/policy reasons causing `QUARANTINED` (empty iff `ADMITTED`).
    pub denial_reasons: Vec<String>,
    /// Active Zero-Trust policy profile applied (v2.0).
    pub policy_profile: ZeroTrustPolicyProfile,
    /// Rule-by-rule declarative Zero-Trust policy evaluation trace (v2.0).
    pub policy_evaluation: PolicyEvaluation,
    /// Hardware-signed TPM 2.0 `TPMS_ATTEST` quote verification summary.
    pub tpm_quote: TpmQuoteSummary,
    /// `TPM2_PolicyPCR` mission-key unseal gate telemetry.
    pub policy_seal: PolicySealSummary,
    /// Persistent monotonic NV counters & compound `PolicyPCR + PolicyNV` telemetry (v2.0).
    pub nv_policy: NvPolicySummary,
    /// TCG DICE layered hardware identity (`UDS -> CDI_0..2 -> AliasKey`) report (v2.0).
    pub dice_report: DiceIdentityReport,
    /// Post-Quantum Hybrid `ML-KEM-1024 + X25519` EK/AIK activation & session report (v2.0).
    pub pq_ek_activation: PqEkActivationReport,
    /// TCG binary Event Log replay verification telemetry.
    pub event_log_replay: EventLogReplaySummary,
    /// Complete golden-vs-live comparison rows for measured-boot PCRs (`[0,1,2,4,7,8,9]`).
    pub pcr_comparison: Vec<PcrComparisonEntry>,
    /// Sorted list of PCR indices that diverged from the golden reference.
    pub diverged_pcrs: Vec<u32>,
    /// UEFI Secure Boot `PK/KEK/db/dbx` and anti-rollback verification report.
    pub secure_boot: SecureBootReport,
    /// Micro-Hypervisor Stage-2 EPT, IOMMU DMA, `W^X`, and SMM lock-bit isolation report.
    pub isolation: IsolationAuditReport,
    /// ACPI DMAR, PCIe ACS / Option-ROM, and Hardware Boot Guard audit details (v2.0).
    pub acpi_pcie_report: AcpiPcieDetails,
    /// Confidential VM (`SEV-SNP` / `Intel TDX`) attestation details (v2.0).
    pub cvm_report: CvmDetails,
    /// Signed canonical hardware/firmware SBOM verification summary (v2.0).
    pub sbom_summary: SbomSummary,
    /// Side-by-side byte-level forensic hex-dump diff hunks against golden SPI image (v2.0).
    pub hex_diffs: Vec<HexDiffHunk>,
    /// Unreferenced SPI-flash padding Shannon entropy report.
    pub padding_entropy: PaddingEntropyReport,
    /// Byte-accurate Golden Manifest diff report.
    pub golden_diff: Option<GoldenDiffReport>,
    /// Structured forensic findings emitted by `firmware-audit`.
    pub findings: Vec<AuditFinding>,
    /// Metadata and digests of the audited `FVH1` SPI-flash firmware image.
    pub image_meta: FirmwareImageMeta,
    /// Cryptographic BLAKE3/Ed25519 transparency ledger seal receipt for this verdict.
    pub ledger_receipt: LedgerSealReceipt,
}

/// Per-zone fleet assurance summary inside [`FleetAttestationReport`] and remediation reports.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZoneRollup {
    /// Datacenter / enclave zone name (`DC-EAST`, `DC-WEST`, `AIRGAP-EU`, `SAT-OT-EDGE`).
    pub zone: String,
    /// Total bare-metal nodes in this zone.
    pub total: usize,
    /// Nodes admitted in this zone.
    pub admitted: usize,
    /// Nodes quarantined in this zone.
    pub quarantined: usize,
    /// Arithmetic mean Hardware Assurance Score for this zone.
    pub avg_score: f64,
}

/// One node entry inside a multi-zone classified bare-metal fleet attestation report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetNodeAttestation {
    /// Bare-metal host identifier (`enclave-01` .. `enclave-16`).
    pub node_id: String,
    /// Security zone (`DC-EAST`, `DC-WEST`, `AIRGAP-EU`, `SAT-OT-EDGE`, etc.).
    pub zone: String,
    /// Firmware/boot scenario evaluated on this node.
    pub scenario_id: String,
    /// Final zero-trust admission decision (`ADMITTED` or `QUARANTINED`).
    pub decision: AdmissionDecision,
    /// Overall Hardware Assurance Score (`0..=100`).
    pub assurance_score: u8,
    /// Zero-Trust policy profile evaluated on this node (v2.0).
    pub policy_profile: ZeroTrustPolicyProfile,
    /// Whether the Zero-Trust policy profile evaluation passed (v2.0).
    pub policy_passed: bool,
    /// Whether the hardware-signed TPM 2.0 quote verified cleanly.
    pub quote_verified: bool,
    /// Whether the TCG binary Event Log replay matched the hardware TPM quote.
    pub event_log_verified: bool,
    /// Whether `TPM2_PolicyPCR` unsealed the classified mission key.
    pub key_unsealed: bool,
    /// Machine-readable PolicyPCR unseal status (`UNSEALED` or `DENIED_PCR_MISMATCH`).
    pub unseal_status: String,
    /// Whether UEFI Secure Boot `PK/KEK/db/dbx` and `min_svn` passed.
    pub secure_boot_passed: bool,
    /// Whether Stage-2 EPT / IOMMU / SMM isolation passed with zero violations.
    pub isolation_passed: bool,
    /// Whether TCG DICE `UDS -> CDI_0..2 -> AliasKey` verification passed (v2.0).
    pub dice_verified: bool,
    /// Whether Post-Quantum `ML-KEM-1024 + X25519` EK/AIK credential activation passed (v2.0).
    pub pq_ek_verified: bool,
    /// Whether a post-attestation quantum-safe session key was provisioned (v2.0).
    pub pq_session_provisioned: bool,
    /// Whether Confidential VM (`SEV-SNP` / `Intel TDX`) attestation passed (v2.0).
    pub cvm_verified: bool,
    /// Whether ACPI DMAR, PCIe ACS, Option-ROM, and Boot Guard Profile-5 passed (v2.0).
    pub acpi_pcie_clean: bool,
    /// Whether monotonic hardware NV anti-rollback and compound `PolicyNV` passed (v2.0).
    pub nv_anti_rollback_ok: bool,
    /// Total count of firmware-audit forensic findings on this node.
    pub findings_count: usize,
    /// PCR indices that diverged from the fleet golden reference.
    pub diverged_pcrs: Vec<u32>,
    /// Ordered remediation actions recommended if quarantined (empty iff `ADMITTED`, v2.0).
    pub remediation_plan: Vec<String>,
    /// Complete drill-down attestation report for this node.
    pub attestation: ScenarioAttestationReport,
}

/// Multi-zone classified bare-metal fleet attestation report (`POST /api/v1/fleet/attest`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetAttestationReport {
    /// Unique monotonic fleet attestation run identifier (e.g. `"fleet-000001"`).
    pub fleet_run_id: String,
    /// Deterministic seed used for the fleet run.
    pub seed: u64,
    /// Zero-Trust admission policy profile evaluated across the fleet (v2.0).
    pub policy_profile: ZeroTrustPolicyProfile,
    /// Configured fleet size (`16` default for v2, `8` for v1 compat).
    pub fleet_size: usize,
    /// RFC 3339 UTC timestamp when fleet attestation completed.
    pub generated_at: String,
    /// Total number of bare-metal nodes attested (`16` or `8`).
    pub total_nodes: usize,
    /// Count of nodes admitted (`5` on 16-node fleet, `3` on 8-node fleet).
    pub admitted_count: usize,
    /// Count of nodes quarantined (`11` on 16-node fleet, `5` on 8-node fleet).
    pub quarantined_count: usize,
    /// Arithmetic mean Hardware Assurance Score across all fleet nodes.
    pub fleet_assurance_avg: f64,
    /// Golden reference SHA-256 PCR composite digest shared across the fleet (64-char hex).
    pub golden_composite_sha256_hex: String,
    /// Golden reference SHA-384 PCR composite digest shared across the fleet (96-char hex).
    pub golden_composite_sha384_hex: String,
    /// Per-zone fleet assurance rollups (v2.0).
    pub zones: Vec<ZoneRollup>,
    /// Ordered per-node attestation results (`enclave-01` .. `enclave-16`).
    pub nodes: Vec<FleetNodeAttestation>,
    /// Latest Ed25519 Signed Tree Head sealing all fleet node verdicts.
    pub ledger_sth: SignedTreeHead,
}

/// Single authenticated autonomous remediation step executed on a quarantined host (v2.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationAction {
    /// One-based execution step index.
    pub step: usize,
    /// Machine-readable remediation action code (e.g. `"SPI_GOLDEN_REFLASH"`).
    pub action_code: String,
    /// Hardware or firmware subsystem targeted by this action.
    pub target: String,
    /// Human-readable audit description of the remediation operation performed.
    pub description: String,
    /// `true` iff post-remediation re-attestation confirmed this subsystem is now clean.
    pub verified: bool,
}

/// Closed-loop single-node autonomous remediation & fresh-nonce re-attestation report (v2.0).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeRemediationReport {
    /// Remediated bare-metal node identifier.
    pub node_id: String,
    /// Security zone of the node.
    pub zone: String,
    /// Initial compromised (or healthy) scenario audited in Phase 1.
    pub initial_scenario_id: String,
    /// Active Zero-Trust policy profile enforced across before & after verification.
    pub policy_profile: ZeroTrustPolicyProfile,
    /// `true` if the node was initially quarantined and remediated to `ADMITTED`.
    pub remediated: bool,
    /// Admission decision before remediation.
    pub before_decision: AdmissionDecision,
    /// Admission decision after fresh-nonce re-attestation (`ADMITTED`).
    pub after_decision: AdmissionDecision,
    /// Hardware Assurance Score before remediation.
    pub before_score: u8,
    /// Hardware Assurance Score after remediation (`100`).
    pub after_score: u8,
    /// `true` iff a fresh Post-Quantum `ML-KEM-1024 + X25519` session key was provisioned.
    pub pq_session_provisioned: bool,
    /// Non-secret SHA-256 fingerprint of the newly provisioned PQ session key.
    pub pq_session_fingerprint_hex: Option<String>,
    /// `true` iff TCG DICE chain verified with zero drift after remediation.
    pub dice_verified_after: bool,
    /// `true` iff compound `PolicyPCR + PolicyNV` unsealed cleanly after remediation.
    pub nv_policy_unsealed_after: bool,
    /// Ordered deterministic remediation actions executed during Phase 2.
    pub actions: Vec<RemediationAction>,
    /// Full baseline attestation report captured prior to remediation.
    pub before_attestation: ScenarioAttestationReport,
    /// Full post-remediation fresh-nonce attestation report.
    pub after_attestation: ScenarioAttestationReport,
}

/// Closed-loop multi-zone fleet autonomous remediation report (`POST /api/v1/remediate/fleet`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetRemediationReport {
    /// Unique monotonic remediation run identifier (e.g. `"rem-000001"`).
    pub remediation_run_id: String,
    /// Deterministic seed used for the remediation workflow.
    pub seed: u64,
    /// Active Zero-Trust policy profile enforced.
    pub policy_profile: ZeroTrustPolicyProfile,
    /// Number of nodes in the remediated fleet (`16` or `8`).
    pub fleet_size: usize,
    /// RFC 3339 UTC timestamp when closed-loop remediation completed.
    pub generated_at: String,
    /// Admitted node count before remediation (`5` on 16-node fleet).
    pub before_admitted: usize,
    /// Quarantined node count before remediation (`11` on 16-node fleet).
    pub before_quarantined: usize,
    /// Fleet mean Hardware Assurance Score before remediation.
    pub before_avg_score: f64,
    /// Admitted node count after remediation (`16` on 16-node fleet).
    pub after_admitted: usize,
    /// Quarantined node count after remediation (`0`).
    pub after_quarantined: usize,
    /// Fleet mean Hardware Assurance Score after remediation (`100.0`).
    pub after_avg_score: f64,
    /// Number of previously quarantined nodes remediated (`11` on 16-node fleet).
    pub remediated_nodes: usize,
    /// Count of nodes provisioned with fresh PQ `ML-KEM-1024+X25519` session keys (`16`).
    pub pq_sessions_reprovisioned: usize,
    /// `true` iff every node's TCG DICE identity verified cleanly after remediation.
    pub all_dice_verified: bool,
    /// `true` iff every node's compound `PolicyPCR + PolicyNV` unsealed cleanly after remediation.
    pub all_nv_policy_unsealed: bool,
    /// Zone assurance rollups prior to remediation.
    pub zones_before: Vec<ZoneRollup>,
    /// Zone assurance rollups after remediation (`100.0` across all zones).
    pub zones_after: Vec<ZoneRollup>,
    /// Per-node closed-loop remediation results and ordered action timelines.
    pub node_results: Vec<NodeRemediationReport>,
    /// Full baseline fleet attestation report (Phase 1).
    pub before_fleet: FleetAttestationReport,
    /// Full post-remediation fleet attestation report (Phase 3).
    pub after_fleet: FleetAttestationReport,
    /// Latest Ed25519 Signed Tree Head sealing all before & after verdicts.
    pub ledger_sth: SignedTreeHead,
}

/// Response returned by `POST /api/v1/reset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetResponse {
    /// Always `true` on successful reset.
    pub reset: bool,
    /// Concise status confirmation message.
    pub message: String,
    /// Ledger tree size after reset (`0`).
    pub ledger_tree_size: usize,
    /// Empty-tree RFC 6962 BLAKE3 root hash (64-char hex).
    pub ledger_root_hash: String,
    /// RFC 3339 UTC timestamp of the reset.
    pub timestamp: String,
}

/// JSON event payload emitted over `GET /api/v1/stream` (SSE events: `attest`, `fleet`,
/// `quarantine`, `remediate`, `ledger`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseEventPayload {
    /// Monotonic event sequence number.
    pub seq: u64,
    /// SSE event name (`"attest"`, `"fleet"`, `"quarantine"`, `"remediate"`, or `"ledger"`).
    pub event_type: String,
    /// RFC 3339 UTC timestamp.
    pub timestamp: String,
    /// Optional host/node identifier associated with this event.
    pub node_id: Option<String>,
    /// Optional security zone associated with this event.
    pub zone: Option<String>,
    /// Optional scenario slug associated with this event.
    pub scenario_id: Option<String>,
    /// Optional admission decision (`"ADMITTED"` or `"QUARANTINED"`).
    pub decision: Option<AdmissionDecision>,
    /// Optional Hardware Assurance Score (`0..=100`).
    pub assurance_score: Option<u8>,
    /// Concise human-readable telemetry summary for live operations consoles.
    pub summary: String,
    /// Current transparency ledger tree size.
    pub ledger_tree_size: usize,
    /// Current RFC 6962 BLAKE3 Merkle root hash (64-char hex).
    pub ledger_root_hash: String,
}

/// Decodes a 64-character hexadecimal string into a fixed 32-byte verifier nonce.
///
/// # Errors
///
/// Returns [`VeribootError::InvalidNonceHex`] if `nonce_hex` is not valid hexadecimal or does
/// not decode to exactly 32 bytes.
pub fn parse_nonce_hex(nonce_hex: &str) -> CoreResult<[u8; 32]> {
    let trimmed = nonce_hex.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let raw = hex::decode(stripped)
        .map_err(|err| VeribootError::InvalidNonceHex(format!("malformed hex: {err}")))?;
    let bytes: [u8; 32] = raw.try_into().map_err(|vec: Vec<u8>| {
        VeribootError::InvalidNonceHex(format!(
            "expected exactly 32 bytes (64 hex chars), got {} bytes",
            vec.len()
        ))
    })?;
    Ok(bytes)
}

/// Decodes a bounded hexadecimal SPI-flash payload (`1..=MAX_CUSTOM_SPI_BYTES`).
///
/// # Errors
///
/// Returns [`VeribootError::InvalidSpiHex`] on empty, malformed, or oversized (>256 KiB) hex.
pub fn parse_spi_image_hex(spi_hex: &str) -> CoreResult<Vec<u8>> {
    let compact: String = spi_hex.chars().filter(|c| !c.is_whitespace()).collect();
    let stripped = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);
    if stripped.is_empty() {
        return Err(VeribootError::InvalidSpiHex("spi_image_hex cannot be empty".to_owned()));
    }
    let max_hex_chars = MAX_CUSTOM_SPI_BYTES * 2;
    if stripped.len() > max_hex_chars {
        return Err(VeribootError::InvalidSpiHex(format!(
            "hex length {} exceeds 256 KiB limit ({max_hex_chars} hex chars)",
            stripped.len()
        )));
    }
    let bytes = hex::decode(stripped)
        .map_err(|err| VeribootError::InvalidSpiHex(format!("malformed hex: {err}")))?;
    if bytes.len() > MAX_CUSTOM_SPI_BYTES {
        return Err(VeribootError::InvalidSpiHex(format!(
            "decoded SPI image ({} bytes) exceeds 256 KiB limit",
            bytes.len()
        )));
    }
    Ok(bytes)
}
