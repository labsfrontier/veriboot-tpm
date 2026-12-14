//! Unified Silicon-to-Cloud Measured Boot, TPM 2.0 Quote / TCG DICE / PQ-EK / PolicyNV,
//! Firmware-Audit v2.0, Declarative Zero-Trust Policy, Custom SPI Audit, and 16-Node Multi-Zone
//! Classified Fleet Attestation Engine.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use firmware_audit::{
    audit_full_platform, build_golden_baseline, build_scenario, decode_spi_image,
    forensic_hex_diff, shannon_entropy_bits_per_byte, verify_firmware_sbom, AssuranceVerdict,
    AuditFinding, BootMeasurement, FindingCategory, FindingSeverity, FirmwareAuditReport,
    FirmwareStage, FullPlatformAuditInput, HexDiffHunk, SpiFirmwareImage, ENTROPY_ALERT_THRESHOLD,
    MIN_ENTROPY_AUDIT_BYTES, SCENARIO_BOOTGUARD_DOWNGRADE, SCENARIO_CVM_DEBUG_LEAK,
    SCENARIO_DBX_ROLLBACK, SCENARIO_DICE_IDENTITY_DRIFT, SCENARIO_EVENTLOG_SPOOF,
    SCENARIO_EVIL_MAID, SCENARIO_FAKE_AIK_SPOOF, SCENARIO_HEALTHY, SCENARIO_IDS,
    SCENARIO_PCIE_DMA_ACS_BYPASS, SCENARIO_ROGUE_DXE, SCENARIO_SMM_IOMMU_BREACH,
    SCENARIO_SUPPLY_CHAIN_MULTI,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use tpm2_core::{
    audit_event_log_against_snapshot, combine_stage_digests, compare_dice_chains, compute_aik_name,
    ct_eq_bytes, ct_eq_sha256, ct_eq_sha384, diff_pcr_snapshots, encode_event_log, make_credential,
    pcr_role_description, provision_pq_session_key, replay_and_verify_with_snapshot,
    standard_boot_layers, verify_dice_chain, verify_quote, AikKeyPair, DiceLayerInput,
    DicePublicKey, PcrPolicy, PcrSelection, PcrSnapshot, PolicyPcrNv, SealedBlob, SoftTpm2,
    TcgPcrEvent2, TpmError, ML_KEM_1024_EK_LEN, NV_IDX_BOOT_EPOCH, NV_IDX_MIN_SVN,
    NV_IDX_POLICY_EPOCH, TPM2_GENERATED_VALUE, TPM2_ST_ATTEST_QUOTE, X25519_KEY_LEN,
};
use zeroize::Zeroizing;

use crate::error::{CoreResult, VeribootError};
use crate::ledger::{LedgerVerdictPayload, TransparencyLedger};
use crate::model::{
    parse_nonce_hex, parse_spi_image_hex, AcpiPcieDetails, AdmissionDecision,
    AttestScenarioRequest, CustomSpiAuditRequest, CustomSpiAuditResponse, CvmDetails,
    DiceIdentityReport, DiceLayerSummary, EventLogReplaySummary, FirmwareImageMeta,
    FleetAttestationReport, FleetNodeAttestation, LedgerSealReceipt, NvCounterSnapshotEntry,
    NvPolicySummary, PcrComparisonEntry, PolicySealSummary, PqEkActivationReport,
    SbomEndpointResponse, SbomSummary, ScenarioAttestationReport, ScenarioDescriptor,
    ScenariosListResponse, TpmQuoteSummary, ZoneRollup, AUTHOR_ATTRIBUTION, DEFAULT_FLEET_SIZE,
    DEFAULT_SEED, MISSION_KEY_SEAL_LABEL, NV_MISSION_KEY_SEAL_LABEL, PQ_EK_ALGORITHM,
};
use crate::policy::{
    evaluate_policy, parse_policy_profile, PolicyEvaluation, PolicyEvidence, ZeroTrustPolicyProfile,
};

const TPM_SEED_KDF_CONTEXT: &str = "VERIBOOT-TPM-NODE-SEED-v1";
const MISSION_KEY_KDF_CONTEXT: &str = "VERIBOOT-CLASSIFIED-MISSION-KEY-v1";
const CHALLENGE_NONCE_KDF_CONTEXT: &str = "VERIBOOT-VERIFIER-NONCE-v1";
const PQ_CRED_RNG_KDF_CONTEXT: &str = "VERIBOOT-PQ-CRED-RNG-v2";
const PQ_CHALLENGE_KDF_CONTEXT: &str = "VERIBOOT-PQ-CHALLENGE-v2";
const ROGUE_AIK_KDF_CONTEXT: &str = "VERIBOOT-ROGUE-MITM-AIK-v2";
const QUOTE_FAILURE_SCORE_PENALTY: u8 = 40;

/// Static topology entry for one bare-metal host in the classified fleet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FleetNodeSpec {
    /// Bare-metal host identifier (`enclave-01` .. `enclave-16`).
    pub node_id: &'static str,
    /// Security enclave or datacenter zone.
    pub zone: &'static str,
    /// Assigned firmware-assurance scenario slug.
    pub scenario_id: &'static str,
}

/// Legacy v1 8-node classified bare-metal fleet topology (`3 ADMITTED / 5 QUARANTINED`).
pub const CLASSIFIED_FLEET_TOPOLOGY: [FleetNodeSpec; 8] = [
    FleetNodeSpec {
        node_id: "enclave-01",
        zone: "DC-EAST-1",
        scenario_id: SCENARIO_HEALTHY,
    },
    FleetNodeSpec {
        node_id: "enclave-02",
        zone: "DC-EAST-2",
        scenario_id: SCENARIO_HEALTHY,
    },
    FleetNodeSpec {
        node_id: "enclave-03",
        zone: "DC-WEST-1",
        scenario_id: SCENARIO_HEALTHY,
    },
    FleetNodeSpec {
        node_id: "enclave-04",
        zone: "DC-WEST-2",
        scenario_id: SCENARIO_EVIL_MAID,
    },
    FleetNodeSpec {
        node_id: "enclave-05",
        zone: "AIRGAP-EU-1",
        scenario_id: SCENARIO_ROGUE_DXE,
    },
    FleetNodeSpec {
        node_id: "enclave-06",
        zone: "AIRGAP-EU-2",
        scenario_id: SCENARIO_DBX_ROLLBACK,
    },
    FleetNodeSpec {
        node_id: "enclave-07",
        zone: "OT-EDGE-1",
        scenario_id: SCENARIO_SMM_IOMMU_BREACH,
    },
    FleetNodeSpec {
        node_id: "enclave-08",
        zone: "SAT-GW-1",
        scenario_id: SCENARIO_EVENTLOG_SPOOF,
    },
];

/// Canonical v2.0 16-node 4-zone classified fleet (`5 ADMITTED / 11 QUARANTINED`).
pub const CLASSIFIED_FLEET_TOPOLOGY_16: [FleetNodeSpec; 16] = [
    FleetNodeSpec {
        node_id: "enclave-01",
        zone: "DC-EAST",
        scenario_id: SCENARIO_HEALTHY,
    },
    FleetNodeSpec {
        node_id: "enclave-02",
        zone: "DC-EAST",
        scenario_id: SCENARIO_HEALTHY,
    },
    FleetNodeSpec {
        node_id: "enclave-03",
        zone: "DC-EAST",
        scenario_id: SCENARIO_EVIL_MAID,
    },
    FleetNodeSpec {
        node_id: "enclave-04",
        zone: "DC-EAST",
        scenario_id: SCENARIO_ROGUE_DXE,
    },
    FleetNodeSpec {
        node_id: "enclave-05",
        zone: "DC-WEST",
        scenario_id: SCENARIO_HEALTHY,
    },
    FleetNodeSpec {
        node_id: "enclave-06",
        zone: "DC-WEST",
        scenario_id: SCENARIO_DBX_ROLLBACK,
    },
    FleetNodeSpec {
        node_id: "enclave-07",
        zone: "DC-WEST",
        scenario_id: SCENARIO_SMM_IOMMU_BREACH,
    },
    FleetNodeSpec {
        node_id: "enclave-08",
        zone: "DC-WEST",
        scenario_id: SCENARIO_EVENTLOG_SPOOF,
    },
    FleetNodeSpec {
        node_id: "enclave-09",
        zone: "AIRGAP-EU",
        scenario_id: SCENARIO_HEALTHY,
    },
    FleetNodeSpec {
        node_id: "enclave-10",
        zone: "AIRGAP-EU",
        scenario_id: SCENARIO_PCIE_DMA_ACS_BYPASS,
    },
    FleetNodeSpec {
        node_id: "enclave-11",
        zone: "AIRGAP-EU",
        scenario_id: SCENARIO_BOOTGUARD_DOWNGRADE,
    },
    FleetNodeSpec {
        node_id: "enclave-12",
        zone: "AIRGAP-EU",
        scenario_id: SCENARIO_CVM_DEBUG_LEAK,
    },
    FleetNodeSpec {
        node_id: "enclave-13",
        zone: "SAT-OT-EDGE",
        scenario_id: SCENARIO_HEALTHY,
    },
    FleetNodeSpec {
        node_id: "enclave-14",
        zone: "SAT-OT-EDGE",
        scenario_id: SCENARIO_DICE_IDENTITY_DRIFT,
    },
    FleetNodeSpec {
        node_id: "enclave-15",
        zone: "SAT-OT-EDGE",
        scenario_id: SCENARIO_FAKE_AIK_SPOOF,
    },
    FleetNodeSpec {
        node_id: "enclave-16",
        zone: "SAT-OT-EDGE",
        scenario_id: SCENARIO_SUPPLY_CHAIN_MULTI,
    },
];

/// Returns the static fleet topology slice for `fleet_size` (`8` or `16`).
///
/// # Errors
///
/// Returns [`VeribootError::InvalidFleetSize`] if `fleet_size` is neither `8` nor `16`.
pub fn fleet_topology_for_size(fleet_size: usize) -> CoreResult<&'static [FleetNodeSpec]> {
    match fleet_size {
        8 => Ok(&CLASSIFIED_FLEET_TOPOLOGY),
        16 => Ok(&CLASSIFIED_FLEET_TOPOLOGY_16),
        other => Err(VeribootError::InvalidFleetSize(other)),
    }
}

/// Returns the standard measured-boot TPM 2.0 PCR selection (`PCR[0, 1, 2, 4, 7, 8, 9]`).
#[must_use]
pub const fn measured_boot_pcr_selection() -> PcrSelection {
    PcrSelection::measured_boot_standard()
}

/// Resolves an optional policy profile string, defaulting to `CLASSIFIED_TOP_SECRET`.
///
/// # Errors
///
/// Returns [`VeribootError::UnknownPolicyProfile`] if `raw` is `Some` and unrecognized.
pub fn resolve_policy_profile(raw: Option<&str>) -> CoreResult<ZeroTrustPolicyProfile> {
    match raw {
        Some(name) if !name.trim().is_empty() => parse_policy_profile(name),
        _ => Ok(ZeroTrustPolicyProfile::ClassifiedTopSecret),
    }
}

/// Returns the structured catalog of all twelve built-in hardware-assurance scenarios.
#[must_use]
pub fn list_scenarios() -> ScenariosListResponse {
    let scenarios = vec![
        ScenarioDescriptor {
            id: SCENARIO_HEALTHY.to_owned(),
            title: "Healthy Measured Boot & Isolated Micro-Hypervisor".to_owned(),
            description: "Clean Ed25519-signed SPI-flash volume, PK->KEK->db chain, SVN >= \
                          min_svn, locked SMM, EPT/IOMMU isolation, ACPI DMAR + Boot Guard \
                          Profile-5, SEV-SNP enclave, DICE chain, PQ-EK, and signed SBOM."
                .to_owned(),
            expected_decision: AdmissionDecision::Admitted,
            expected_score: 100,
            threat_vector: "None (Golden Reference Baseline)".to_owned(),
        },
        ScenarioDescriptor {
            id: SCENARIO_EVIL_MAID.to_owned(),
            title: "Evil-Maid 1-Bit SPI-Flash Patch".to_owned(),
            description: "Single-bit silent patch at offset 0x40 in OsKernel payload caught by \
                          Ed25519 signature failure, Golden Manifest hex diff, PCR[8] \
                          divergence, DICE L2 drift, and PolicyPCR+PolicyNV unseal denial."
                .to_owned(),
            expected_decision: AdmissionDecision::Quarantined,
            expected_score: 45,
            threat_vector: "Physical SPI-Flash 1-Bit Kernel Tampering (PCR[8])".to_owned(),
        },
        ScenarioDescriptor {
            id: SCENARIO_ROGUE_DXE.to_owned(),
            title: "Rogue Unsigned DXE Driver Injection".to_owned(),
            description: "Unsigned DXE driver (`evil_dxe_hook.efi`) injected into UEFI firmware \
                          volume, caught by Secure Boot UNSIGNED_MODULE, Golden Manifest diff, \
                          PCR[0] divergence, DICE L1/L2 drift, and PolicyPCR unseal denial."
                .to_owned(),
            expected_decision: AdmissionDecision::Quarantined,
            expected_score: 45,
            threat_vector: "UEFI Bootkit / Unsigned DXE Persistence (PCR[0])".to_owned(),
        },
        ScenarioDescriptor {
            id: SCENARIO_DBX_ROLLBACK.to_owned(),
            title: "dbx Revoked & Anti-Rollback Bootloader Downgrade".to_owned(),
            description: "Validly signed legacy bootloader (SVN=1 < min_svn=3) revoked in dbx \
                          (BlackLotus/BootHole class), caught by REVOKED_DBX, SVN_ROLLBACK, \
                          PCR[4] divergence, DICE L1/L2 drift, and PolicyPCR denial."
                .to_owned(),
            expected_decision: AdmissionDecision::Quarantined,
            expected_score: 10,
            threat_vector: "Signed Bootloader Rollback / BlackLotus Class (PCR[4])".to_owned(),
        },
        ScenarioDescriptor {
            id: SCENARIO_SMM_IOMMU_BREACH.to_owned(),
            title: "SMM Lock Bypass, IOMMU DMA Overlap & High-Entropy Flash Blob".to_owned(),
            description: "Unlocked SMM D_LCK/TSEG, RWX SMRAM frame, rogue DMA apertures \
                          overlapping OsKernel/SecureEnclave, high-entropy hidden flash blob, \
                          PCR[1] config divergence, and PolicyPCR unseal denial."
                .to_owned(),
            expected_decision: AdmissionDecision::Quarantined,
            expected_score: 0,
            threat_vector: "SMM / Stage-2 EPT / IOMMU DMA Isolation Breach (PCR[1])".to_owned(),
        },
        ScenarioDescriptor {
            id: SCENARIO_EVENTLOG_SPOOF.to_owned(),
            title: "Spoofed TCG Event Log Desynchronization".to_owned(),
            description: "Tampered DxeCore.efi extended into hardware PCR[0] paired with a forged \
                          clean-looking OS Event Log, caught by live TPM 2.0 Event Log replay \
                          desync, Ed25519 signature failure, DICE drift, and PolicyPCR denial."
                .to_owned(),
            expected_decision: AdmissionDecision::Quarantined,
            expected_score: 10,
            threat_vector: "OS Event Log Spoofing & Measurement Concealment (PCR[0])".to_owned(),
        },
        ScenarioDescriptor {
            id: SCENARIO_PCIE_DMA_ACS_BYPASS.to_owned(),
            title: "ACPI DMAR Bypass, PCIe ACS Disabled & Unsigned Option-ROM DMA".to_owned(),
            description: "Disabled ACPI DMAR & Interrupt Remapping paired with a hot-plug \
                          bus-mastering PCIe endpoint lacking IOMMU mapping, ACS P2P isolation, \
                          and Option-ROM signature."
                .to_owned(),
            expected_decision: AdmissionDecision::Quarantined,
            expected_score: 0,
            threat_vector: "PCIe Peer-to-Peer DMA & ACPI DMAR Remapping Bypass".to_owned(),
        },
        ScenarioDescriptor {
            id: SCENARIO_BOOTGUARD_DOWNGRADE.to_owned(),
            title: "Boot Guard Profile-0 Downgrade & Hardware NV Epoch Rollback".to_owned(),
            description: "Hardware Boot Guard downgraded to Profile-0 with unlocked OTP fuses \
                          and a regressed monotonic NV counter (observed epoch 2 < required 5), \
                          caught by Boot Guard audit and compound TPM2 PolicyPCR+PolicyNV denial."
                .to_owned(),
            expected_decision: AdmissionDecision::Quarantined,
            expected_score: 30,
            threat_vector: "Hardware Boot Guard Downgrade & Monotonic NV Rollback".to_owned(),
        },
        ScenarioDescriptor {
            id: SCENARIO_CVM_DEBUG_LEAK.to_owned(),
            title: "Confidential VM Debug Exposure & Stale Silicon TCB".to_owned(),
            description: "Hardware-signed AMD SEV-SNP enclave launched with DEBUG_ALLOWED=true, \
                          stale CPU microcode SVN (12 < 18), and tampered SHA-384 launch \
                          measurement caught by stateless VCEK attestation verification."
                .to_owned(),
            expected_decision: AdmissionDecision::Quarantined,
            expected_score: 0,
            threat_vector: "Confidential Computing SEV-SNP/TDX Enclave Compromise".to_owned(),
        },
        ScenarioDescriptor {
            id: SCENARIO_DICE_IDENTITY_DRIFT.to_owned(),
            title: "TCG DICE CDI & Hardware Alias Key Identity Drift".to_owned(),
            description: "Subtle 1-bit silent patch at offset 0x24 inside PeiCore.efi shifting \
                          the entire TCG DICE CDI_0->CDI_1->CDI_2 hardware identity chain, \
                          Ed25519 signature, forensic hex diff, and PCR[0]."
                .to_owned(),
            expected_decision: AdmissionDecision::Quarantined,
            expected_score: 45,
            threat_vector: "Early-Boot PEI Tamper & DICE CDI Identity Cascade Drift".to_owned(),
        },
        ScenarioDescriptor {
            id: SCENARIO_FAKE_AIK_SPOOF.to_owned(),
            title: "Software MitM Spoofed AIK Credential Rejection".to_owned(),
            description: "Clean firmware image paired with a software MitM attacker presenting a \
                          forged TPM AIK rejected by Post-Quantum ML-KEM-1024 + X25519 \
                          MakeCredential/ActivateCredential hardware-residency verification."
                .to_owned(),
            expected_decision: AdmissionDecision::Quarantined,
            expected_score: 65,
            threat_vector: "Software MitM Spoofed AIK / PQ-EK Activation Rejection".to_owned(),
        },
        ScenarioDescriptor {
            id: SCENARIO_SUPPLY_CHAIN_MULTI.to_owned(),
            title: "Compound Supply-Chain Multi-Vector Compromise".to_owned(),
            description: "Coordinated multi-layer breach combining unsigned Option-ROM injection, \
                          hidden high-entropy flash blob, IOMMU DMA kernel overlap, PCIe unsigned \
                          Option-ROM, and Confidential VM TCB microcode downgrade."
                .to_owned(),
            expected_decision: AdmissionDecision::Quarantined,
            expected_score: 0,
            threat_vector: "Multi-Layer Hardware/Firmware/Enclave Supply-Chain Breach".to_owned(),
        },
    ];
    ScenariosListResponse {
        count: scenarios.len(),
        scenarios,
    }
}

/// Stateful coordinator counters for monotonic attestation, fleet, and remediation identifiers.
#[derive(Debug, Default)]
pub struct AttestationCounters {
    attest_seq: AtomicU64,
    fleet_seq: AtomicU64,
    remediate_seq: AtomicU64,
}

impl AttestationCounters {
    /// Allocates the next monotonic attestation identifier (`"att-000001"`).
    pub fn next_attestation_id(&self) -> String {
        let next = self.attest_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("att-{next:06}")
    }

    /// Allocates the next monotonic fleet run identifier (`"fleet-000001"`).
    pub fn next_fleet_run_id(&self) -> String {
        let next = self.fleet_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("fleet-{next:06}")
    }

    /// Allocates the next monotonic remediation run identifier (`"rem-000001"`).
    pub fn next_remediation_run_id(&self) -> String {
        let next = self.remediate_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("rem-{next:06}")
    }

    /// Resets all monotonic counters to zero.
    pub fn reset(&self) {
        self.attest_seq.store(0, Ordering::Relaxed);
        self.fleet_seq.store(0, Ordering::Relaxed);
        self.remediate_seq.store(0, Ordering::Relaxed);
    }
}

/// Unsealed host attestation computation ready to be committed into [`TransparencyLedger`].
#[derive(Debug, Clone)]
pub struct PendingHostAttestation {
    node_id: String,
    zone: String,
    scenario_id: String,
    scenario_title: String,
    scenario_description: String,
    seed: u64,
    decision: AdmissionDecision,
    assurance_score: u8,
    firmware_assurance_score: u8,
    denial_reasons: Vec<String>,
    policy_profile: ZeroTrustPolicyProfile,
    policy_evaluation: PolicyEvaluation,
    tpm_quote: TpmQuoteSummary,
    policy_seal: PolicySealSummary,
    nv_policy: NvPolicySummary,
    dice_report: DiceIdentityReport,
    pq_ek_activation: PqEkActivationReport,
    event_log_replay: EventLogReplaySummary,
    pcr_comparison: Vec<PcrComparisonEntry>,
    diverged_pcrs: Vec<u32>,
    acpi_pcie_report: AcpiPcieDetails,
    cvm_report: CvmDetails,
    sbom_summary: SbomSummary,
    hex_diffs: Vec<HexDiffHunk>,
    audit: FirmwareAuditReport,
    record_type: String,
}

impl PendingHostAttestation {
    /// Finalizes and seals this evaluated attestation verdict into `ledger`.
    ///
    /// # Errors
    ///
    /// Returns [`VeribootError`] if sealing into the BLAKE3/Ed25519 ledger fails.
    pub fn commit_to_ledger(
        self,
        ledger: &mut TransparencyLedger,
        counters: &AttestationCounters,
    ) -> CoreResult<ScenarioAttestationReport> {
        let timestamp = Utc::now().to_rfc3339();
        let attestation_id = counters.next_attestation_id();
        let ledger_receipt: LedgerSealReceipt = ledger.append_verdict(LedgerVerdictPayload {
            record_type: self.record_type,
            timestamp: timestamp.clone(),
            node_id: self.node_id.clone(),
            zone: self.zone.clone(),
            scenario_id: self.scenario_id.clone(),
            decision: self.decision,
            assurance_score: self.assurance_score,
            quote_verified: self.tpm_quote.verified,
            event_log_verified: self.event_log_replay.verified,
            key_unsealed: self.policy_seal.key_unsealed,
            quote_composite_sha256_hex: self.tpm_quote.composite_sha256_hex.clone(),
            image_blake3_hex: self.audit.image_blake3_hex.clone(),
        })?;

        let image_meta = FirmwareImageMeta {
            platform_id: self.audit.platform_id,
            image_size_bytes: self.audit.image_size_bytes,
            header_crc32_hex: format!("0x{:08x}", self.audit.header_crc32),
            image_blake3_hex: self.audit.image_blake3_hex,
            image_sha3_256_hex: self.audit.image_sha3_256_hex,
        };

        Ok(ScenarioAttestationReport {
            attestation_id,
            timestamp,
            node_id: self.node_id,
            zone: self.zone,
            scenario_id: self.scenario_id,
            scenario_title: self.scenario_title,
            scenario_description: self.scenario_description,
            seed: self.seed,
            decision: self.decision,
            assurance_score: self.assurance_score,
            firmware_assurance_score: self.firmware_assurance_score,
            firmware_verdict: self.audit.verdict,
            denial_reasons: self.denial_reasons,
            policy_profile: self.policy_profile,
            policy_evaluation: self.policy_evaluation,
            tpm_quote: self.tpm_quote,
            policy_seal: self.policy_seal,
            nv_policy: self.nv_policy,
            dice_report: self.dice_report,
            pq_ek_activation: self.pq_ek_activation,
            event_log_replay: self.event_log_replay,
            pcr_comparison: self.pcr_comparison,
            diverged_pcrs: self.diverged_pcrs,
            secure_boot: self.audit.secure_boot,
            isolation: self.audit.isolation,
            acpi_pcie_report: self.acpi_pcie_report,
            cvm_report: self.cvm_report,
            sbom_summary: self.sbom_summary,
            hex_diffs: self.hex_diffs,
            padding_entropy: self.audit.padding_entropy,
            golden_diff: self.audit.golden_diff,
            findings: self.audit.findings,
            image_meta,
            ledger_receipt,
        })
    }
}

/// Evaluates a single scenario attestation request without locking the transparency ledger.
///
/// # Errors
///
/// Returns [`VeribootError::UnknownScenario`], [`VeribootError::UnknownPolicyProfile`],
/// [`VeribootError::InvalidNonceHex`], or underlying TPM/firmware errors.
pub fn evaluate_scenario_request(
    req: &AttestScenarioRequest,
) -> CoreResult<PendingHostAttestation> {
    let seed = req.seed.unwrap_or(DEFAULT_SEED);
    let policy_profile = resolve_policy_profile(req.policy_profile.as_deref())?;
    let verifier_nonce = match &req.nonce_hex {
        Some(hex_str) => parse_nonce_hex(hex_str)?,
        None => derive_deterministic_nonce(seed, "standalone-host", &req.scenario_id, 0),
    };
    evaluate_host(HostEvalInput {
        node_id: "standalone-host",
        zone: "LAB-VERIFY-1",
        scenario_id: &req.scenario_id,
        seed,
        verifier_nonce,
        simulate_nonce_replay: req.simulate_nonce_replay,
        policy_profile,
        nv_epoch_boost: 0,
        record_type: "SCENARIO_ATTESTATION",
    })
}

/// Parameters for evaluating a named bare-metal host via [`evaluate_named_host`].
#[derive(Debug, Clone, Copy)]
pub struct NamedHostEvalRequest<'a> {
    /// Logical host or bare-metal node identifier.
    pub node_id: &'a str,
    /// Security enclave or datacenter zone.
    pub zone: &'a str,
    /// Scenario slug to boot and attest.
    pub scenario_id: &'a str,
    /// Deterministic synthesis and TPM provisioning seed.
    pub seed: u64,
    /// Active Zero-Trust admission policy profile.
    pub policy_profile: ZeroTrustPolicyProfile,
    /// Monotonic challenge nonce round (`0` for baseline, `1+` for post-remediation).
    pub nonce_round: u64,
    /// Forward monotonic NV epoch bump applied during remediation verification.
    pub nv_epoch_boost: u64,
    /// Transparency ledger record classification label.
    pub record_type: &'a str,
}

/// Evaluates a specific named host with an optional remediation nonce round & NV epoch bump.
///
/// # Errors
///
/// Returns [`VeribootError`] if scenario evaluation or TPM verification fails.
pub fn evaluate_named_host(req: NamedHostEvalRequest<'_>) -> CoreResult<PendingHostAttestation> {
    let verifier_nonce =
        derive_deterministic_nonce(req.seed, req.node_id, req.scenario_id, req.nonce_round);
    evaluate_host(HostEvalInput {
        node_id: req.node_id,
        zone: req.zone,
        scenario_id: req.scenario_id,
        seed: req.seed,
        verifier_nonce,
        simulate_nonce_replay: false,
        policy_profile: req.policy_profile,
        nv_epoch_boost: req.nv_epoch_boost,
        record_type: req.record_type,
    })
}

/// Evaluates all nodes of the classified bare-metal fleet (`fleet_size` = 8 or 16).
///
/// # Errors
///
/// Returns [`VeribootError::InvalidFleetSize`] or underlying firmware/TPM errors.
pub fn evaluate_fleet_nodes_with_options(
    seed: u64,
    policy_profile: ZeroTrustPolicyProfile,
    fleet_size: usize,
) -> CoreResult<Vec<PendingHostAttestation>> {
    let topology = fleet_topology_for_size(fleet_size)?;
    let mut pending = Vec::with_capacity(topology.len());
    for spec in topology {
        let nonce = derive_deterministic_nonce(seed, spec.node_id, spec.scenario_id, 0);
        pending.push(evaluate_host(HostEvalInput {
            node_id: spec.node_id,
            zone: spec.zone,
            scenario_id: spec.scenario_id,
            seed,
            verifier_nonce: nonce,
            simulate_nonce_replay: false,
            policy_profile,
            nv_epoch_boost: 0,
            record_type: "FLEET_NODE_ATTESTATION",
        })?);
    }
    Ok(pending)
}

/// Backwards-compatible v1 helper evaluating the 8-node fleet under `CLASSIFIED_TOP_SECRET`.
///
/// # Errors
///
/// Returns [`VeribootError`] if any node evaluation fails.
pub fn evaluate_fleet_nodes(seed: u64) -> CoreResult<Vec<PendingHostAttestation>> {
    evaluate_fleet_nodes_with_options(seed, ZeroTrustPolicyProfile::ClassifiedTopSecret, 8)
}

/// Builds per-zone assurance rollups in deterministic zone appearance order.
#[must_use]
pub fn compute_zone_rollups(nodes: &[FleetNodeAttestation]) -> Vec<ZoneRollup> {
    let mut zone_order: Vec<String> = Vec::new();
    for node in nodes {
        if !zone_order.iter().any(|z| z == &node.zone) {
            zone_order.push(node.zone.clone());
        }
    }
    let mut rollups = Vec::with_capacity(zone_order.len());
    for zone in zone_order {
        let mut total = 0usize;
        let mut admitted = 0usize;
        let mut quarantined = 0usize;
        let mut score_sum = 0u64;
        for node in nodes.iter().filter(|n| n.zone == zone) {
            total += 1;
            match node.decision {
                AdmissionDecision::Admitted => admitted += 1,
                AdmissionDecision::Quarantined => quarantined += 1,
            }
            score_sum += u64::from(node.assurance_score);
        }
        let avg_score = if total == 0 {
            0.0
        } else {
            (score_sum as f64) / (total as f64)
        };
        rollups.push(ZoneRollup {
            zone,
            total,
            admitted,
            quarantined,
            avg_score,
        });
    }
    rollups
}

/// Assembles a [`FleetNodeAttestation`] summary from a committed [`ScenarioAttestationReport`].
#[must_use]
pub fn build_fleet_node_entry(report: ScenarioAttestationReport) -> FleetNodeAttestation {
    let remediation_plan = recommended_remediation_plan(&report);
    FleetNodeAttestation {
        node_id: report.node_id.clone(),
        zone: report.zone.clone(),
        scenario_id: report.scenario_id.clone(),
        decision: report.decision,
        assurance_score: report.assurance_score,
        policy_profile: report.policy_profile,
        policy_passed: report.policy_evaluation.passed,
        quote_verified: report.tpm_quote.verified,
        event_log_verified: report.event_log_replay.verified,
        key_unsealed: report.policy_seal.key_unsealed,
        unseal_status: report.policy_seal.unseal_status.clone(),
        secure_boot_passed: report.secure_boot.passed,
        isolation_passed: report.isolation.passed,
        dice_verified: report.dice_report.verified,
        pq_ek_verified: report.pq_ek_activation.verified,
        pq_session_provisioned: report.pq_ek_activation.session_key_provisioned,
        cvm_verified: report.cvm_report.passed,
        acpi_pcie_clean: report.acpi_pcie_report.passed,
        nv_anti_rollback_ok: report.nv_policy.nv_anti_rollback_ok,
        findings_count: report.findings.len(),
        diverged_pcrs: report.diverged_pcrs.clone(),
        remediation_plan,
        attestation: report,
    }
}

/// Commits pre-evaluated fleet node attestations into `ledger` and assembles the fleet report.
///
/// # Errors
///
/// Returns [`VeribootError`] if sealing any node verdict into `ledger` fails.
pub fn commit_fleet_nodes_with_options(
    seed: u64,
    policy_profile: ZeroTrustPolicyProfile,
    pending_nodes: Vec<PendingHostAttestation>,
    ledger: &mut TransparencyLedger,
    counters: &AttestationCounters,
) -> CoreResult<FleetAttestationReport> {
    let fleet_run_id = counters.next_fleet_run_id();
    let fleet_size = pending_nodes.len();
    let mut nodes = Vec::with_capacity(fleet_size);
    let mut admitted_count = 0usize;
    let mut quarantined_count = 0usize;
    let mut total_score = 0u64;

    for pending in pending_nodes {
        let report = pending.commit_to_ledger(ledger, counters)?;
        match report.decision {
            AdmissionDecision::Admitted => admitted_count += 1,
            AdmissionDecision::Quarantined => quarantined_count += 1,
        }
        total_score += u64::from(report.assurance_score);
        nodes.push(build_fleet_node_entry(report));
    }

    let (golden_composite_sha256_hex, golden_composite_sha384_hex) = match nodes.first() {
        Some(first) => (
            first.attestation.tpm_quote.golden_composite_sha256_hex.clone(),
            first.attestation.tpm_quote.golden_composite_sha384_hex.clone(),
        ),
        None => (String::new(), String::new()),
    };

    let fleet_assurance_avg = if nodes.is_empty() {
        0.0
    } else {
        (total_score as f64) / (nodes.len() as f64)
    };
    let zones = compute_zone_rollups(&nodes);

    Ok(FleetAttestationReport {
        fleet_run_id,
        seed,
        policy_profile,
        fleet_size,
        generated_at: Utc::now().to_rfc3339(),
        total_nodes: nodes.len(),
        admitted_count,
        quarantined_count,
        fleet_assurance_avg,
        golden_composite_sha256_hex,
        golden_composite_sha384_hex,
        zones,
        nodes,
        ledger_sth: ledger.latest_sth(),
    })
}

/// Backwards-compatible v1 fleet commit helper defaulting to `CLASSIFIED_TOP_SECRET`.
///
/// # Errors
///
/// Returns [`VeribootError`] if sealing any node verdict into `ledger` fails.
pub fn commit_fleet_nodes(
    seed: u64,
    pending_nodes: Vec<PendingHostAttestation>,
    ledger: &mut TransparencyLedger,
    counters: &AttestationCounters,
) -> CoreResult<FleetAttestationReport> {
    commit_fleet_nodes_with_options(
        seed,
        ZeroTrustPolicyProfile::ClassifiedTopSecret,
        pending_nodes,
        ledger,
        counters,
    )
}

/// Executes full Silicon-to-Cloud measured-boot attestation for a single scenario request and
/// seals the resulting verdict into `ledger`.
///
/// # Errors
///
/// Returns [`VeribootError`] on invalid scenario/policy/nonce or TPM/firmware/ledger failure.
pub fn attest_scenario(
    req: &AttestScenarioRequest,
    ledger: &mut TransparencyLedger,
    counters: &AttestationCounters,
) -> CoreResult<ScenarioAttestationReport> {
    let pending = evaluate_scenario_request(req)?;
    pending.commit_to_ledger(ledger, counters)
}

/// Runs the classified bare-metal fleet attestation for `fleet_size` (`16` default or `8` compat)
/// under `policy_profile` and seals every node verdict into `ledger`.
///
/// # Errors
///
/// Returns [`VeribootError`] on invalid `fleet_size` or underlying audit/ledger failures.
pub fn run_fleet_attestation_with_options(
    seed: u64,
    policy_profile: ZeroTrustPolicyProfile,
    fleet_size: usize,
    ledger: &mut TransparencyLedger,
    counters: &AttestationCounters,
) -> CoreResult<FleetAttestationReport> {
    let pending = evaluate_fleet_nodes_with_options(seed, policy_profile, fleet_size)?;
    commit_fleet_nodes_with_options(seed, policy_profile, pending, ledger, counters)
}

/// Backwards-compatible v1 helper running the 8-node fleet under `CLASSIFIED_TOP_SECRET`.
///
/// # Errors
///
/// Returns [`VeribootError`] if any node audit or ledger append fails.
pub fn run_fleet_attestation(
    seed: u64,
    ledger: &mut TransparencyLedger,
    counters: &AttestationCounters,
) -> CoreResult<FleetAttestationReport> {
    run_fleet_attestation_with_options(
        seed,
        ZeroTrustPolicyProfile::ClassifiedTopSecret,
        8,
        ledger,
        counters,
    )
}

/// Exports and cryptographically verifies the signed canonical `veriboot-sbom-v2` manifest and
/// forensic hex diffs for any of the 12 scenarios (`GET /api/v1/sbom/{scenario_id}`).
///
/// # Errors
///
/// Returns [`VeribootError::UnknownScenario`] if `scenario_id` is unrecognized.
pub fn export_scenario_sbom(scenario_id: &str, seed: u64) -> CoreResult<SbomEndpointResponse> {
    if !SCENARIO_IDS.contains(&scenario_id) {
        return Err(VeribootError::UnknownScenario(scenario_id.to_owned()));
    }
    let bundle = build_scenario(scenario_id, seed)?;
    let signature_verified = verify_sbom_against_keystore(&bundle.sbom, &bundle.keystore);
    Ok(SbomEndpointResponse {
        scenario_id: bundle.id,
        seed,
        sbom: bundle.sbom,
        signature_verified,
        hex_diffs: bundle.hex_diffs,
        author: AUTHOR_ATTRIBUTION.to_owned(),
    })
}

/// Audits caller-supplied raw SPI-flash hexadecimal bytes (`POST /api/v1/audit/custom-spi`)
/// against the deterministic golden SPI image using `forensic_hex_diff`, Shannon entropy scanning,
/// and `firmware-audit` full platform verification.
///
/// # Errors
///
/// Returns [`VeribootError::InvalidSpiHex`] or [`VeribootError::UnknownPolicyProfile`] on bad
/// caller input.
pub fn audit_custom_spi_image(req: &CustomSpiAuditRequest) -> CoreResult<CustomSpiAuditResponse> {
    let submitted = parse_spi_image_hex(&req.spi_image_hex)?;
    let policy_profile = resolve_policy_profile(req.policy_profile.as_deref())?;
    let seed = req.seed.unwrap_or(DEFAULT_SEED);
    let baseline = build_golden_baseline(seed);
    let golden_bundle = build_scenario(SCENARIO_HEALTHY, seed)?;
    let golden_raw = &golden_bundle.raw_spi_image;

    let raw_hex_diffs = forensic_hex_diff(golden_raw, &submitted, 8);
    let (total_changed_bytes, total_changed_bits) =
        count_raw_byte_bit_deltas(golden_raw, &submitted);

    match decode_spi_image(&submitted) {
        Ok(_) => {
            let mut acpi = baseline.acpi_pcie.clone();
            if let Some(expected_epoch) = req.expected_nv_epoch {
                acpi.boot_guard.min_nv_epoch = expected_epoch;
            }
            let input = FullPlatformAuditInput {
                raw_image: &submitted,
                keystore: &baseline.keystore,
                isolation: &baseline.isolation,
                golden: Some(&baseline.golden_manifest),
                claimed_event_log: None,
                acpi_pcie: Some(&acpi),
                cvm_check: None,
                sbom_signer: Some(&baseline.db_key),
                generate_sbom: true,
                simulate_fake_aik: false,
            };
            let report = audit_full_platform(&input)?;
            let hex_diffs = if report.hex_diffs.is_empty() {
                raw_hex_diffs
            } else {
                report.hex_diffs
            };
            let exact_golden = total_changed_bytes == 0;
            let mut findings = report.findings;
            let mut score = report.assurance_score;
            if !exact_golden && findings.is_empty() {
                findings.push(AuditFinding {
                    code: "GOLDEN_SPI_HEADER_OR_PADDING_DIFF".to_owned(),
                    category: FindingCategory::GoldenDiff,
                    severity: FindingSeverity::High,
                    subject: "SPI-FVH1".to_owned(),
                    message: format!(
                        "SPI image diverges from golden reference ({total_changed_bytes} bytes, \
                         {total_changed_bits} bits changed)"
                    ),
                    score_deduction: 20,
                });
                score = score.saturating_sub(20);
            }
            let has_critical = findings
                .iter()
                .any(|f| f.severity == FindingSeverity::Critical);
            let verdict = if score == 100 && findings.is_empty() {
                AssuranceVerdict::Assured
            } else if !has_critical && score >= 70 {
                AssuranceVerdict::Degraded
            } else {
                AssuranceVerdict::Compromised
            };
            let decision = if score >= policy_profile.min_score() && !has_critical && exact_golden {
                AdmissionDecision::Admitted
            } else {
                AdmissionDecision::Quarantined
            };
            Ok(CustomSpiAuditResponse {
                verdict,
                decision,
                assurance_score: score,
                bytes_inspected: submitted.len(),
                golden_bytes: golden_raw.len(),
                valid_fvh1_header: true,
                diff_hunk_count: hex_diffs.len(),
                total_changed_bytes,
                total_changed_bits,
                max_padding_entropy: report.padding_entropy.shannon_entropy,
                findings,
                hex_diffs,
                policy_profile,
                author: AUTHOR_ATTRIBUTION.to_owned(),
            })
        }
        Err(decode_err) => {
            let entropy = shannon_entropy_bits_per_byte(&submitted);
            let mut findings = vec![AuditFinding {
                code: "SPI_FVH1_DECODE_FAILED".to_owned(),
                category: FindingCategory::SpiIntegrity,
                severity: FindingSeverity::Critical,
                subject: "SPI-RAW".to_owned(),
                message: format!("submitted SPI image failed FVH1 validation: {decode_err}"),
                score_deduction: 60,
            }];
            if total_changed_bytes > 0 {
                findings.push(AuditFinding {
                    code: "GOLDEN_RAW_SPI_MISMATCH".to_owned(),
                    category: FindingCategory::GoldenDiff,
                    severity: FindingSeverity::High,
                    subject: "SPI-RAW".to_owned(),
                    message: format!(
                        "raw SPI bytes diverge from golden ({total_changed_bytes} bytes, \
                         {total_changed_bits} bits across {} hunk(s))",
                        raw_hex_diffs.len()
                    ),
                    score_deduction: 25,
                });
            }
            if submitted.len() >= MIN_ENTROPY_AUDIT_BYTES && entropy > ENTROPY_ALERT_THRESHOLD {
                findings.push(AuditFinding {
                    code: "FLASH_HIGH_ENTROPY_PAYLOAD".to_owned(),
                    category: FindingCategory::FlashEntropy,
                    severity: FindingSeverity::High,
                    subject: "SPI-RAW".to_owned(),
                    message: format!(
                        "submitted blob Shannon entropy H = {entropy:.3} bits/byte exceeds \
                         threshold {ENTROPY_ALERT_THRESHOLD:.1}"
                    ),
                    score_deduction: 20,
                });
            }
            let total_deduction: u8 = findings
                .iter()
                .fold(0u8, |acc, f| acc.saturating_add(f.score_deduction));
            let score = 100u8.saturating_sub(total_deduction);
            Ok(CustomSpiAuditResponse {
                verdict: AssuranceVerdict::Compromised,
                decision: AdmissionDecision::Quarantined,
                assurance_score: score,
                bytes_inspected: submitted.len(),
                golden_bytes: golden_raw.len(),
                valid_fvh1_header: false,
                diff_hunk_count: raw_hex_diffs.len(),
                total_changed_bytes,
                total_changed_bits,
                max_padding_entropy: entropy,
                findings,
                hex_diffs: raw_hex_diffs,
                policy_profile,
                author: AUTHOR_ATTRIBUTION.to_owned(),
            })
        }
    }
}

/// Produces concise ordered recommended remediation steps for any quarantined host.
#[must_use]
pub fn recommended_remediation_plan(report: &ScenarioAttestationReport) -> Vec<String> {
    if report.decision == AdmissionDecision::Admitted {
        return Vec::new();
    }
    let mut plan = Vec::new();
    let golden_mismatch = report
        .golden_diff
        .as_ref()
        .is_some_and(|g| !g.matches_golden);
    if !report.secure_boot.passed || golden_mismatch || report.padding_entropy.suspicious {
        plan.push("Re-flash signed golden FVH1 SPI-NOR volume and refresh dbx".to_owned());
    }
    if !report.event_log_replay.verified {
        plan.push("Resynchronize OS TCG_PCR_EVENT2 log against hardware TPM PCRs".to_owned());
    }
    if !report.isolation.passed {
        plan.push("Lock SMM D_LCK/TSEG, enforce SMRAM W^X, and prune rogue DMA ranges".to_owned());
    }
    if !report.acpi_pcie_report.passed {
        if !report.acpi_pcie_report.boot_guard_locked
            || report.acpi_pcie_report.boot_guard_profile_code < 5
        {
            plan.push("Enforce Hardware Boot Guard Profile-5 and lock OTP fuses".to_owned());
        } else {
            plan.push("Enable ACPI DMAR/IR, PCIe ACS isolation, and verify Option-ROMs".to_owned());
        }
    }
    if !report.nv_policy.nv_anti_rollback_ok {
        let step = "Bump persistent TPM monotonic NV epoch & reseal PolicyPCR+PolicyNV".to_owned();
        plan.push(step);
    }
    if !report.cvm_report.passed {
        plan.push("Disable CVM DEBUG_ALLOWED, patch silicon TCB microcode, relaunch".to_owned());
    }
    if !report.dice_report.verified {
        plan.push("Re-derive TCG DICE CDI_0..CDI_2 and chained AliasKey certificates".to_owned());
    }
    if !report.pq_ek_activation.verified {
        plan.push("Quarantine rogue AIK and re-bind real hardware PQ-EK/AIK identity".to_owned());
    }
    if !report.tpm_quote.verified {
        plan.push("Issue fresh 32-byte anti-replay challenge nonce and re-quote TPM".to_owned());
    }
    if plan.is_empty() {
        let step = "Execute authenticated golden recovery & fresh-nonce re-attestation".to_owned();
        plan.push(step);
    }
    plan
}

struct HostEvalInput<'a> {
    node_id: &'a str,
    zone: &'a str,
    scenario_id: &'a str,
    seed: u64,
    verifier_nonce: [u8; 32],
    simulate_nonce_replay: bool,
    policy_profile: ZeroTrustPolicyProfile,
    nv_epoch_boost: u64,
    record_type: &'a str,
}

fn evaluate_host(input: HostEvalInput<'_>) -> CoreResult<PendingHostAttestation> {
    if !SCENARIO_IDS.contains(&input.scenario_id) {
        return Err(VeribootError::UnknownScenario(input.scenario_id.to_owned()));
    }

    let selection = measured_boot_pcr_selection();
    let tpm_seed = derive_node_tpm_seed(input.seed, input.node_id);
    let mission_key = derive_classified_mission_key(input.seed, input.node_id);

    // Phase 1: Golden Reference Boot, DICE Baseline, PolicyPCR & Compound PolicyPCR+PolicyNV Seal.
    let golden_bundle = build_scenario(SCENARIO_HEALTHY, input.seed)?;
    let target_bundle = build_scenario(input.scenario_id, input.seed)?;

    let mut tpm = SoftTpm2::new_seeded(tpm_seed);
    extend_boot_measurements(&mut tpm, &golden_bundle.audit_report.boot_measurements)?;
    let golden_snapshot = tpm.pcr_snapshot();
    let golden_composite_sha256 = golden_snapshot.compute_composite_digest(selection);
    let golden_composite_sha384 = golden_snapshot.compute_composite_sha384(selection);
    let golden_pcr_policy = PcrPolicy::from_snapshot(&golden_snapshot, selection);

    let sealed_blob: SealedBlob = tpm.seal_secret_to_current_pcrs(
        selection,
        MISSION_KEY_SEAL_LABEL,
        mission_key.as_slice(),
    )?;
    let sealed_blob_bytes = sealed_blob.to_bytes()?.len();

    let expected_nv_epoch = target_bundle.expected_nv_epoch;
    let nv_policy_spec =
        PolicyPcrNv::new(golden_pcr_policy, NV_IDX_POLICY_EPOCH, expected_nv_epoch);
    let nv_sealed_blob = tpm.seal_secret_with_nv_policy(
        &nv_policy_spec,
        NV_MISSION_KEY_SEAL_LABEL,
        mission_key.as_slice(),
    )?;

    let golden_dice_layers = build_dice_layers_from_image(&golden_bundle.image);
    let golden_dice_chain = tpm.derive_dice_chain(&golden_dice_layers)?;
    let expected_layer_digests: Vec<[u8; 32]> = golden_dice_layers
        .iter()
        .map(|l| l.fw_digest_sha256)
        .collect();

    // Phase 2: Power-Cycle Reboot -> Advance Persistent NV Counters -> Target Measured Boot.
    tpm.reset_reboot();
    let observed_nv_epoch = target_bundle
        .observed_nv_epoch
        .saturating_add(input.nv_epoch_boost);
    let _ = tpm.nv_advance_to(NV_IDX_BOOT_EPOCH, observed_nv_epoch.max(1))?;
    let _ = tpm.nv_advance_to(NV_IDX_MIN_SVN, u64::from(target_bundle.keystore.min_svn).max(1))?;
    let _ = tpm.nv_advance_to(NV_IDX_POLICY_EPOCH, observed_nv_epoch.max(1))?;

    extend_boot_measurements(&mut tpm, &target_bundle.audit_report.boot_measurements)?;
    let live_snapshot = tpm.pcr_snapshot();
    let live_composite_sha256 = live_snapshot.compute_composite_digest(selection);

    // Phase 3: Hardware-Signed TPM 2.0 TPMS_ATTEST Quote & Stateless Verification.
    let quote_nonce = if input.simulate_nonce_replay {
        stale_replay_nonce(input.verifier_nonce)
    } else {
        input.verifier_nonce
    };
    let quote = tpm.quote(selection, quote_nonce);
    let quote_wire_bytes = quote.to_wire_bytes().len();
    let aik_pub = tpm.aik_public_key();
    let ek_pub = tpm.ek_public_key();
    let quote_result = verify_quote(&quote, &aik_pub, &input.verifier_nonce, selection);

    let (quote_verified, quote_status, quote_error) = match &quote_result {
        Ok(_) => (true, "VERIFIED".to_owned(), None),
        Err(TpmError::NonceMismatch) => (
            false,
            "REJECTED_STALE_NONCE".to_owned(),
            Some("TPM 2.0 quote extraData nonce mismatch (stale replay detected)".to_owned()),
        ),
        Err(err) => (
            false,
            "REJECTED_INVALID_QUOTE".to_owned(),
            Some(err.to_string()),
        ),
    };

    let tpm_quote = TpmQuoteSummary {
        verified: quote_verified,
        status: quote_status,
        magic_hex: format!("0x{TPM2_GENERATED_VALUE:08x}"),
        attest_type_hex: format!("0x{TPM2_ST_ATTEST_QUOTE:04x}"),
        ek_public_key_hex: ek_pub.to_hex(),
        aik_public_key_hex: aik_pub.to_hex(),
        qualified_signer_id_hex: hex::encode(tpm.qualified_signer_id()),
        expected_nonce_hex: hex::encode(input.verifier_nonce),
        quote_nonce_hex: hex::encode(quote.attest.extra_data),
        nonce_replay_simulated: input.simulate_nonce_replay,
        pcr_selection_mask: selection.mask(),
        pcr_selection_indices: selection.indices(),
        composite_sha256_hex: hex::encode(quote.attest.pcr_composite_sha256),
        composite_sha384_hex: hex::encode(quote.attest.pcr_composite_sha384),
        golden_composite_sha256_hex: hex::encode(golden_composite_sha256),
        golden_composite_sha384_hex: hex::encode(golden_composite_sha384),
        clock_ms: quote.attest.clock_ms,
        reset_count: quote.attest.reset_count,
        firmware_version_hex: format!("0x{:016x}", quote.attest.firmware_version),
        quote_wire_bytes,
        signature_hex: hex::encode(quote.signature),
        error: quote_error.clone(),
    };

    // Phase 4: TCG Binary Event Log Replay Verification against Verified Hardware Quote.
    let spoofed_log_supplied = target_bundle.claimed_event_log.is_some();
    let submitted_event_log_bytes = match &target_bundle.claimed_event_log {
        Some(claimed) => encode_claimed_event_log(claimed)?,
        None => tpm.event_log_bytes(),
    };
    let event_log_replay = evaluate_event_log_replay(
        &quote_result,
        &submitted_event_log_bytes,
        &live_snapshot,
        &quote.attest.pcr_composite_sha256,
        spoofed_log_supplied,
    )?;

    // Phase 5: TCG DICE Layered Identity Derivation & Golden Drift Comparison.
    let live_dice_layers = build_dice_layers_from_image(&target_bundle.image);
    let live_dice_identity = tpm.derive_dice_identity(&live_dice_layers)?;
    let dice_report = build_dice_report(
        &tpm.dice_device_id_public(),
        &golden_dice_chain,
        &live_dice_identity.chain,
        &expected_layer_digests,
    );

    // Phase 6: Post-Quantum Hybrid ML-KEM-1024 + X25519 EK/AIK MakeCredential/ActivateCredential.
    let mut pq_rng = derive_pq_rng(input.seed, input.node_id, &input.verifier_nonce);
    let mut pq_ek_activation = run_pq_ek_activation(
        &tpm,
        input.seed,
        input.node_id,
        target_bundle.simulate_fake_aik,
        &mut pq_rng,
    )?;

    // Phase 7: PolicyPCR & Compound PolicyPCR + PolicyNV Unseal Gates.
    let (key_unsealed, unseal_status, unsealed_key_fingerprint_hex) =
        match tpm.unseal_secret(&sealed_blob) {
            Ok(unsealed) => {
                let fp = hex::encode(blake3::hash(unsealed.as_bytes()).as_bytes());
                (true, "UNSEALED".to_owned(), Some(fp))
            }
            Err(_) => (false, "DENIED_PCR_MISMATCH".to_owned(), None),
        };
    let policy_seal = PolicySealSummary {
        label: MISSION_KEY_SEAL_LABEL.to_owned(),
        pcr_selection_mask: selection.mask(),
        sealed_policy_sha256_hex: hex::encode(golden_composite_sha256),
        live_composite_sha256_hex: hex::encode(live_composite_sha256),
        key_unsealed,
        unseal_status,
        unsealed_key_fingerprint_hex,
        sealed_blob_bytes,
    };

    let nv_policy = evaluate_nv_policy(
        &tpm,
        &nv_sealed_blob,
        expected_nv_epoch,
        observed_nv_epoch,
    )?;

    // Phase 8: Exact Golden-vs-Live Dual-Bank PCR Diffing across PCR[0,1,2,4,7,8,9].
    let pcr_diffs = diff_pcr_snapshots(&golden_snapshot, &live_snapshot, selection);
    let diverged_set: BTreeSet<u32> = pcr_diffs.iter().map(|d| d.pcr_index).collect();
    let diverged_pcrs: Vec<u32> = diverged_set.iter().copied().collect();
    let pcr_comparison = build_pcr_comparison(&golden_snapshot, &live_snapshot, selection)?;

    // Phase 9: Platform Hardware, Confidential VM & Signed SBOM Summaries.
    let audit = target_bundle.audit_report;
    let acpi_pcie_report = build_acpi_pcie_details(&audit, &target_bundle.acpi_pcie_manifest);
    let cvm_report = build_cvm_details(&audit, &target_bundle.cvm_report);
    let sbom_verified = verify_sbom_against_keystore(&target_bundle.sbom, &target_bundle.keystore);
    let sbom_summary = build_sbom_summary(&target_bundle.sbom, sbom_verified);

    // Phase 10: Declarative Zero-Trust Policy Evaluation & Admission Decision.
    let firmware_assurance_score = audit.assurance_score;
    let assurance_score = if quote_verified {
        firmware_assurance_score
    } else {
        firmware_assurance_score.saturating_sub(QUOTE_FAILURE_SCORE_PENALTY)
    };
    let golden_matches = audit
        .golden_diff
        .as_ref()
        .is_none_or(|diff| diff.matches_golden);
    let golden_spi_clean = golden_matches && !audit.padding_entropy.suspicious;
    let acpi_viols = &acpi_pcie_report.violations;
    let acpi_only_clean = !acpi_viols.iter().any(is_acpi_or_pcie_violation);
    let boot_guard_profile5 = acpi_pcie_report.boot_guard_profile_code == 5
        && acpi_pcie_report.boot_guard_locked
        && acpi_pcie_report.nv_epoch_ok;

    let tpm_quote_detail = match &quote_error {
        Some(err) => err.clone(),
        None => "TPMS_ATTEST strict Ed25519 signature and 32B nonce verified".to_owned(),
    };
    let evidence = PolicyEvidence {
        tpm_quote_verified: quote_verified,
        tpm_quote_detail,
        event_log_matched: event_log_replay.verified,
        event_log_detail: event_log_replay.detail.clone(),
        pq_ek_activated: pq_ek_activation.verified,
        pq_ek_detail: pq_ek_activation
            .error
            .clone()
            .unwrap_or_else(|| format!("{} hardware EK/AIK residency activated", PQ_EK_ALGORITHM)),
        dice_verified: dice_report.verified,
        dice_detail: dice_report
            .error
            .clone()
            .unwrap_or_else(|| "TCG DICE L0->L1->L2 CDI & AliasKey chain verified".to_owned()),
        nv_anti_rollback_ok: nv_policy.nv_anti_rollback_ok,
        nv_anti_rollback_detail: format!(
            "observed NV epoch {} vs minimum required {}",
            nv_policy.observed_nv_epoch, nv_policy.expected_nv_epoch
        ),
        policy_pcr_nv_unsealed: nv_policy.compound_policy_unsealed && policy_seal.key_unsealed,
        policy_pcr_nv_detail: nv_policy
            .error
            .clone()
            .unwrap_or_else(|| "compound PolicyPCR + PolicyNV mission key unsealed".to_owned()),
        secure_boot_passed: audit.secure_boot.passed,
        secure_boot_detail: if audit.secure_boot.passed {
            format!(
                "PK->KEK->db chain verified ({} stages, min_svn={})",
                audit.secure_boot.stage_results.len(),
                audit.secure_boot.effective_min_svn
            )
        } else {
            "UEFI Secure Boot PK/KEK/db/dbx or anti-rollback check failed".to_owned()
        },
        golden_spi_clean,
        golden_spi_detail: if golden_spi_clean {
            format!(
                "SPI image matched golden reference (padding H={:.3} bits/byte)",
                audit.padding_entropy.shannon_entropy
            )
        } else {
            format!(
                "SPI golden diff or padding entropy alert (H={:.3} bits/byte)",
                audit.padding_entropy.shannon_entropy
            )
        },
        isolation_passed: audit.isolation.passed,
        isolation_detail: if audit.isolation.passed {
            format!(
                "zero overlaps across {} domains / {} regions; SMM locked",
                audit.isolation.domains_checked, audit.isolation.regions_checked
            )
        } else {
            format!(
                "Stage-2 EPT / IOMMU / SMM isolation violations ({})",
                audit.isolation.violations.len()
            )
        },
        acpi_pcie_clean: acpi_only_clean,
        acpi_pcie_detail: if acpi_only_clean {
            format!(
                "{}/{} ACPI DMAR active; {} PCIe endpoints ACS/IOMMU verified",
                acpi_pcie_report.dmar_active_count,
                acpi_pcie_report.dmar_units_checked,
                acpi_pcie_report.pcie_devices_checked
            )
        } else {
            format!(
                "ACPI DMAR / PCIe ACS / Option-ROM hardware breach ({} violations)",
                acpi_pcie_report.violations.len()
            )
        },
        boot_guard_profile5,
        boot_guard_detail: format!(
            "Boot Guard Profile-{} (locked={}, nv_epoch_ok={})",
            acpi_pcie_report.boot_guard_profile_code,
            acpi_pcie_report.boot_guard_locked,
            acpi_pcie_report.nv_epoch_ok
        ),
        cvm_verified: cvm_report.passed,
        cvm_detail: if cvm_report.passed {
            format!(
                "{} VCEK signature, TCB, and SHA-384 launch measurement verified",
                cvm_report.architecture
            )
        } else {
            format!(
                "{} attestation failed ({} violations)",
                cvm_report.architecture,
                cvm_report.violations.len()
            )
        },
        sbom_signed_verified: sbom_verified,
        sbom_detail: if sbom_verified {
            format!(
                "{} Ed25519 signature verified ({} components)",
                sbom_summary.schema, sbom_summary.component_count
            )
        } else {
            "firmware SBOM Ed25519 signature verification failed".to_owned()
        },
        observed_score: assurance_score,
    };

    let policy_evaluation = evaluate_policy(input.policy_profile, &evidence);
    let decision = policy_evaluation.decision;

    // Phase 11: Post-Attestation Quantum-Safe Session Key Provisioning (ONLY when ADMITTED!).
    if decision == AdmissionDecision::Admitted && pq_ek_activation.verified {
        let pq_ek_pub = tpm.pq_ek_public_key();
        let (verifier_session, session_ct) = provision_pq_session_key(&pq_ek_pub, &mut pq_rng)?;
        let tpm_session = tpm.decapsulate_pq_session_key(&session_ct)?;
        if verifier_session == tpm_session {
            pq_ek_activation.session_key_provisioned = true;
            pq_ek_activation.session_key_fingerprint_hex =
                Some(hex::encode(tpm_session.fingerprint_sha256()));
            pq_ek_activation.session_confirmation_tag_hex =
                Some(hex::encode(session_ct.key_confirmation_tag));
        }
    }

    let denial_reasons: Vec<String> = policy_evaluation
        .rules
        .iter()
        .filter(|r| r.required && !r.passed)
        .map(|r| format!("[{}] {}", r.rule_id, r.detail))
        .collect();

    Ok(PendingHostAttestation {
        node_id: input.node_id.to_owned(),
        zone: input.zone.to_owned(),
        scenario_id: target_bundle.id,
        scenario_title: target_bundle.title,
        scenario_description: target_bundle.description,
        seed: input.seed,
        decision,
        assurance_score,
        firmware_assurance_score,
        denial_reasons,
        policy_profile: input.policy_profile,
        policy_evaluation,
        tpm_quote,
        policy_seal,
        nv_policy,
        dice_report,
        pq_ek_activation,
        event_log_replay,
        pcr_comparison,
        diverged_pcrs,
        acpi_pcie_report,
        cvm_report,
        sbom_summary,
        hex_diffs: target_bundle.hex_diffs,
        audit,
        record_type: input.record_type.to_owned(),
    })
}

fn evaluate_event_log_replay(
    quote_result: &tpm2_core::Result<tpm2_core::VerifiedQuote>,
    submitted_event_log_bytes: &[u8],
    live_snapshot: &PcrSnapshot,
    quote_composite_sha256: &[u8; 32],
    spoofed_log_supplied: bool,
) -> CoreResult<EventLogReplaySummary> {
    match quote_result {
        Ok(verified_quote) => {
            let audit = audit_event_log_against_snapshot(
                submitted_event_log_bytes,
                verified_quote,
                live_snapshot,
            )?;
            let replay_res = replay_and_verify_with_snapshot(
                submitted_event_log_bytes,
                verified_quote,
                live_snapshot,
            );
            let sha256_matched = ct_eq_sha256(
                &audit.replayed_composite_sha256,
                &audit.quote_composite_sha256,
            );
            let sha384_matched = ct_eq_sha384(
                &audit.replayed_composite_sha384,
                &audit.quote_composite_sha384,
            );
            let mismatched_pcrs: Vec<u32> = audit.diffs.iter().map(|d| d.pcr_index).collect();
            match replay_res {
                Ok(_) => Ok(EventLogReplaySummary {
                    verified: true,
                    status: "MATCHED".to_owned(),
                    events_replayed: audit.events_replayed,
                    sha256_matched,
                    sha384_matched,
                    spoofed_log_supplied,
                    mismatched_pcrs: Vec::new(),
                    replayed_composite_sha256_hex: hex::encode(audit.replayed_composite_sha256),
                    quote_composite_sha256_hex: hex::encode(audit.quote_composite_sha256),
                    detail: format!(
                        "all {} TCG_PCR_EVENT2 records replayed identically across SHA-256 and \
                         SHA-384 banks",
                        audit.events_replayed
                    ),
                }),
                Err(err) => Ok(EventLogReplaySummary {
                    verified: false,
                    status: "SPOOF_DESYNC_DETECTED".to_owned(),
                    events_replayed: audit.events_replayed,
                    sha256_matched,
                    sha384_matched,
                    spoofed_log_supplied,
                    mismatched_pcrs: mismatched_pcrs.clone(),
                    replayed_composite_sha256_hex: hex::encode(audit.replayed_composite_sha256),
                    quote_composite_sha256_hex: hex::encode(audit.quote_composite_sha256),
                    detail: format!(
                        "OS Event Log desynchronized from hardware TPM quote on PCR(s) \
                         {mismatched_pcrs:?}: {err}"
                    ),
                }),
            }
        }
        Err(_) => {
            let detail =
                "Event Log replay blocked because TPM 2.0 quote verification failed".to_owned();
            Ok(EventLogReplaySummary {
                verified: false,
                status: "BLOCKED_INVALID_QUOTE".to_owned(),
                events_replayed: 0,
                sha256_matched: false,
                sha384_matched: false,
                spoofed_log_supplied,
                mismatched_pcrs: Vec::new(),
                replayed_composite_sha256_hex: String::new(),
                quote_composite_sha256_hex: hex::encode(quote_composite_sha256),
                detail,
            })
        }
    }
}

fn build_dice_layers_from_image(image: &SpiFirmwareImage) -> Vec<DiceLayerInput> {
    let mut l0_digests = Vec::new();
    let mut l1_digests = Vec::new();
    let mut l2_digests = Vec::new();
    let mut svns = [u32::MAX; 3];

    for m in &image.modules {
        let digest = m.actual_sha256();
        match m.stage {
            FirmwareStage::SecRom | FirmwareStage::PeiCore => {
                l0_digests.push(digest);
                svns[0] = svns[0].min(m.security_version);
            }
            FirmwareStage::DxeDriver | FirmwareStage::OptionRom | FirmwareStage::Bootloader => {
                l1_digests.push(digest);
                svns[1] = svns[1].min(m.security_version);
            }
            FirmwareStage::OsKernel | FirmwareStage::Initramfs => {
                l2_digests.push(digest);
                svns[2] = svns[2].min(m.security_version);
            }
        }
    }
    for svn in &mut svns {
        if *svn == u32::MAX {
            *svn = image.header.min_security_version;
        }
    }
    let l0 = combine_stage_digests(&l0_digests);
    let l1 = combine_stage_digests(&l1_digests);
    let l2 = combine_stage_digests(&l2_digests);
    standard_boot_layers(l0, l1, l2, svns)
}

fn build_dice_report(
    device_id_pub: &tpm2_core::DicePublicKey,
    golden_chain: &tpm2_core::DiceCertChain,
    live_chain: &tpm2_core::DiceCertChain,
    expected_digests: &[[u8; 32]],
) -> DiceIdentityReport {
    let verify_res = verify_dice_chain(live_chain, device_id_pub, expected_digests);
    let diffs = compare_dice_chains(golden_chain, live_chain);

    let mut layers = Vec::with_capacity(live_chain.layers.len());
    let mut drifted_layers = Vec::new();
    for (idx, cert) in live_chain.layers.iter().enumerate() {
        let diff = diffs.get(idx);
        let (fw_ok, cdi_ok, alias_ok, g_cdi, g_alias) = match diff {
            Some(d) => (
                d.fw_digest_matches,
                d.cdi_matches,
                d.alias_key_matches,
                hex::encode(d.golden_cdi_fingerprint),
                d.golden_alias_pub.to_hex(),
            ),
            None => (
                false,
                false,
                false,
                String::new(),
                String::new(),
            ),
        };
        if !fw_ok || !cdi_ok || !alias_ok {
            drifted_layers.push(cert.layer_name.clone());
        }
        layers.push(DiceLayerSummary {
            layer_index: idx,
            layer_name: cert.layer_name.clone(),
            svn: cert.svn,
            fw_digest_sha256_hex: hex::encode(cert.fw_digest_sha256),
            cdi_fingerprint_hex: hex::encode(cert.cdi_fingerprint),
            golden_cdi_fingerprint_hex: g_cdi,
            issuer_pub_hex: cert.issuer_pub_key.to_hex(),
            alias_pub_hex: cert.subject_pub_key.to_hex(),
            golden_alias_pub_hex: g_alias,
            signature_hex: hex::encode(cert.signature),
            fw_digest_matches: fw_ok,
            cdi_matches: cdi_ok,
            alias_key_matches: alias_ok,
        });
    }

    let leaf_alias_pub_hex = live_chain
        .leaf_alias_pub()
        .as_ref()
        .map(DicePublicKey::to_hex)
        .unwrap_or_default();
    let leaf_cdi_fingerprint_hex = live_chain
        .leaf_cdi_fingerprint()
        .map(hex::encode)
        .unwrap_or_default();

    let (verified, status, error) = match verify_res {
        Ok(_) if drifted_layers.is_empty() => (true, "VERIFIED".to_owned(), None),
        Ok(_) => (
            false,
            "IDENTITY_DRIFT_DETECTED".to_owned(),
            Some(format!("DICE layer drift detected: {drifted_layers:?}")),
        ),
        Err(TpmError::DiceIdentityDrift {
            layer_index,
            layer_name,
        }) => (
            false,
            "IDENTITY_DRIFT_DETECTED".to_owned(),
            Some(format!(
                "DICE identity drift at layer {layer_index} ({layer_name}); downstream CDI & \
                 AliasKeys shifted"
            )),
        ),
        Err(err) => (false, "INVALID_CHAIN".to_owned(), Some(err.to_string())),
    };

    DiceIdentityReport {
        verified,
        status,
        device_id_pub_hex: device_id_pub.to_hex(),
        leaf_alias_pub_hex,
        leaf_cdi_fingerprint_hex,
        layers_verified: layers.len(),
        drifted_layers,
        layers,
        error,
    }
}

fn run_pq_ek_activation(
    tpm: &SoftTpm2,
    seed: u64,
    node_id: &str,
    simulate_fake_aik: bool,
    rng: &mut ChaCha20Rng,
) -> CoreResult<PqEkActivationReport> {
    let pq_ek_pub = tpm.pq_ek_public_key();
    let ek_fingerprint_hex = pq_ek_pub.fingerprint_hex();
    let presented_aik = if simulate_fake_aik {
        let mut raw = Vec::with_capacity(8 + node_id.len());
        raw.extend_from_slice(&seed.to_le_bytes());
        raw.extend_from_slice(node_id.as_bytes());
        let rogue_seed = blake3::derive_key(ROGUE_AIK_KDF_CONTEXT, &raw);
        AikKeyPair::from_secret_bytes(&rogue_seed).verifying_key()
    } else {
        tpm.aik_public_key()
    };

    let bound_aik_name_hex = hex::encode(compute_aik_name(&presented_aik));
    let mut challenge_input = Vec::with_capacity(8 + node_id.len());
    challenge_input.extend_from_slice(&seed.to_le_bytes());
    challenge_input.extend_from_slice(node_id.as_bytes());
    let challenge_secret = blake3::derive_key(PQ_CHALLENGE_KDF_CONTEXT, &challenge_input);

    let blob = make_credential(&pq_ek_pub, &presented_aik, &challenge_secret, rng)?;
    let ml_kem_ciphertext_bytes = blob.ml_kem_ciphertext.len();

    let (verified, status, challenge_matched, error) = match tpm.activate_credential(&blob) {
        Ok(activated) => {
            let matched = ct_eq_bytes(activated.as_bytes(), &challenge_secret);
            if matched {
                (true, "ACTIVATED".to_owned(), true, None)
            } else {
                (
                    false,
                    "REJECTED_CHALLENGE_MISMATCH".to_owned(),
                    false,
                    Some("activated credential secret did not match verifier challenge".to_owned()),
                )
            }
        }
        Err(_) => (
            false,
            "REJECTED_FAKE_AIK".to_owned(),
            false,
            Some(
                "TPM2_ActivateCredential rejected spoofed AIK not resident on hardware EK"
                    .to_owned(),
            ),
        ),
    };

    Ok(PqEkActivationReport {
        algorithm: PQ_EK_ALGORITHM.to_owned(),
        verified,
        status,
        fake_aik_simulated: simulate_fake_aik,
        ek_fingerprint_hex,
        ml_kem_ek_bytes: ML_KEM_1024_EK_LEN,
        ml_kem_ciphertext_bytes,
        x25519_pub_bytes: X25519_KEY_LEN,
        bound_aik_name_hex,
        challenge_matched,
        session_key_provisioned: false,
        session_key_fingerprint_hex: None,
        session_confirmation_tag_hex: None,
        error,
    })
}

fn evaluate_nv_policy(
    tpm: &SoftTpm2,
    nv_blob: &tpm2_core::NvSealedBlob,
    expected_nv_epoch: u64,
    observed_nv_epoch: u64,
) -> CoreResult<NvPolicySummary> {
    let boot_epoch = tpm.nv_read(NV_IDX_BOOT_EPOCH)?;
    let min_svn_counter = tpm.nv_read(NV_IDX_MIN_SVN)?;
    let policy_epoch = tpm.nv_read(NV_IDX_POLICY_EPOCH)?;
    let nv_anti_rollback_ok = observed_nv_epoch >= expected_nv_epoch;

    let counters = tpm
        .nv_snapshot()
        .into_iter()
        .map(|entry| NvCounterSnapshotEntry {
            index: entry.index,
            index_hex: format!("0x{:08x}", entry.index),
            label: entry.label,
            value: entry.value,
        })
        .collect();

    let (compound_policy_unsealed, status, unsealed_fp, error) =
        match tpm.unseal_secret_with_nv_policy(nv_blob) {
            Ok(unsealed) => {
                let fp = hex::encode(blake3::hash(unsealed.as_bytes()).as_bytes());
                (true, "UNSEALED".to_owned(), Some(fp), None)
            }
            Err(TpmError::NvPolicyDenied {
                index,
                min_required,
                observed,
            }) => (
                false,
                "DENIED_NV_ROLLBACK".to_owned(),
                None,
                Some(format!(
                    "TPM2_PolicyNV denied at 0x{index:08x}: observed epoch {observed} < required \
                     {min_required}"
                )),
            ),
            Err(err) => (
                false,
                "DENIED_PCR_MISMATCH".to_owned(),
                None,
                Some(format!("compound PolicyPCR+PolicyNV unseal denied: {err}")),
            ),
        };

    Ok(NvPolicySummary {
        nv_anti_rollback_ok,
        compound_policy_unsealed,
        status,
        nv_index_hex: format!("0x{NV_IDX_POLICY_EPOCH:08x}"),
        boot_epoch,
        min_svn_counter,
        policy_epoch,
        expected_nv_epoch,
        observed_nv_epoch,
        counters,
        unsealed_key_fingerprint_hex: unsealed_fp,
        error,
    })
}

fn build_acpi_pcie_details(
    audit: &FirmwareAuditReport,
    manifest: &firmware_audit::AcpiPcieManifest,
) -> AcpiPcieDetails {
    let report = match &audit.acpi_pcie {
        Some(r) => r.clone(),
        None => firmware_audit::audit_acpi_pcie_bootguard(manifest),
    };
    AcpiPcieDetails {
        passed: report.passed,
        dmar_units_checked: report.dmar_units_checked,
        dmar_active_count: report.dmar_active_count,
        pcie_devices_checked: report.pcie_devices_checked,
        boot_guard_profile: report.boot_guard_profile,
        boot_guard_profile_code: report.boot_guard_profile_code,
        boot_guard_locked: report.boot_guard_locked,
        nv_epoch_ok: report.nv_epoch_ok,
        boot_guard: manifest.boot_guard.clone(),
        dmar_units: manifest.dmar_units.clone(),
        pcie_devices: manifest.pcie_devices.clone(),
        violations: report.violations,
    }
}

fn build_cvm_details(
    audit: &FirmwareAuditReport,
    raw_cvm: &firmware_audit::CvmAttestationReport,
) -> CvmDetails {
    let verified = match &audit.confidential_vm {
        Some(v) => v.clone(),
        None => firmware_audit::CvmVerificationReport {
            passed: false,
            architecture: raw_cvm.architecture,
            chip_id_hex: raw_cvm.chip_id_hex.clone(),
            signature_valid: false,
            nonce_matched: false,
            measurement_matched: false,
            tcb_compliant: false,
            debug_disabled: !raw_cvm.policy_debug_allowed,
            tcb_bootloader_svn: raw_cvm.tcb_bootloader_svn,
            tcb_tee_svn: raw_cvm.tcb_tee_svn,
            tcb_microcode_svn: raw_cvm.tcb_microcode_svn,
            launch_measurement_hex: hex::encode(raw_cvm.launch_measurement_sha384),
            violations: Vec::new(),
        },
    };
    CvmDetails {
        passed: verified.passed,
        architecture: verified.architecture,
        chip_id_hex: verified.chip_id_hex,
        signature_valid: verified.signature_valid,
        nonce_matched: verified.nonce_matched,
        measurement_matched: verified.measurement_matched,
        tcb_compliant: verified.tcb_compliant,
        debug_disabled: verified.debug_disabled,
        policy_debug_allowed: raw_cvm.policy_debug_allowed,
        policy_migrate_ma: raw_cvm.policy_migrate_ma,
        policy_smt_allowed: raw_cvm.policy_smt_allowed,
        tcb_bootloader_svn: verified.tcb_bootloader_svn,
        tcb_tee_svn: verified.tcb_tee_svn,
        tcb_microcode_svn: verified.tcb_microcode_svn,
        launch_measurement_hex: verified.launch_measurement_hex,
        expected_measurement_hex: hex::encode(raw_cvm.expected_measurement_sha384),
        report_data_nonce_hex: hex::encode(raw_cvm.report_data_nonce),
        vcek_pub_key_hex: hex::encode(raw_cvm.vcek_pub_key),
        violations: verified.violations,
    }
}

fn verify_sbom_against_keystore(
    sbom: &firmware_audit::FirmwareSbom,
    keystore: &firmware_audit::SecureBootKeystore,
) -> bool {
    let trusted_key = keystore
        .allowed_db
        .iter()
        .find(|rec| rec.key_id == sbom.signer_key_id);
    match trusted_key {
        Some(rec) => verify_firmware_sbom(sbom, &rec.public_key),
        None => false,
    }
}

fn build_sbom_summary(
    sbom: &firmware_audit::FirmwareSbom,
    signature_verified: bool,
) -> SbomSummary {
    let verified_components = sbom
        .components
        .iter()
        .filter(|c| c.verdict == firmware_audit::StageVerdict::Verified)
        .count();
    let failed_components = sbom.components.len().saturating_sub(verified_components);
    SbomSummary {
        schema: sbom.schema.clone(),
        author: sbom.author.clone(),
        platform_id: sbom.platform_id.clone(),
        component_count: sbom.components.len(),
        verified_components,
        failed_components,
        image_sha256_hex: sbom.image_sha256_hex.clone(),
        image_blake3_hex: sbom.image_blake3_hex.clone(),
        signer_key_id: sbom.signer_key_id.clone(),
        signature_verified,
    }
}

fn count_raw_byte_bit_deltas(golden: &[u8], observed: &[u8]) -> (usize, usize) {
    let min_len = golden.len().min(observed.len());
    let mut changed_bytes = 0usize;
    let mut changed_bits = 0usize;
    for idx in 0..min_len {
        let xor = golden[idx] ^ observed[idx];
        if xor != 0 {
            changed_bytes += 1;
            changed_bits += xor.count_ones() as usize;
        }
    }
    let len_delta = golden.len().abs_diff(observed.len());
    changed_bytes += len_delta;
    changed_bits += len_delta.saturating_mul(8);
    (changed_bytes, changed_bits)
}

fn extend_boot_measurements(
    tpm: &mut SoftTpm2,
    measurements: &[BootMeasurement],
) -> CoreResult<()> {
    for entry in measurements {
        let _ = tpm.extend_digests_with_event(
            entry.pcr_index,
            entry.event_type,
            entry.sha256,
            entry.sha384,
            entry.description.as_bytes().to_vec(),
        )?;
    }
    Ok(())
}

fn encode_claimed_event_log(claimed: &[BootMeasurement]) -> CoreResult<Vec<u8>> {
    let mut events = Vec::with_capacity(claimed.len());
    for entry in claimed {
        events.push(TcgPcrEvent2::from_digests(
            entry.pcr_index,
            entry.event_type,
            entry.sha256,
            entry.sha384,
            entry.description.as_bytes().to_vec(),
        )?);
    }
    Ok(encode_event_log(&events)?)
}

fn build_pcr_comparison(
    golden: &PcrSnapshot,
    live: &PcrSnapshot,
    selection: PcrSelection,
) -> CoreResult<Vec<PcrComparisonEntry>> {
    let indices = selection.indices();
    let mut rows = Vec::with_capacity(indices.len());
    for idx in indices {
        let g256 = golden.read_sha256(idx)?;
        let l256 = live.read_sha256(idx)?;
        let g384 = golden.read_sha384(idx)?;
        let l384 = live.read_sha384(idx)?;
        let sha256_matches = ct_eq_sha256(&g256, &l256);
        let sha384_matches = ct_eq_sha384(&g384, &l384);
        let role = pcr_role_description(idx)?;
        rows.push(PcrComparisonEntry {
            pcr_index: idx,
            role: role.to_owned(),
            golden_sha256_hex: hex::encode(g256),
            live_sha256_hex: hex::encode(l256),
            golden_sha384_hex: hex::encode(g384),
            live_sha384_hex: hex::encode(l384),
            sha256_matches,
            sha384_matches,
            matches_golden: sha256_matches && sha384_matches,
        });
    }
    Ok(rows)
}

fn derive_node_tpm_seed(seed: u64, node_id: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(8 + node_id.len());
    input.extend_from_slice(&seed.to_le_bytes());
    input.extend_from_slice(node_id.as_bytes());
    blake3::derive_key(TPM_SEED_KDF_CONTEXT, &input)
}

fn derive_classified_mission_key(seed: u64, node_id: &str) -> Zeroizing<[u8; 32]> {
    let mut input = Vec::with_capacity(8 + node_id.len());
    input.extend_from_slice(&seed.to_le_bytes());
    input.extend_from_slice(node_id.as_bytes());
    Zeroizing::new(blake3::derive_key(MISSION_KEY_KDF_CONTEXT, &input))
}

fn derive_deterministic_nonce(seed: u64, node_id: &str, scenario_id: &str, round: u64) -> [u8; 32] {
    let mut input = Vec::with_capacity(18 + node_id.len() + scenario_id.len());
    input.extend_from_slice(&seed.to_le_bytes());
    input.extend_from_slice(&round.to_le_bytes());
    input.push(0);
    input.extend_from_slice(node_id.as_bytes());
    input.push(0);
    input.extend_from_slice(scenario_id.as_bytes());
    blake3::derive_key(CHALLENGE_NONCE_KDF_CONTEXT, &input)
}

fn derive_pq_rng(seed: u64, node_id: &str, nonce: &[u8; 32]) -> ChaCha20Rng {
    let mut input = Vec::with_capacity(40 + node_id.len());
    input.extend_from_slice(&seed.to_le_bytes());
    input.extend_from_slice(nonce);
    input.extend_from_slice(node_id.as_bytes());
    let derived = blake3::derive_key(PQ_CRED_RNG_KDF_CONTEXT, &input);
    let mut rng = ChaCha20Rng::from_seed(derived);
    let mut discard = [0u8; 16];
    rng.fill_bytes(&mut discard);
    rng
}

const fn stale_replay_nonce(mut verifier_nonce: [u8; 32]) -> [u8; 32] {
    verifier_nonce[0] ^= 0xFF;
    verifier_nonce[31] ^= 0x5A;
    verifier_nonce
}

/// Returns the default v2.0 fleet size (`16`).
#[must_use]
pub const fn default_fleet_size() -> usize {
    DEFAULT_FLEET_SIZE
}

fn is_acpi_or_pcie_violation(v: &firmware_audit::PlatformHardwareViolation) -> bool {
    matches!(
        v.code.as_str(),
        "ACPI_DMAR_DISABLED"
            | "ACPI_INTR_REMAP_DISABLED"
            | "PCIE_DMA_UNMAPPED"
            | "PCIE_ACS_DISABLED"
            | "PCIE_HOTPLUG_DMA_EXPOSED"
            | "PCIE_UNSIGNED_OPROM"
    )
}
