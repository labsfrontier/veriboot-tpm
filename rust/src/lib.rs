#![forbid(unsafe_code)]
//! `veriboot-core` v2.0 — Unified Silicon-to-Cloud Measured Boot, TPM 2.0 Quote / TCG DICE /
//! Post-Quantum `ML-KEM-1024 + X25519` Hybrid EK / Monotonic NV `PolicyPCR + PolicyNV`,
//! Firmware-Audit v2.0, Declarative Zero-Trust Policy Engine, Closed-Loop Autonomous Fleet
//! Remediation, RFC 6962 BLAKE3/Ed25519 Transparency Ledger, CLI, and Async Axum HTTP/SSE Daemon
//! (**Author: LIMITLESS (Barbu Mario-Mihael)**).
//!
//! Unites two `#![forbid(unsafe_code)]`, zero-unwrap defensive crates:
//! - [`tpm2_core`]: Strict `#![no_std]` TPM 2.0 Root-of-Trust emulator (`SoftTpm2`), dual-bank
//!   `PCR[0..23]`, canonical 174B `TPMS_ATTEST` quote verification, TCG DICE `UDS -> CDI_0..2 ->
//!   AliasKey` identity chains, NIST FIPS 203 `ML-KEM-1024 + X25519` `MakeCredential` /
//!   `ActivateCredential` + PQ session provisioning, persistent monotonic NV counters, compound
//!   `PolicyPCR + PolicyNV` sealing, and binary `TCG_PCR_EVENT2` replay verification.
//! - [`firmware_audit`]: `FVH1` SPI-flash volume codec, `PK -> KEK -> db / dbx` Secure Boot &
//!   anti-rollback verifier, Stage-2 EPT / IOMMU / SMM isolation verifier, ACPI DMAR / PCIe ACS /
//!   Boot Guard Profile-5 auditor, Confidential VM (`SEV-SNP` / `Intel TDX`) VCEK verifier, signed
//!   canonical SBOM (`veriboot-sbom-v2`), and byte-level `forensic_hex_diff`.
//!
//! # Quick Start
//!
//! ```
//! use veriboot_core::{
//!     attest_scenario, AdmissionDecision, AttestScenarioRequest, AttestationCounters,
//!     TransparencyLedger, DEFAULT_SEED,
//! };
//!
//! # fn main() -> veriboot_core::CoreResult<()> {
//! let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
//! let counters = AttestationCounters::default();
//! let report = attest_scenario(
//!     &AttestScenarioRequest {
//!         scenario_id: "healthy-measured-boot".to_owned(),
//!         seed: Some(DEFAULT_SEED),
//!         nonce_hex: None,
//!         simulate_nonce_replay: false,
//!         policy_profile: None,
//!     },
//!     &mut ledger,
//!     &counters,
//! )?;
//! assert_eq!(report.decision, AdmissionDecision::Admitted);
//! assert_eq!(report.assurance_score, 100);
//! assert!(report.dice_report.verified);
//! assert!(report.pq_ek_activation.session_key_provisioned);
//! assert!(report.nv_policy.compound_policy_unsealed);
//! assert!(ledger.verify_full().valid);
//! # Ok(())
//! # }
//! ```

pub mod api;
pub mod attest;
pub mod error;
pub mod ledger;
pub mod model;
pub mod policy;
pub mod remediate;

pub use api::{build_router, serve, AppState};
pub use attest::{
    attest_scenario, audit_custom_spi_image, build_fleet_node_entry, commit_fleet_nodes,
    commit_fleet_nodes_with_options, compute_zone_rollups, default_fleet_size,
    evaluate_fleet_nodes, evaluate_fleet_nodes_with_options, evaluate_named_host,
    evaluate_scenario_request, export_scenario_sbom, fleet_topology_for_size, list_scenarios,
    measured_boot_pcr_selection, recommended_remediation_plan, resolve_policy_profile,
    run_fleet_attestation, run_fleet_attestation_with_options, AttestationCounters, FleetNodeSpec,
    NamedHostEvalRequest, PendingHostAttestation, CLASSIFIED_FLEET_TOPOLOGY,
    CLASSIFIED_FLEET_TOPOLOGY_16,
};
pub use error::{ApiErrorResponse, CoreResult, VeribootError};
pub use ledger::{
    build_consistency_proof, build_inclusion_proof, compute_merkle_root, ct_hash_eq, hash_empty,
    hash_leaf, hash_node, verify_consistency_proof, verify_inclusion_proof, verify_sth_signature,
    LedgerSigner, LedgerVerdictPayload, TransparencyLedger, LEAF_DOMAIN_PREFIX, NODE_DOMAIN_PREFIX,
    STH_SIGNATURE_DOMAIN,
};
pub use model::{
    parse_nonce_hex, parse_spi_image_hex, AcpiPcieDetails, AdmissionDecision, AttestFleetRequest,
    AttestScenarioRequest, CustomSpiAuditRequest, CustomSpiAuditResponse, CvmDetails,
    DiceIdentityReport, DiceLayerSummary, EventLogReplaySummary, FirmwareImageMeta,
    FleetAttestationReport, FleetNodeAttestation, FleetRemediationReport, HealthResponse,
    LedgerEntrySummary, LedgerSealReceipt, LedgerVerificationReport, MerkleConsistencyProof,
    MerkleInclusionProof, NodeRemediationReport, NvCounterSnapshotEntry, NvPolicySummary,
    PcrComparisonEntry, PolicySealSummary, PqEkActivationReport, RemediateFleetRequest,
    RemediateNodeRequest, RemediationAction, ResetResponse, SbomEndpointResponse, SbomSummary,
    ScenarioAttestationReport, ScenarioDescriptor, ScenariosListResponse, SignedTreeHead,
    SseEventPayload, TpmQuoteSummary, ZoneRollup, AUTHOR_ATTRIBUTION, DEFAULT_FLEET_SIZE,
    DEFAULT_SEED, MAX_CUSTOM_SPI_BYTES, MISSION_KEY_SEAL_LABEL, NV_MISSION_KEY_SEAL_LABEL,
    PQ_EK_ALGORITHM, SERVICE_NAME, SERVICE_VERSION,
};
pub use policy::{
    evaluate_policy, list_policy_profiles, parse_policy_profile, PoliciesListResponse,
    PolicyEvaluation, PolicyEvidence, PolicyProfileDescriptor, PolicyRuleResult,
    ZeroTrustPolicyProfile,
};
pub use remediate::{
    commit_fleet_remediation, commit_node_remediation, evaluate_fleet_remediation,
    evaluate_node_remediation, run_fleet_remediation, run_node_remediation,
    PendingFleetRemediation, PendingNodeRemediation,
};
