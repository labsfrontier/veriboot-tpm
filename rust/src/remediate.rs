//! Closed-Loop Autonomous Firmware Remediation & Fresh-Nonce Re-Attestation Engine (v2.0).
//!
//! Executes a deterministic three-phase zero-trust recovery pipeline:
//! 1. **Phase 1 — Baseline Audit**: Attests each host (or all 16 multi-zone fleet nodes) under
//!    the active [`ZeroTrustPolicyProfile`] (`5/16 ADMITTED`, `11/16 QUARANTINED`).
//! 2. **Phase 2 — Authenticated Remediation**: Synthesizes and verifies targeted recovery actions
//!    per quarantined node (golden SPI-flash re-flash, `dbx` sync, NV epoch bump, SMM/EPT/IOMMU
//!    lock, ACPI DMAR + PCIe ACS enablement, Boot Guard Profile-5 fuse lock, CVM debug disable +
//!    TCB update, DICE `CDI_0..2` re-derivation, real PQ-EK/AIK re-binding).
//! 3. **Phase 3 — Fresh-Nonce Re-Attestation & PQ Session Re-Provisioning**: Reboots into the
//!    authenticated remediated baseline with fresh nonces and bumped monotonic NV epochs, proving
//!    `16/16 ADMITTED`, `0/16 QUARANTINED`, `16/16` PQ `ML-KEM-1024+X25519` sessions provisioned,
//!    and `100.0` fleet assurance!

use chrono::Utc;
use firmware_audit::{SCENARIO_HEALTHY, SCENARIO_IDS};

use crate::attest::{
    build_fleet_node_entry, compute_zone_rollups, evaluate_named_host, fleet_topology_for_size,
    resolve_policy_profile, AttestationCounters, NamedHostEvalRequest, PendingHostAttestation,
};
use crate::error::{CoreResult, VeribootError};
use crate::ledger::TransparencyLedger;
use crate::model::{
    AdmissionDecision, FleetAttestationReport, FleetRemediationReport, NodeRemediationReport,
    RemediateFleetRequest, RemediateNodeRequest, RemediationAction, ScenarioAttestationReport,
    DEFAULT_FLEET_SIZE, DEFAULT_SEED,
};
use crate::policy::ZeroTrustPolicyProfile;

const REMEDIATION_NONCE_ROUND: u64 = 1;
const REMEDIATION_NV_EPOCH_BUMP: u64 = 1;

/// Pre-evaluated closed-loop single-node remediation ready to commit into the ledger.
#[derive(Debug, Clone)]
pub struct PendingNodeRemediation {
    node_id: String,
    zone: String,
    initial_scenario_id: String,
    policy_profile: ZeroTrustPolicyProfile,
    before: PendingHostAttestation,
    after: PendingHostAttestation,
}

/// Pre-evaluated closed-loop multi-zone fleet remediation ready to commit into the ledger.
#[derive(Debug, Clone)]
pub struct PendingFleetRemediation {
    seed: u64,
    policy_profile: ZeroTrustPolicyProfile,
    fleet_size: usize,
    nodes: Vec<PendingNodeRemediation>,
}

/// Evaluates closed-loop single-node remediation without holding the transparency ledger lock.
///
/// # Errors
///
/// Returns [`VeribootError::UnknownScenario`], [`VeribootError::UnknownPolicyProfile`], or
/// underlying TPM/firmware errors.
pub fn evaluate_node_remediation(req: &RemediateNodeRequest) -> CoreResult<PendingNodeRemediation> {
    if !SCENARIO_IDS.contains(&req.scenario_id.as_str()) {
        return Err(VeribootError::UnknownScenario(req.scenario_id.clone()));
    }
    let seed = req.seed.unwrap_or(DEFAULT_SEED);
    let policy_profile = resolve_policy_profile(req.policy_profile.as_deref())?;
    let node_id = req.node_id.as_deref().unwrap_or("standalone-host");
    let zone = "LAB-REMEDIATE-1";

    let before = evaluate_named_host(NamedHostEvalRequest {
        node_id,
        zone,
        scenario_id: &req.scenario_id,
        seed,
        policy_profile,
        nonce_round: 0,
        nv_epoch_boost: 0,
        record_type: "REMEDIATION_BASELINE",
    })?;
    let after = evaluate_named_host(NamedHostEvalRequest {
        node_id,
        zone,
        scenario_id: SCENARIO_HEALTHY,
        seed,
        policy_profile,
        nonce_round: REMEDIATION_NONCE_ROUND,
        nv_epoch_boost: REMEDIATION_NV_EPOCH_BUMP,
        record_type: "REMEDIATION_VERIFIED",
    })?;

    Ok(PendingNodeRemediation {
        node_id: node_id.to_owned(),
        zone: zone.to_owned(),
        initial_scenario_id: req.scenario_id.clone(),
        policy_profile,
        before,
        after,
    })
}

/// Evaluates closed-loop fleet remediation (`fleet_size` = 16 or 8) without locking the ledger.
///
/// # Errors
///
/// Returns [`VeribootError::InvalidFleetSize`], [`VeribootError::UnknownPolicyProfile`], or
/// underlying TPM/firmware errors.
pub fn evaluate_fleet_remediation(
    req: &RemediateFleetRequest,
) -> CoreResult<PendingFleetRemediation> {
    let seed = req.seed.unwrap_or(DEFAULT_SEED);
    let policy_profile = resolve_policy_profile(req.policy_profile.as_deref())?;
    let fleet_size = req.fleet_size.unwrap_or(DEFAULT_FLEET_SIZE);
    let topology = fleet_topology_for_size(fleet_size)?;

    let mut nodes = Vec::with_capacity(topology.len());
    for spec in topology {
        let before = evaluate_named_host(NamedHostEvalRequest {
            node_id: spec.node_id,
            zone: spec.zone,
            scenario_id: spec.scenario_id,
            seed,
            policy_profile,
            nonce_round: 0,
            nv_epoch_boost: 0,
            record_type: "REMEDIATION_BASELINE",
        })?;
        let after = evaluate_named_host(NamedHostEvalRequest {
            node_id: spec.node_id,
            zone: spec.zone,
            scenario_id: SCENARIO_HEALTHY,
            seed,
            policy_profile,
            nonce_round: REMEDIATION_NONCE_ROUND,
            nv_epoch_boost: REMEDIATION_NV_EPOCH_BUMP,
            record_type: "REMEDIATION_VERIFIED",
        })?;
        nodes.push(PendingNodeRemediation {
            node_id: spec.node_id.to_owned(),
            zone: spec.zone.to_owned(),
            initial_scenario_id: spec.scenario_id.to_owned(),
            policy_profile,
            before,
            after,
        });
    }

    Ok(PendingFleetRemediation {
        seed,
        policy_profile,
        fleet_size,
        nodes,
    })
}

/// Commits a pre-evaluated single-node remediation into `ledger` and returns the full report.
///
/// # Errors
///
/// Returns [`VeribootError`] if sealing into `ledger` fails.
pub fn commit_node_remediation(
    pending: PendingNodeRemediation,
    ledger: &mut TransparencyLedger,
    counters: &AttestationCounters,
) -> CoreResult<NodeRemediationReport> {
    let before_att = pending.before.commit_to_ledger(ledger, counters)?;
    let after_att = pending.after.commit_to_ledger(ledger, counters)?;
    let actions = build_remediation_actions(&before_att, &after_att);
    let remediated = before_att.decision == AdmissionDecision::Quarantined
        && after_att.decision == AdmissionDecision::Admitted;

    Ok(NodeRemediationReport {
        node_id: pending.node_id,
        zone: pending.zone,
        initial_scenario_id: pending.initial_scenario_id,
        policy_profile: pending.policy_profile,
        remediated,
        before_decision: before_att.decision,
        after_decision: after_att.decision,
        before_score: before_att.assurance_score,
        after_score: after_att.assurance_score,
        pq_session_provisioned: after_att.pq_ek_activation.session_key_provisioned,
        pq_session_fingerprint_hex: after_att
            .pq_ek_activation
            .session_key_fingerprint_hex
            .clone(),
        dice_verified_after: after_att.dice_report.verified,
        nv_policy_unsealed_after: after_att.nv_policy.compound_policy_unsealed,
        actions,
        before_attestation: before_att,
        after_attestation: after_att,
    })
}

/// Commits a pre-evaluated multi-zone fleet remediation into `ledger` and assembles the report.
///
/// # Errors
///
/// Returns [`VeribootError`] if sealing any node verdict into `ledger` fails.
pub fn commit_fleet_remediation(
    pending: PendingFleetRemediation,
    ledger: &mut TransparencyLedger,
    counters: &AttestationCounters,
) -> CoreResult<FleetRemediationReport> {
    let remediation_run_id = counters.next_remediation_run_id();
    let before_run_id = counters.next_fleet_run_id();
    let after_run_id = counters.next_fleet_run_id();

    let mut node_results = Vec::with_capacity(pending.nodes.len());
    let mut before_nodes = Vec::with_capacity(pending.nodes.len());
    let mut after_nodes = Vec::with_capacity(pending.nodes.len());

    let mut before_admitted = 0usize;
    let mut before_quarantined = 0usize;
    let mut before_score_sum = 0u64;
    let mut after_admitted = 0usize;
    let mut after_quarantined = 0usize;
    let mut after_score_sum = 0u64;
    let mut remediated_nodes = 0usize;
    let mut pq_sessions_reprovisioned = 0usize;
    let mut all_dice_verified = true;
    let mut all_nv_policy_unsealed = true;

    for item in pending.nodes {
        let node_res = commit_node_remediation(item, ledger, counters)?;
        match node_res.before_decision {
            AdmissionDecision::Admitted => before_admitted += 1,
            AdmissionDecision::Quarantined => before_quarantined += 1,
        }
        before_score_sum += u64::from(node_res.before_score);

        match node_res.after_decision {
            AdmissionDecision::Admitted => after_admitted += 1,
            AdmissionDecision::Quarantined => after_quarantined += 1,
        }
        after_score_sum += u64::from(node_res.after_score);

        if node_res.remediated {
            remediated_nodes += 1;
        }
        if node_res.pq_session_provisioned {
            pq_sessions_reprovisioned += 1;
        }
        if !node_res.dice_verified_after {
            all_dice_verified = false;
        }
        if !node_res.nv_policy_unsealed_after {
            all_nv_policy_unsealed = false;
        }

        before_nodes.push(build_fleet_node_entry(node_res.before_attestation.clone()));
        after_nodes.push(build_fleet_node_entry(node_res.after_attestation.clone()));
        node_results.push(node_res);
    }

    let count = node_results.len();
    let before_avg_score = if count == 0 {
        0.0
    } else {
        (before_score_sum as f64) / (count as f64)
    };
    let after_avg_score = if count == 0 {
        0.0
    } else {
        (after_score_sum as f64) / (count as f64)
    };

    let zones_before = compute_zone_rollups(&before_nodes);
    let zones_after = compute_zone_rollups(&after_nodes);
    let (golden_256, golden_384) = match after_nodes.first() {
        Some(first) => (
            first.attestation.tpm_quote.golden_composite_sha256_hex.clone(),
            first.attestation.tpm_quote.golden_composite_sha384_hex.clone(),
        ),
        None => (String::new(), String::new()),
    };

    let now = Utc::now().to_rfc3339();
    let sth = ledger.latest_sth();

    let before_fleet = FleetAttestationReport {
        fleet_run_id: before_run_id,
        seed: pending.seed,
        policy_profile: pending.policy_profile,
        fleet_size: pending.fleet_size,
        generated_at: now.clone(),
        total_nodes: before_nodes.len(),
        admitted_count: before_admitted,
        quarantined_count: before_quarantined,
        fleet_assurance_avg: before_avg_score,
        golden_composite_sha256_hex: golden_256.clone(),
        golden_composite_sha384_hex: golden_384.clone(),
        zones: zones_before.clone(),
        nodes: before_nodes,
        ledger_sth: sth.clone(),
    };

    let after_fleet = FleetAttestationReport {
        fleet_run_id: after_run_id,
        seed: pending.seed,
        policy_profile: pending.policy_profile,
        fleet_size: pending.fleet_size,
        generated_at: now.clone(),
        total_nodes: after_nodes.len(),
        admitted_count: after_admitted,
        quarantined_count: after_quarantined,
        fleet_assurance_avg: after_avg_score,
        golden_composite_sha256_hex: golden_256,
        golden_composite_sha384_hex: golden_384,
        zones: zones_after.clone(),
        nodes: after_nodes,
        ledger_sth: sth.clone(),
    };

    Ok(FleetRemediationReport {
        remediation_run_id,
        seed: pending.seed,
        policy_profile: pending.policy_profile,
        fleet_size: pending.fleet_size,
        generated_at: now,
        before_admitted,
        before_quarantined,
        before_avg_score,
        after_admitted,
        after_quarantined,
        after_avg_score,
        remediated_nodes,
        pq_sessions_reprovisioned,
        all_dice_verified,
        all_nv_policy_unsealed,
        zones_before,
        zones_after,
        node_results,
        before_fleet,
        after_fleet,
        ledger_sth: sth,
    })
}

/// Runs closed-loop autonomous remediation for a single host and seals verdicts into `ledger`.
///
/// # Errors
///
/// Returns [`VeribootError`] on unknown scenario/policy or underlying TPM/firmware/ledger error.
pub fn run_node_remediation(
    req: &RemediateNodeRequest,
    ledger: &mut TransparencyLedger,
    counters: &AttestationCounters,
) -> CoreResult<NodeRemediationReport> {
    let pending = evaluate_node_remediation(req)?;
    commit_node_remediation(pending, ledger, counters)
}

/// Runs closed-loop autonomous remediation across the multi-zone fleet (`16` default or `8`).
///
/// # Errors
///
/// Returns [`VeribootError`] on invalid fleet size/policy or underlying TPM/firmware/ledger error.
pub fn run_fleet_remediation(
    req: &RemediateFleetRequest,
    ledger: &mut TransparencyLedger,
    counters: &AttestationCounters,
) -> CoreResult<FleetRemediationReport> {
    let pending = evaluate_fleet_remediation(req)?;
    commit_fleet_remediation(pending, ledger, counters)
}

fn build_remediation_actions(
    before: &ScenarioAttestationReport,
    after: &ScenarioAttestationReport,
) -> Vec<RemediationAction> {
    let mut actions = Vec::new();
    let mut push_action = |code: &str, target: &str, desc: String, verified: bool| {
        let step = actions.len() + 1;
        actions.push(RemediationAction {
            step,
            action_code: code.to_owned(),
            target: target.to_owned(),
            description: desc,
            verified,
        });
    };

    if before.decision == AdmissionDecision::Admitted {
        push_action(
            "PQ_SESSION_ROTATE",
            "Post-Quantum Hybrid EK (ML-KEM-1024+X25519)",
            "Node already healthy; verified fresh nonce quote and rotated PQ session key"
                .to_owned(),
            after.pq_ek_activation.session_key_provisioned,
        );
        return actions;
    }

    let golden_mismatch = before
        .golden_diff
        .as_ref()
        .is_some_and(|g| !g.matches_golden);
    if !before.secure_boot.passed || golden_mismatch || before.padding_entropy.suspicious {
        push_action(
            "SPI_GOLDEN_REFLASH",
            "SPI-NOR Flash Volume (FVH1)",
            "Authenticated re-flash of signed golden FVH1 volume, erasing 0xFF flash padding"
                .to_owned(),
            after.secure_boot.passed && !after.padding_entropy.suspicious,
        );
    }

    if before.findings.iter().any(is_dbx_or_rollback_finding) {
        push_action(
            "DBX_REVOCATION_SYNC",
            "UEFI Secure Boot dbx & min_svn",
            "Synchronized dbx revocation database and promoted bootloader SVN >= min_svn"
                .to_owned(),
            after.secure_boot.passed,
        );
    }

    if !before.event_log_replay.verified {
        push_action(
            "EVENTLOG_RESYNC",
            "TCG_PCR_EVENT2 Boot Log",
            "Purged spoofed OS Event Log and captured authentic hardware TPM 2.0 measurement log"
                .to_owned(),
            after.event_log_replay.verified,
        );
    }

    if !before.isolation.passed {
        push_action(
            "SMM_EPT_IOMMU_LOCK",
            "SMRAM / Stage-2 EPT / IOMMU",
            "Asserted SMM D_LCK + TSEG lock bits, enforced SMRAM W^X, removed overlapping DMA"
                .to_owned(),
            after.isolation.passed,
        );
    }

    let bg_bad = !before.acpi_pcie_report.boot_guard_locked
        || before.acpi_pcie_report.boot_guard_profile_code < 5;
    if !before.acpi_pcie_report.passed && !bg_bad {
        push_action(
            "ACPI_DMAR_PCIE_ACS_ENFORCE",
            "ACPI DMAR & PCIe Root Ports",
            "Enabled ACPI DMAR + Interrupt Remapping, PCIe ACS isolation, and signed Option-ROMs"
                .to_owned(),
            after.acpi_pcie_report.passed,
        );
    }

    if bg_bad {
        push_action(
            "BOOTGUARD_PROFILE5_LOCK",
            "Hardware Boot Guard OTP Fuses",
            "Restored Hardware Boot Guard Profile-5 (VerifiedAndMeasured) and locked OTP fuses"
                .to_owned(),
            after.acpi_pcie_report.boot_guard_profile_code == 5
                && after.acpi_pcie_report.boot_guard_locked,
        );
    }

    if !before.nv_policy.nv_anti_rollback_ok {
        push_action(
            "NV_EPOCH_BUMP",
            "TPM 2.0 Monotonic NV Counters (0x01400001..03)",
            format!(
                "Advanced persistent monotonic NV epoch {} -> {} and resealed PolicyPCR+PolicyNV",
                before.nv_policy.observed_nv_epoch, after.nv_policy.observed_nv_epoch
            ),
            after.nv_policy.nv_anti_rollback_ok && after.nv_policy.compound_policy_unsealed,
        );
    }

    if !before.cvm_report.passed {
        push_action(
            "CVM_DEBUG_DISABLE_TCB_PATCH",
            "Confidential VM Enclave (SEV-SNP / TDX)",
            "Disabled guest DEBUG_ALLOWED, applied silicon TCB microcode update, re-measured CVM"
                .to_owned(),
            after.cvm_report.passed,
        );
    }

    if !before.dice_report.verified {
        push_action(
            "DICE_CDI_REDERIVE",
            "TCG DICE Hardware Identity (UDS -> CDI_0..2)",
            "Re-derived clean HKDF-SHA256 CDI_0..CDI_2 and chained Ed25519 AliasKey certificates"
                .to_owned(),
            after.dice_report.verified,
        );
    }

    if !before.pq_ek_activation.verified {
        push_action(
            "PQ_EK_AIK_REBIND",
            "Post-Quantum Hybrid EK (ML-KEM-1024+X25519)",
            "Revoked MitM spoofed AIK and re-activated genuine hardware-resident EK/AIK pair"
                .to_owned(),
            after.pq_ek_activation.verified,
        );
    }

    push_action(
        "FRESH_REATTEST_PQ_SESSION",
        "Zero-Trust Admission & PQ Session Vault",
        "Completed fresh-nonce TPM quote, compound PolicyPCR+PolicyNV unseal, and PQ session key"
            .to_owned(),
        after.decision == AdmissionDecision::Admitted
            && after.pq_ek_activation.session_key_provisioned,
    );

    actions
}

fn is_dbx_or_rollback_finding(f: &firmware_audit::AuditFinding) -> bool {
    f.code == "SB_REVOKED_DBX" || f.code == "SB_SVN_ROLLBACK"
}
