#![forbid(unsafe_code)]
//! Comprehensive v2.0 Silicon-to-Cloud end-to-end integration tests covering all 12 scenarios,
//! Declarative Zero-Trust Policy profiles, TCG DICE CDI identity drift, Post-Quantum
//! `ML-KEM-1024 + X25519` EK/AIK credential activation & session provisioning, persistent
//! monotonic NV counters + compound `PolicyPCR + PolicyNV` sealing, ACPI DMAR / PCIe ACS /
//! Boot Guard Profile-5, Confidential VM (`SEV-SNP`), Signed Firmware SBOM & Custom SPI-Flash
//! Hex Audit, 16-Node 4-Zone Fleet, Closed-Loop Autonomous Remediation, v2.0 HTTP/SSE endpoints,
//! and new CLI subcommands.

use std::process::Command;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use firmware_audit::{
    build_scenario, AssuranceVerdict, SCENARIO_BOOTGUARD_DOWNGRADE, SCENARIO_CVM_DEBUG_LEAK,
    SCENARIO_DICE_IDENTITY_DRIFT, SCENARIO_FAKE_AIK_SPOOF, SCENARIO_HEALTHY, SCENARIO_IDS,
    SCENARIO_PCIE_DMA_ACS_BYPASS, SCENARIO_SUPPLY_CHAIN_MULTI,
};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use veriboot_core::{
    attest_scenario, audit_custom_spi_image, build_router, export_scenario_sbom,
    parse_policy_profile, run_fleet_attestation_with_options, run_fleet_remediation,
    run_node_remediation, AdmissionDecision, ApiErrorResponse, AppState, AttestScenarioRequest,
    AttestationCounters, CoreResult, CustomSpiAuditRequest, CustomSpiAuditResponse,
    FleetAttestationReport, FleetRemediationReport, HealthResponse, NodeRemediationReport,
    PoliciesListResponse, PolicyEvaluation, RemediateFleetRequest, RemediateNodeRequest,
    SbomEndpointResponse, ScenarioAttestationReport, ScenariosListResponse, SseEventPayload,
    TransparencyLedger, VeribootError, ZeroTrustPolicyProfile, AUTHOR_ATTRIBUTION, DEFAULT_SEED,
    MAX_CUSTOM_SPI_BYTES, PQ_EK_ALGORITHM,
};

fn test_err(msg: impl Into<String>) -> VeribootError {
    VeribootError::Server(msg.into())
}

fn has_failed_rule(eval: &PolicyEvaluation, rule_id: &str) -> bool {
    eval.failed_rule_ids.iter().any(|id| id == rule_id)
}

fn count_required_rules(eval: &PolicyEvaluation) -> usize {
    eval.rules.iter().filter(|r| r.required).count()
}

async fn req_json(
    router: axum::Router,
    method: Method,
    uri: &str,
    body: Option<String>,
) -> CoreResult<(StatusCode, Vec<u8>)> {
    let mut builder = Request::builder().method(method).uri(uri);
    let payload = match body {
        Some(json) => {
            builder = builder.header("content-type", "application/json");
            Body::from(json)
        }
        None => Body::empty(),
    };
    let req = builder
        .body(payload)
        .map_err(|err| test_err(format!("build request failed: {err}")))?;
    let resp = router
        .oneshot(req)
        .await
        .map_err(|err| test_err(format!("router oneshot failed: {err}")))?;
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|err| test_err(format!("read body failed: {err}")))?
        .to_bytes()
        .to_vec();
    Ok((status, bytes))
}

fn attest_one(
    scenario_id: &str,
    policy_profile: Option<&str>,
) -> CoreResult<ScenarioAttestationReport> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    attest_scenario(
        &AttestScenarioRequest {
            scenario_id: scenario_id.to_owned(),
            seed: Some(DEFAULT_SEED),
            nonce_hex: None,
            simulate_nonce_replay: false,
            policy_profile: policy_profile.map(str::to_owned),
        },
        &mut ledger,
        &counters,
    )
}

#[test]
fn v2_all_twelve_scenarios_verified_with_zero_false_admissions() -> CoreResult<()> {
    let mut admitted = 0usize;
    let mut quarantined = 0usize;

    for &scenario_id in &SCENARIO_IDS {
        let report = attest_one(scenario_id, None)?;
        assert_eq!(report.scenario_id, scenario_id);
        assert_eq!(
            report.policy_profile,
            ZeroTrustPolicyProfile::ClassifiedTopSecret
        );
        assert!(report.sbom_summary.signature_verified);
        assert_eq!(report.sbom_summary.schema, "veriboot-sbom-v2");
        assert_eq!(report.sbom_summary.author, AUTHOR_ATTRIBUTION);

        if scenario_id == SCENARIO_HEALTHY {
            assert_eq!(report.decision, AdmissionDecision::Admitted);
            assert_eq!(report.assurance_score, 100);
            assert!(report.policy_evaluation.passed);
            assert!(report.pq_ek_activation.session_key_provisioned);
            admitted += 1;
        } else {
            assert_eq!(report.decision, AdmissionDecision::Quarantined);
            assert!(!report.policy_evaluation.passed);
            assert!(!report.policy_evaluation.failed_rule_ids.is_empty());
            assert!(!report.pq_ek_activation.session_key_provisioned);
            quarantined += 1;
        }
    }

    assert_eq!(admitted, 1);
    assert_eq!(quarantined, 11);
    Ok(())
}

#[test]
fn v2_healthy_boot_provisions_pq_session_dice_and_compound_nv_policy() -> CoreResult<()> {
    let report = attest_one(SCENARIO_HEALTHY, None)?;

    assert_eq!(report.decision, AdmissionDecision::Admitted);
    assert!(report.dice_report.verified);
    assert_eq!(report.dice_report.status, "VERIFIED");
    assert_eq!(report.dice_report.layers_verified, 3);
    assert!(report.dice_report.drifted_layers.is_empty());

    assert!(report.pq_ek_activation.verified);
    assert_eq!(report.pq_ek_activation.algorithm, PQ_EK_ALGORITHM);
    assert_eq!(report.pq_ek_activation.ml_kem_ek_bytes, 1568);
    assert_eq!(report.pq_ek_activation.ml_kem_ciphertext_bytes, 1568);
    assert_eq!(report.pq_ek_activation.x25519_pub_bytes, 32);
    assert!(report.pq_ek_activation.challenge_matched);
    assert!(report.pq_ek_activation.session_key_provisioned);
    let pq = &report.pq_ek_activation;
    assert!(pq.session_key_fingerprint_hex.is_some());
    assert!(pq.session_confirmation_tag_hex.is_some());

    assert!(report.nv_policy.nv_anti_rollback_ok);
    assert!(report.nv_policy.compound_policy_unsealed);
    assert_eq!(report.nv_policy.status, "UNSEALED");
    assert_eq!(report.nv_policy.counters.len(), 3);

    assert!(report.acpi_pcie_report.passed);
    assert_eq!(report.acpi_pcie_report.boot_guard_profile_code, 5);
    assert!(report.acpi_pcie_report.boot_guard_locked);
    assert!(report.cvm_report.passed);
    assert!(report.cvm_report.debug_disabled);
    assert!(report.cvm_report.tcb_compliant);
    assert!(report.hex_diffs.is_empty());
    Ok(())
}

#[test]
fn v2_scenario_pcie_dma_acs_bypass_caught_by_dmar_and_policy_engine() -> CoreResult<()> {
    let report = attest_one(SCENARIO_PCIE_DMA_ACS_BYPASS, None)?;
    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert_eq!(report.assurance_score, 0);
    assert!(!report.acpi_pcie_report.passed);
    assert!(!report.acpi_pcie_report.dmar_units.is_empty());
    assert!(!report.acpi_pcie_report.pcie_devices.is_empty());
    assert!(report.acpi_pcie_report.violations.len() >= 5);
    assert!(has_failed_rule(&report.policy_evaluation, "ACPI_DMAR_PCIE_ACS_CLEAN"));
    Ok(())
}

#[test]
fn v2_scenario_bootguard_downgrade_triggers_compound_policy_nv_denial() -> CoreResult<()> {
    let report = attest_one(SCENARIO_BOOTGUARD_DOWNGRADE, None)?;
    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert_eq!(report.assurance_score, 30);
    assert_eq!(report.acpi_pcie_report.boot_guard_profile_code, 0);
    assert!(!report.acpi_pcie_report.boot_guard_locked);
    assert!(!report.nv_policy.nv_anti_rollback_ok);
    assert!(!report.nv_policy.compound_policy_unsealed);
    assert_eq!(report.nv_policy.status, "DENIED_NV_ROLLBACK");
    assert!(report.nv_policy.observed_nv_epoch < report.nv_policy.expected_nv_epoch);
    let eval = &report.policy_evaluation;
    assert!(has_failed_rule(eval, "NV_ANTI_ROLLBACK_VERIFIED"));
    assert!(has_failed_rule(eval, "BOOT_GUARD_PROFILE_5"));
    Ok(())
}

#[test]
fn v2_scenario_cvm_debug_enclave_leak_catches_debug_tcb_and_launch_digest() -> CoreResult<()> {
    let report = attest_one(SCENARIO_CVM_DEBUG_LEAK, None)?;
    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert_eq!(report.assurance_score, 0);
    assert!(!report.cvm_report.passed);
    assert!(report.cvm_report.signature_valid);
    assert!(report.cvm_report.policy_debug_allowed);
    assert!(!report.cvm_report.debug_disabled);
    assert!(!report.cvm_report.tcb_compliant);
    assert!(!report.cvm_report.measurement_matched);
    assert!(report.cvm_report.violations.len() >= 3);
    assert!(has_failed_rule(&report.policy_evaluation, "CVM_ENCLAVE_ATTESTED"));
    Ok(())
}

#[test]
fn v2_scenario_dice_cdi_identity_drift_cascades_across_all_three_layers() -> CoreResult<()> {
    let report = attest_one(SCENARIO_DICE_IDENTITY_DRIFT, None)?;
    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert_eq!(report.assurance_score, 45);
    assert!(!report.dice_report.verified);
    assert_eq!(report.dice_report.status, "IDENTITY_DRIFT_DETECTED");
    assert_eq!(report.dice_report.drifted_layers.len(), 3);
    assert!(!report.dice_report.layers[0].fw_digest_matches);
    assert!(!report.dice_report.layers[0].cdi_matches);
    assert!(!report.dice_report.layers[1].cdi_matches);
    assert!(!report.dice_report.layers[2].cdi_matches);
    assert!(!report.dice_report.layers[2].alias_key_matches);
    assert!(!report.hex_diffs.is_empty());
    assert_eq!(report.diverged_pcrs, vec![0]);
    Ok(())
}

#[test]
fn v2_scenario_fake_aik_mitm_spoof_rejected_by_pq_activate_credential() -> CoreResult<()> {
    let report = attest_one(SCENARIO_FAKE_AIK_SPOOF, None)?;
    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert_eq!(report.assurance_score, 65);
    assert!(report.pq_ek_activation.fake_aik_simulated);
    assert!(!report.pq_ek_activation.verified);
    assert_eq!(report.pq_ek_activation.status, "REJECTED_FAKE_AIK");
    assert!(!report.pq_ek_activation.challenge_matched);
    assert!(!report.pq_ek_activation.session_key_provisioned);
    assert!(has_failed_rule(&report.policy_evaluation, "PQ_EK_CREDENTIAL_ACTIVATED"));
    Ok(())
}

#[test]
fn v2_scenario_supply_chain_multi_fault_quarantined_across_layers() -> CoreResult<()> {
    let report = attest_one(SCENARIO_SUPPLY_CHAIN_MULTI, None)?;
    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert_eq!(report.assurance_score, 0);
    assert!(!report.secure_boot.passed);
    assert!(!report.isolation.passed);
    assert!(!report.acpi_pcie_report.passed);
    assert!(!report.cvm_report.passed);
    assert!(!report.dice_report.verified);
    assert!(report.padding_entropy.suspicious);
    assert!(!report.hex_diffs.is_empty());
    Ok(())
}

#[test]
fn v2_policy_profiles_parse_and_differentiate_required_rules() -> CoreResult<()> {
    assert_eq!(
        parse_policy_profile("classified-top-secret")?,
        ZeroTrustPolicyProfile::ClassifiedTopSecret
    );
    assert_eq!(
        parse_policy_profile("CONFIDENTIAL_CLOUD")?,
        ZeroTrustPolicyProfile::ConfidentialCloud
    );
    assert_eq!(
        parse_policy_profile("standard_enterprise")?,
        ZeroTrustPolicyProfile::StandardEnterprise
    );
    assert!(matches!(
        parse_policy_profile("UNKNOWN_PROFILE"),
        Err(VeribootError::UnknownPolicyProfile(_))
    ));

    let ts = attest_one(SCENARIO_HEALTHY, Some("CLASSIFIED_TOP_SECRET"))?;
    let cc = attest_one(SCENARIO_HEALTHY, Some("CONFIDENTIAL_CLOUD"))?;
    let se = attest_one(SCENARIO_HEALTHY, Some("STANDARD_ENTERPRISE"))?;

    assert_eq!(ts.policy_evaluation.min_score, 100);
    assert_eq!(cc.policy_evaluation.min_score, 90);
    assert_eq!(se.policy_evaluation.min_score, 80);

    let ts_req = count_required_rules(&ts.policy_evaluation);
    let cc_req = count_required_rules(&cc.policy_evaluation);
    let se_req = count_required_rules(&se.policy_evaluation);
    assert!(ts_req > cc_req);
    assert!(cc_req > se_req);
    Ok(())
}

#[test]
fn v2_sixteen_node_four_zone_fleet_yields_five_admitted_eleven_quarantined() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let fleet = run_fleet_attestation_with_options(
        DEFAULT_SEED,
        ZeroTrustPolicyProfile::ClassifiedTopSecret,
        16,
        &mut ledger,
        &counters,
    )?;

    assert_eq!(fleet.fleet_size, 16);
    assert_eq!(fleet.total_nodes, 16);
    assert_eq!(fleet.admitted_count, 5);
    assert_eq!(fleet.quarantined_count, 11);
    assert_eq!(fleet.zones.len(), 4);
    assert_eq!(fleet.zones[0].zone, "DC-EAST");
    assert_eq!(fleet.zones[1].zone, "DC-WEST");
    assert_eq!(fleet.zones[2].zone, "AIRGAP-EU");
    assert_eq!(fleet.zones[3].zone, "SAT-OT-EDGE");

    for node in &fleet.nodes {
        if node.decision == AdmissionDecision::Admitted {
            assert!(node.remediation_plan.is_empty());
            assert!(node.pq_session_provisioned);
            assert!(node.dice_verified);
            assert!(node.nv_anti_rollback_ok);
        } else {
            assert!(!node.remediation_plan.is_empty());
            assert!(!node.pq_session_provisioned);
        }
    }

    let verify = ledger.verify_full();
    assert!(verify.valid);
    assert_eq!(verify.tree_size, 16);

    let err = run_fleet_attestation_with_options(
        DEFAULT_SEED,
        ZeroTrustPolicyProfile::ClassifiedTopSecret,
        12,
        &mut ledger,
        &counters,
    );
    assert!(matches!(err, Err(VeribootError::InvalidFleetSize(12))));
    Ok(())
}

#[test]
fn v2_closed_loop_fleet_remediation_recovers_five_to_sixteen_admitted() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let req = RemediateFleetRequest {
        seed: Some(DEFAULT_SEED),
        policy_profile: Some("CLASSIFIED_TOP_SECRET".to_owned()),
        fleet_size: Some(16),
    };
    let report = run_fleet_remediation(&req, &mut ledger, &counters)?;

    assert_eq!(report.fleet_size, 16);
    assert_eq!(report.before_admitted, 5);
    assert_eq!(report.before_quarantined, 11);
    assert_eq!(report.after_admitted, 16);
    assert_eq!(report.after_quarantined, 0);
    assert_eq!(report.remediated_nodes, 11);
    assert_eq!(report.pq_sessions_reprovisioned, 16);
    assert!(report.all_dice_verified);
    assert!(report.all_nv_policy_unsealed);
    assert!((report.after_avg_score - 100.0).abs() < f64::EPSILON);
    assert_eq!(report.zones_before.len(), 4);
    assert_eq!(report.zones_after.len(), 4);
    for z in &report.zones_after {
        assert_eq!(z.admitted, 4);
        assert_eq!(z.quarantined, 0);
    }

    let verify = ledger.verify_full();
    assert!(verify.valid);
    assert_eq!(verify.tree_size, 32);
    Ok(())
}

#[test]
fn v2_closed_loop_single_node_remediation_recovers_all_eleven_attacks() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();

    for &scenario_id in &SCENARIO_IDS {
        if scenario_id == SCENARIO_HEALTHY {
            continue;
        }
        let res = run_node_remediation(
            &RemediateNodeRequest {
                node_id: Some(format!("node-{scenario_id}")),
                scenario_id: scenario_id.to_owned(),
                seed: Some(DEFAULT_SEED),
                policy_profile: Some("CLASSIFIED_TOP_SECRET".to_owned()),
            },
            &mut ledger,
            &counters,
        )?;
        assert!(res.remediated);
        assert_eq!(res.before_decision, AdmissionDecision::Quarantined);
        assert_eq!(res.after_decision, AdmissionDecision::Admitted);
        assert_eq!(res.after_score, 100);
        assert!(res.pq_session_provisioned);
        assert!(res.pq_session_fingerprint_hex.is_some());
        assert!(res.dice_verified_after);
        assert!(res.nv_policy_unsealed_after);
        assert!(!res.actions.is_empty());
        assert!(res.actions.iter().all(|a| a.verified));
    }

    assert!(ledger.verify_full().valid);
    assert_eq!(ledger.tree_size(), 22);
    Ok(())
}

#[test]
fn v2_sbom_export_verifies_signed_sbom_for_all_twelve_scenarios() -> CoreResult<()> {
    for &scenario_id in &SCENARIO_IDS {
        let resp = export_scenario_sbom(scenario_id, DEFAULT_SEED)?;
        assert_eq!(resp.scenario_id, scenario_id);
        assert!(resp.signature_verified);
        assert_eq!(resp.sbom.schema, "veriboot-sbom-v2");
        assert_eq!(resp.author, AUTHOR_ATTRIBUTION);
        assert!(resp.sbom.components.len() >= 7);
    }
    let drift_sbom = export_scenario_sbom(SCENARIO_DICE_IDENTITY_DRIFT, DEFAULT_SEED)?;
    assert!(!drift_sbom.hex_diffs.is_empty());

    let err = export_scenario_sbom("nonexistent-scenario", DEFAULT_SEED);
    assert!(matches!(err, Err(VeribootError::UnknownScenario(_))));
    Ok(())
}

#[test]
fn v2_custom_spi_audit_verifies_golden_one_bit_patch_and_corrupt_hex() -> CoreResult<()> {
    let golden = build_scenario(SCENARIO_HEALTHY, DEFAULT_SEED)?;
    let golden_hex = hex::encode(&golden.raw_spi_image);

    let clean = audit_custom_spi_image(&CustomSpiAuditRequest {
        spi_image_hex: golden_hex,
        policy_profile: Some("CLASSIFIED_TOP_SECRET".to_owned()),
        expected_nv_epoch: None,
        seed: Some(DEFAULT_SEED),
    })?;
    assert_eq!(clean.verdict, AssuranceVerdict::Assured);
    assert_eq!(clean.decision, AdmissionDecision::Admitted);
    assert_eq!(clean.assurance_score, 100);
    assert!(clean.valid_fvh1_header);
    assert_eq!(clean.diff_hunk_count, 0);
    assert_eq!(clean.total_changed_bytes, 0);
    assert_eq!(clean.total_changed_bits, 0);

    // Flip 1 bit inside the payload tail of a valid SPI image (keeps FVH1 header CRC intact).
    let mut patched = golden.raw_spi_image.clone();
    let flip_idx = patched.len() - 2100;
    patched[flip_idx] ^= 0x01;
    let tampered = audit_custom_spi_image(&CustomSpiAuditRequest {
        spi_image_hex: hex::encode(&patched),
        policy_profile: None,
        expected_nv_epoch: None,
        seed: Some(DEFAULT_SEED),
    })?;
    assert_eq!(tampered.verdict, AssuranceVerdict::Compromised);
    assert_eq!(tampered.decision, AdmissionDecision::Quarantined);
    assert_eq!(tampered.total_changed_bytes, 1);
    assert_eq!(tampered.total_changed_bits, 1);
    assert!(tampered.diff_hunk_count >= 1);

    // Corrupt non-FVH1 raw bytes.
    let corrupt = audit_custom_spi_image(&CustomSpiAuditRequest {
        spi_image_hex: "deadbeefcafebabe".repeat(8),
        policy_profile: None,
        expected_nv_epoch: None,
        seed: Some(DEFAULT_SEED),
    })?;
    assert!(!corrupt.valid_fvh1_header);
    assert_eq!(corrupt.decision, AdmissionDecision::Quarantined);
    let has_decode_err = corrupt
        .findings
        .iter()
        .any(|f| f.code == "SPI_FVH1_DECODE_FAILED");
    assert!(has_decode_err);

    // Oversized >256 KiB hex rejected cleanly.
    let oversized = "aa".repeat(MAX_CUSTOM_SPI_BYTES + 1);
    let err = audit_custom_spi_image(&CustomSpiAuditRequest {
        spi_image_hex: oversized,
        policy_profile: None,
        expected_nv_epoch: None,
        seed: Some(DEFAULT_SEED),
    });
    assert!(matches!(err, Err(VeribootError::InvalidSpiHex(_))));
    Ok(())
}

#[tokio::test]
async fn v2_http_health_alias_policies_and_twelve_scenarios_endpoints() -> CoreResult<()> {
    let state = AppState::with_seed(DEFAULT_SEED);
    let router = build_router(state);

    let (status, body) = req_json(router.clone(), Method::GET, "/health", None).await?;
    assert_eq!(status, StatusCode::OK);
    let health: HealthResponse = serde_json::from_slice(&body)?;
    assert_eq!(health.version, "2.0.0");
    assert_eq!(health.scenario_count, 12);
    assert_eq!(health.scenarios_available, 12);
    assert_eq!(health.pq_ek_algorithm, PQ_EK_ALGORITHM);
    assert_eq!(health.policy_profiles.len(), 3);

    let (status, body) = req_json(router.clone(), Method::GET, "/api/v1/policies", None).await?;
    assert_eq!(status, StatusCode::OK);
    let policies: PoliciesListResponse = serde_json::from_slice(&body)?;
    assert_eq!(policies.profiles.len(), 3);
    assert_eq!(policies.profiles[0].min_score, 100);
    assert_eq!(policies.profiles[1].min_score, 90);
    assert_eq!(policies.profiles[2].min_score, 80);

    let (status, body) = req_json(router, Method::GET, "/api/v1/scenarios", None).await?;
    assert_eq!(status, StatusCode::OK);
    let scenarios: ScenariosListResponse = serde_json::from_slice(&body)?;
    assert_eq!(scenarios.count, 12);
    Ok(())
}

#[tokio::test]
async fn v2_http_fleet_attest_16_and_8_and_invalid_size() -> CoreResult<()> {
    let state = AppState::with_seed(DEFAULT_SEED);
    let router = build_router(state);
    let uri = "/api/v1/fleet/attest";

    let (status, body) = req_json(router.clone(), Method::POST, uri, None).await?;
    assert_eq!(status, StatusCode::OK);
    let fleet16: FleetAttestationReport = serde_json::from_slice(&body)?;
    assert_eq!(fleet16.fleet_size, 16);
    assert_eq!(fleet16.admitted_count, 5);
    assert_eq!(fleet16.quarantined_count, 11);
    assert_eq!(fleet16.zones.len(), 4);

    let req8 = Some(r#"{"seed":2026,"fleet_size":8}"#.to_owned());
    let (status, body) = req_json(router.clone(), Method::POST, uri, req8).await?;
    assert_eq!(status, StatusCode::OK);
    let fleet8: FleetAttestationReport = serde_json::from_slice(&body)?;
    assert_eq!(fleet8.fleet_size, 8);
    assert_eq!(fleet8.admitted_count, 3);
    assert_eq!(fleet8.quarantined_count, 5);

    let bad = Some(r#"{"fleet_size":99}"#.to_owned());
    let (status, body) = req_json(router, Method::POST, uri, bad).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ApiErrorResponse = serde_json::from_slice(&body)?;
    assert_eq!(err.code, "INVALID_FLEET_SIZE");
    Ok(())
}

#[tokio::test]
async fn v2_http_remediate_fleet_and_remediate_node_endpoints() -> CoreResult<()> {
    let state = AppState::with_seed(DEFAULT_SEED);
    let router = build_router(state);

    let fleet_uri = "/api/v1/remediate/fleet";
    let fleet_body = Some(
        r#"{"seed":2026,"policy_profile":"CLASSIFIED_TOP_SECRET","fleet_size":16}"#.to_owned(),
    );
    let (status, body) = req_json(router.clone(), Method::POST, fleet_uri, fleet_body).await?;
    assert_eq!(status, StatusCode::OK);
    let fleet_rem: FleetRemediationReport = serde_json::from_slice(&body)?;
    assert_eq!(fleet_rem.before_admitted, 5);
    assert_eq!(fleet_rem.after_admitted, 16);
    assert_eq!(fleet_rem.after_quarantined, 0);
    assert_eq!(fleet_rem.pq_sessions_reprovisioned, 16);

    let node_body = Some(
        r#"{"node_id":"enclave-11","scenario_id":"bootguard-profile-downgrade"}"#.to_owned(),
    );
    let (status, body) = req_json(router, Method::POST, "/api/v1/remediate/node", node_body).await?;
    assert_eq!(status, StatusCode::OK);
    let node_rem: NodeRemediationReport = serde_json::from_slice(&body)?;
    assert!(node_rem.remediated);
    assert_eq!(node_rem.before_decision, AdmissionDecision::Quarantined);
    assert_eq!(node_rem.after_decision, AdmissionDecision::Admitted);
    assert!(node_rem.nv_policy_unsealed_after);
    Ok(())
}

#[tokio::test]
async fn v2_http_sbom_and_custom_spi_endpoints_and_errors() -> CoreResult<()> {
    let state = AppState::with_seed(DEFAULT_SEED);
    let router = build_router(state);

    let sbom_uri = "/api/v1/sbom/dice-cdi-identity-drift?seed=2026";
    let (status, body) = req_json(router.clone(), Method::GET, sbom_uri, None).await?;
    assert_eq!(status, StatusCode::OK);
    let sbom: SbomEndpointResponse = serde_json::from_slice(&body)?;
    assert!(sbom.signature_verified);
    assert!(!sbom.hex_diffs.is_empty());

    let (status, body) = req_json(router.clone(), Method::GET, "/api/v1/sbom/nope", None).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ApiErrorResponse = serde_json::from_slice(&body)?;
    assert_eq!(err.code, "UNKNOWN_SCENARIO");

    let golden = build_scenario(SCENARIO_HEALTHY, DEFAULT_SEED)?;
    let spi_req = serde_json::to_string(&CustomSpiAuditRequest {
        spi_image_hex: hex::encode(&golden.raw_spi_image),
        policy_profile: Some("CLASSIFIED_TOP_SECRET".to_owned()),
        expected_nv_epoch: Some(5),
        seed: Some(DEFAULT_SEED),
    })?;
    let spi_uri = "/api/v1/audit/custom-spi";
    let (status, body) = req_json(router.clone(), Method::POST, spi_uri, Some(spi_req)).await?;
    assert_eq!(status, StatusCode::OK);
    let audited: CustomSpiAuditResponse = serde_json::from_slice(&body)?;
    assert_eq!(audited.verdict, AssuranceVerdict::Assured);
    assert_eq!(audited.assurance_score, 100);

    let bad_hex = Some(r#"{"spi_image_hex":"not-valid-hex!!"}"#.to_owned());
    let (status, body) = req_json(router, Method::POST, spi_uri, bad_hex).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err: ApiErrorResponse = serde_json::from_slice(&body)?;
    assert_eq!(err.code, "INVALID_SPI_HEX");
    Ok(())
}

#[tokio::test]
async fn v2_http_sse_stream_delivers_remediate_and_ledger_events() -> CoreResult<()> {
    let state = AppState::with_seed(DEFAULT_SEED);
    let router = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let mut sse_stream = TcpStream::connect(addr).await?;
    let sse_req = format!(
        "GET /api/v1/stream HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n"
    );
    sse_stream.write_all(sse_req.as_bytes()).await?;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = TcpStream::connect(addr).await?;
    let body = r#"{"seed":2026,"fleet_size":8}"#;
    let req = format!(
        "POST /api/v1/remediate/fleet HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    let _ = client.read_to_end(&mut resp).await?;

    let mut collected = String::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(250), sse_stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                collected.push_str(&String::from_utf8_lossy(&buf[..n]));
                if collected.contains("event: remediate") && collected.contains("event: ledger") {
                    break;
                }
            }
            _ => break,
        }
    }
    server_handle.abort();

    assert!(collected.contains("event: remediate"));
    assert!(collected.contains("event: ledger"));
    let mut valid_frames = 0usize;
    for line in collected.lines() {
        if let Some(json_str) = line.strip_prefix("data: ") {
            let parsed: SseEventPayload = serde_json::from_str(json_str)?;
            assert!(parsed.seq >= 1);
            valid_frames += 1;
        }
    }
    assert!(valid_frames >= 2);
    Ok(())
}

#[test]
fn v2_cli_remediate_demo_sbom_policy_check_and_scenarios_smoke_tests() -> CoreResult<()> {
    let bin = env!("CARGO_BIN_EXE_veriboot-core");

    let sc_out = Command::new(bin).args(["scenarios", "--json"]).output()?;
    assert!(sc_out.status.success());
    let catalog: ScenariosListResponse = serde_json::from_slice(&sc_out.stdout)?;
    assert_eq!(catalog.count, 12);

    let rem_out = Command::new(bin)
        .args(["remediate-demo", "--seed", "2026"])
        .args(["--policy", "CLASSIFIED_TOP_SECRET"])
        .args(["--fleet-size", "16", "--json"])
        .output()?;
    assert!(rem_out.status.success());
    let rem: FleetRemediationReport = serde_json::from_slice(&rem_out.stdout)?;
    assert_eq!(rem.before_admitted, 5);
    assert_eq!(rem.after_admitted, 16);
    assert_eq!(rem.after_quarantined, 0);
    assert_eq!(rem.pq_sessions_reprovisioned, 16);

    let sbom_out = Command::new(bin)
        .args(["sbom", "dice-cdi-identity-drift", "--seed", "2026", "--json"])
        .output()?;
    assert!(sbom_out.status.success());
    let sbom: SbomEndpointResponse = serde_json::from_slice(&sbom_out.stdout)?;
    assert!(sbom.signature_verified);
    assert!(!sbom.hex_diffs.is_empty());

    let pol_out = Command::new(bin)
        .args(["policy-check", "fake-aik-mitm-spoof"])
        .args(["--policy", "CLASSIFIED_TOP_SECRET", "--json"])
        .output()?;
    assert!(pol_out.status.success());
    let eval: PolicyEvaluation = serde_json::from_slice(&pol_out.stdout)?;
    assert!(!eval.passed);
    assert_eq!(eval.decision, AdmissionDecision::Quarantined);
    assert!(has_failed_rule(&eval, "PQ_EK_CREDENTIAL_ACTIVATED"));
    Ok(())
}
