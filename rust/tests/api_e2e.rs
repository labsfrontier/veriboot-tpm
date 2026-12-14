#![forbid(unsafe_code)]
//! Comprehensive end-to-end integration tests covering all 6 firmware-audit + TPM 2.0 scenarios,
//! PolicyPCR unseal gating, stale-nonce replay rejection, Event Log spoof detection, 8-node
//! classified fleet attestation, RFC 6962 BLAKE3/Ed25519 ledger proofs & tamper detection,
//! all Axum HTTP/SSE endpoints, and live `veriboot-core` CLI commands.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use veriboot_core::{
    attest_scenario, build_router, run_fleet_attestation, verify_consistency_proof,
    verify_inclusion_proof, verify_sth_signature, AdmissionDecision, ApiErrorResponse, AppState,
    AttestScenarioRequest, AttestationCounters, CoreResult, FleetAttestationReport,
    HealthResponse, LedgerVerificationReport, ResetResponse, ScenarioAttestationReport,
    ScenariosListResponse, SseEventPayload, TransparencyLedger, VeribootError, AUTHOR_ATTRIBUTION,
    DEFAULT_SEED, SERVICE_NAME,
};

fn test_err(msg: impl Into<String>) -> VeribootError {
    VeribootError::Server(msg.into())
}

fn has_finding(report: &ScenarioAttestationReport, code: &str) -> bool {
    report.findings.iter().any(|f| f.code == code)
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
        .map_err(|err| test_err(format!("read response body failed: {err}")))?
        .to_bytes()
        .to_vec();
    Ok((status, bytes))
}

#[test]
fn scenario_healthy_measured_boot_admitted_and_unseals_key() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let report = attest_scenario(
        &AttestScenarioRequest {
            scenario_id: "healthy-measured-boot".to_owned(),
            seed: Some(DEFAULT_SEED),
            nonce_hex: None,
            simulate_nonce_replay: false,
            policy_profile: None,
        },
        &mut ledger,
        &counters,
    )?;

    assert_eq!(report.decision, AdmissionDecision::Admitted);
    assert_eq!(report.assurance_score, 100);
    assert_eq!(report.firmware_assurance_score, 100);
    assert!(report.denial_reasons.is_empty());
    assert!(report.tpm_quote.verified);
    assert_eq!(report.tpm_quote.status, "VERIFIED");
    assert_eq!(report.tpm_quote.quote_wire_bytes, 238);
    assert!(report.event_log_replay.verified);
    assert_eq!(report.event_log_replay.status, "MATCHED");
    assert!(report.event_log_replay.sha256_matched);
    assert!(report.event_log_replay.sha384_matched);
    assert!(report.policy_seal.key_unsealed);
    assert_eq!(report.policy_seal.unseal_status, "UNSEALED");
    assert!(report.policy_seal.unsealed_key_fingerprint_hex.is_some());
    assert!(report.diverged_pcrs.is_empty());
    assert_eq!(report.pcr_comparison.len(), 7);
    let all_match = report.pcr_comparison.iter().all(|r| r.matches_golden);
    assert!(all_match);
    assert!(report.secure_boot.passed);
    assert!(report.isolation.passed);
    assert!(!report.padding_entropy.suspicious);
    assert!(report.findings.is_empty());
    assert_eq!(report.ledger_receipt.tree_size, 1);
    assert!(verify_sth_signature(&report.ledger_receipt.sth));
    Ok(())
}

#[test]
fn scenario_evil_maid_1bit_patch_quarantined_and_denies_policypcr() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let report = attest_scenario(
        &AttestScenarioRequest {
            scenario_id: "evil-maid-spi-patch".to_owned(),
            seed: Some(DEFAULT_SEED),
            nonce_hex: None,
            simulate_nonce_replay: false,
            policy_profile: None,
        },
        &mut ledger,
        &counters,
    )?;

    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert_eq!(report.assurance_score, 45);
    assert!(report.tpm_quote.verified);
    assert!(report.event_log_replay.verified);
    assert!(!report.policy_seal.key_unsealed);
    assert_eq!(report.policy_seal.unseal_status, "DENIED_PCR_MISMATCH");
    assert!(report.policy_seal.unsealed_key_fingerprint_hex.is_none());
    assert_eq!(report.diverged_pcrs, vec![8]);
    assert!(!report.secure_boot.passed);
    assert!(has_finding(&report, "SB_INVALID_SIGNATURE"));
    assert!(has_finding(&report, "GOLDEN_PAYLOAD_PATCH"));
    Ok(())
}

#[test]
fn scenario_rogue_unsigned_dxe_quarantined_and_pinpoints_pcr0() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let report = attest_scenario(
        &AttestScenarioRequest {
            scenario_id: "rogue-unsigned-dxe".to_owned(),
            seed: Some(DEFAULT_SEED),
            nonce_hex: None,
            simulate_nonce_replay: false,
            policy_profile: None,
        },
        &mut ledger,
        &counters,
    )?;

    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert_eq!(report.assurance_score, 45);
    assert_eq!(report.diverged_pcrs, vec![0]);
    assert!(!report.policy_seal.key_unsealed);
    assert_eq!(report.policy_seal.unseal_status, "DENIED_PCR_MISMATCH");
    assert!(!report.secure_boot.passed);
    assert!(has_finding(&report, "SB_UNSIGNED_MODULE"));
    assert!(has_finding(&report, "GOLDEN_UNEXPECTED_MODULE"));
    Ok(())
}

#[test]
fn scenario_dbx_rollback_attack_quarantined_and_pinpoints_pcr4() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let report = attest_scenario(
        &AttestScenarioRequest {
            scenario_id: "dbx-rollback-attack".to_owned(),
            seed: Some(DEFAULT_SEED),
            nonce_hex: None,
            simulate_nonce_replay: false,
            policy_profile: None,
        },
        &mut ledger,
        &counters,
    )?;

    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert_eq!(report.assurance_score, 10);
    assert_eq!(report.diverged_pcrs, vec![4]);
    assert!(!report.policy_seal.key_unsealed);
    assert_eq!(report.policy_seal.unseal_status, "DENIED_PCR_MISMATCH");
    assert!(!report.secure_boot.passed);
    assert!(has_finding(&report, "SB_REVOKED_DBX"));
    assert!(has_finding(&report, "SB_SVN_ROLLBACK"));
    Ok(())
}

#[test]
fn scenario_smm_iommu_dma_breach_quarantined_with_isolation_and_entropy_alerts() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let report = attest_scenario(
        &AttestScenarioRequest {
            scenario_id: "smm-iommu-dma-breach".to_owned(),
            seed: Some(DEFAULT_SEED),
            nonce_hex: None,
            simulate_nonce_replay: false,
            policy_profile: None,
        },
        &mut ledger,
        &counters,
    )?;

    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert_eq!(report.assurance_score, 0);
    assert_eq!(report.diverged_pcrs, vec![1]);
    assert!(!report.policy_seal.key_unsealed);
    assert_eq!(report.policy_seal.unseal_status, "DENIED_PCR_MISMATCH");
    assert!(!report.isolation.passed);
    assert!(report.isolation.violations.len() >= 6);
    assert_eq!(report.isolation.domain_map.len(), 12);
    assert!(report.padding_entropy.suspicious);
    assert!(report.padding_entropy.shannon_entropy > 7.2);
    Ok(())
}

#[test]
fn scenario_eventlog_spoof_desync_caught_by_live_tpm2_replay() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let report = attest_scenario(
        &AttestScenarioRequest {
            scenario_id: "eventlog-spoof-desync".to_owned(),
            seed: Some(DEFAULT_SEED),
            nonce_hex: None,
            simulate_nonce_replay: false,
            policy_profile: None,
        },
        &mut ledger,
        &counters,
    )?;

    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert_eq!(report.assurance_score, 10);
    assert!(report.tpm_quote.verified);
    assert!(!report.event_log_replay.verified);
    assert_eq!(report.event_log_replay.status, "SPOOF_DESYNC_DETECTED");
    assert!(report.event_log_replay.spoofed_log_supplied);
    assert_eq!(report.event_log_replay.mismatched_pcrs, vec![0]);
    assert_eq!(report.diverged_pcrs, vec![0]);
    assert!(!report.policy_seal.key_unsealed);
    assert_eq!(report.policy_seal.unseal_status, "DENIED_PCR_MISMATCH");
    Ok(())
}

#[test]
fn stale_nonce_replay_quarantines_even_healthy_boot() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let fresh_nonce = "a5".repeat(32);
    let report = attest_scenario(
        &AttestScenarioRequest {
            scenario_id: "healthy-measured-boot".to_owned(),
            seed: Some(DEFAULT_SEED),
            nonce_hex: Some(fresh_nonce.clone()),
            simulate_nonce_replay: true,
            policy_profile: None,
        },
        &mut ledger,
        &counters,
    )?;

    assert_eq!(report.decision, AdmissionDecision::Quarantined);
    assert!(!report.tpm_quote.verified);
    assert_eq!(report.tpm_quote.status, "REJECTED_STALE_NONCE");
    assert!(report.tpm_quote.nonce_replay_simulated);
    assert_eq!(report.tpm_quote.expected_nonce_hex, fresh_nonce);
    assert_ne!(report.tpm_quote.quote_nonce_hex, fresh_nonce);
    assert!(!report.event_log_replay.verified);
    assert_eq!(report.event_log_replay.status, "BLOCKED_INVALID_QUOTE");
    assert!(report.assurance_score < 100);
    assert!(!report.denial_reasons.is_empty());
    Ok(())
}

#[test]
fn custom_verifier_nonce_is_cryptographically_bound_in_quote() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let raw_hex = "0123456789abcdef".repeat(4);
    let report = attest_scenario(
        &AttestScenarioRequest {
            scenario_id: "healthy-measured-boot".to_owned(),
            seed: Some(DEFAULT_SEED),
            nonce_hex: Some(format!("0x{raw_hex}")),
            simulate_nonce_replay: false,
            policy_profile: None,
        },
        &mut ledger,
        &counters,
    )?;

    assert_eq!(report.decision, AdmissionDecision::Admitted);
    assert_eq!(report.tpm_quote.expected_nonce_hex, raw_hex);
    assert_eq!(report.tpm_quote.quote_nonce_hex, raw_hex);

    let err = attest_scenario(
        &AttestScenarioRequest {
            scenario_id: "healthy-measured-boot".to_owned(),
            seed: Some(DEFAULT_SEED),
            nonce_hex: Some("deadbeef".to_owned()),
            simulate_nonce_replay: false,
            policy_profile: None,
        },
        &mut ledger,
        &counters,
    );
    assert!(matches!(err, Err(VeribootError::InvalidNonceHex(_))));
    Ok(())
}

#[test]
fn eight_node_classified_fleet_yields_exact_three_admitted_five_quarantined() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let fleet = run_fleet_attestation(DEFAULT_SEED, &mut ledger, &counters)?;

    assert_eq!(fleet.total_nodes, 8);
    assert_eq!(fleet.admitted_count, 3);
    assert_eq!(fleet.quarantined_count, 5);
    assert_eq!(fleet.nodes.len(), 8);

    let expected_topology = [
        ("enclave-01", "DC-EAST-1", AdmissionDecision::Admitted, true),
        ("enclave-02", "DC-EAST-2", AdmissionDecision::Admitted, true),
        ("enclave-03", "DC-WEST-1", AdmissionDecision::Admitted, true),
        ("enclave-04", "DC-WEST-2", AdmissionDecision::Quarantined, false),
        ("enclave-05", "AIRGAP-EU-1", AdmissionDecision::Quarantined, false),
        ("enclave-06", "AIRGAP-EU-2", AdmissionDecision::Quarantined, false),
        ("enclave-07", "OT-EDGE-1", AdmissionDecision::Quarantined, false),
        ("enclave-08", "SAT-GW-1", AdmissionDecision::Quarantined, false),
    ];

    for (node, (exp_id, exp_zone, exp_dec, exp_unsealed)) in
        fleet.nodes.iter().zip(expected_topology.iter())
    {
        assert_eq!(node.node_id, *exp_id);
        assert_eq!(node.zone, *exp_zone);
        assert_eq!(node.decision, *exp_dec);
        assert_eq!(node.key_unsealed, *exp_unsealed);
    }

    assert_eq!(ledger.tree_size(), 8);
    let verify = ledger.verify_full();
    assert!(verify.valid);
    assert_eq!(verify.verified_entries, 8);
    assert!(verify.signature_valid);
    assert!(verify.merkle_root_valid);
    assert!(verify.all_inclusion_proofs_valid);
    assert!(verify.consistency_valid);
    Ok(())
}

#[test]
fn ledger_inclusion_consistency_and_sth_verification_pass_for_fleet() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let fleet = run_fleet_attestation(DEFAULT_SEED, &mut ledger, &counters)?;
    let root = ledger.root_hash();

    for idx in 0..8 {
        let proof = ledger.inclusion_proof(idx)?;
        let raw = ledger
            .leaf_canonical_bytes(idx)
            .ok_or_else(|| test_err("missing canonical leaf bytes"))?;
        assert!(verify_inclusion_proof(raw, &proof, &root));
    }

    for first in 0..=8 {
        for second in first..=8 {
            let proof = ledger.consistency_proof(first, second)?;
            assert!(verify_consistency_proof(&proof));
        }
    }

    assert!(verify_sth_signature(&fleet.ledger_sth));
    Ok(())
}

#[test]
fn ledger_detects_single_byte_leaf_tamper_and_forged_sth() -> CoreResult<()> {
    let mut ledger = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters = AttestationCounters::default();
    let fleet = run_fleet_attestation(DEFAULT_SEED, &mut ledger, &counters)?;
    assert!(ledger.verify_full().valid);

    let mut forged_sth = fleet.ledger_sth.clone();
    let mut sig_bytes = hex::decode(&forged_sth.signature_hex)
        .map_err(|err| test_err(format!("decode sig failed: {err}")))?;
    sig_bytes[0] ^= 0x01;
    forged_sth.signature_hex = hex::encode(sig_bytes);
    assert!(!verify_sth_signature(&forged_sth));

    let mut corrupted_consistency = ledger.consistency_proof(3, 8)?;
    assert!(verify_consistency_proof(&corrupted_consistency));
    if let Some(first_hash) = corrupted_consistency.proof_hashes.first_mut() {
        *first_hash = "ff".repeat(32);
    }
    assert!(!verify_consistency_proof(&corrupted_consistency));

    ledger.simulate_leaf_tamper(2)?;
    let tampered = ledger.verify_full();
    assert!(!tampered.valid);
    assert!(!tampered.merkle_root_valid);
    assert!(tampered.error.is_some());
    Ok(())
}

#[tokio::test]
async fn http_health_and_scenarios_endpoints_return_canonical_schema() -> CoreResult<()> {
    let state = AppState::with_seed(DEFAULT_SEED);
    let router = build_router(state);

    let (status, body) = req_json(router.clone(), Method::GET, "/api/v1/health", None).await?;
    assert_eq!(status, StatusCode::OK);
    let health: HealthResponse = serde_json::from_slice(&body)?;
    assert_eq!(health.status, "ok");
    assert_eq!(health.service, SERVICE_NAME);
    assert_eq!(health.author, AUTHOR_ATTRIBUTION);
    assert_eq!(health.pcr_selection_mask, 919);
    assert_eq!(health.pcr_selection_indices, vec![0, 1, 2, 4, 7, 8, 9]);
    assert_eq!(health.scenarios_available, 12);
    assert_eq!(health.scenario_count, 12);
    assert_eq!(health.fleet_nodes_configured, 16);
    assert_eq!(health.ledger_tree_size, 0);

    let (status, body) = req_json(router, Method::GET, "/api/v1/scenarios", None).await?;
    assert_eq!(status, StatusCode::OK);
    let list: ScenariosListResponse = serde_json::from_slice(&body)?;
    assert_eq!(list.count, 12);
    assert_eq!(list.scenarios.len(), 12);
    assert_eq!(list.scenarios[0].id, "healthy-measured-boot");
    Ok(())
}

#[tokio::test]
async fn http_attest_scenario_valid_replay_and_error_handling() -> CoreResult<()> {
    let state = AppState::with_seed(DEFAULT_SEED);
    let router = build_router(state);

    let ok_payload = serde_json::to_string(&AttestScenarioRequest {
        scenario_id: "healthy-measured-boot".to_owned(),
        seed: Some(DEFAULT_SEED),
        nonce_hex: None,
        simulate_nonce_replay: false,
        policy_profile: None,
    })?;
    let uri = "/api/v1/attest/scenario";
    let (status, body) = req_json(router.clone(), Method::POST, uri, Some(ok_payload)).await?;
    assert_eq!(status, StatusCode::OK);
    let report: ScenarioAttestationReport = serde_json::from_slice(&body)?;
    assert_eq!(report.decision, AdmissionDecision::Admitted);
    assert_eq!(report.assurance_score, 100);

    let replay_payload = serde_json::to_string(&AttestScenarioRequest {
        scenario_id: "healthy-measured-boot".to_owned(),
        seed: Some(DEFAULT_SEED),
        nonce_hex: Some("bb".repeat(32)),
        simulate_nonce_replay: true,
        policy_profile: None,
    })?;
    let (status, body) = req_json(router.clone(), Method::POST, uri, Some(replay_payload)).await?;
    assert_eq!(status, StatusCode::OK);
    let replay_report: ScenarioAttestationReport = serde_json::from_slice(&body)?;
    assert_eq!(replay_report.decision, AdmissionDecision::Quarantined);
    assert_eq!(replay_report.tpm_quote.status, "REJECTED_STALE_NONCE");

    let bad_scenario = r#"{"scenario_id":"nonexistent-bootkit"}"#.to_owned();
    let (status, body) = req_json(router.clone(), Method::POST, uri, Some(bad_scenario)).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err_resp: ApiErrorResponse = serde_json::from_slice(&body)?;
    assert_eq!(err_resp.code, "UNKNOWN_SCENARIO");

    let bad_nonce = r#"{"scenario_id":"healthy-measured-boot","nonce_hex":"zzzz"}"#.to_owned();
    let (status, body) = req_json(router, Method::POST, uri, Some(bad_nonce)).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let err_resp: ApiErrorResponse = serde_json::from_slice(&body)?;
    assert_eq!(err_resp.code, "INVALID_NONCE_HEX");
    Ok(())
}

#[tokio::test]
async fn http_attest_fleet_empty_and_seeded_body_and_ledger_verify() -> CoreResult<()> {
    let state = AppState::with_seed(DEFAULT_SEED);
    let router = build_router(state);

    let fleet_uri = "/api/v1/attest/fleet";
    let (status, body) = req_json(router.clone(), Method::POST, fleet_uri, None).await?;
    assert_eq!(status, StatusCode::OK);
    let fleet_a: FleetAttestationReport = serde_json::from_slice(&body)?;
    assert_eq!(fleet_a.total_nodes, 16);
    assert_eq!(fleet_a.admitted_count, 5);
    assert_eq!(fleet_a.quarantined_count, 11);

    let seeded_v1 = Some(r#"{"seed":2026,"fleet_size":8}"#.to_owned());
    let (status, body) = req_json(router.clone(), Method::POST, fleet_uri, seeded_v1).await?;
    assert_eq!(status, StatusCode::OK);
    let fleet_b: FleetAttestationReport = serde_json::from_slice(&body)?;
    assert_eq!(fleet_b.total_nodes, 8);
    assert_eq!(fleet_b.admitted_count, 3);
    assert_eq!(fleet_b.quarantined_count, 5);

    let (status, body) = req_json(router, Method::GET, "/api/v1/ledger/verify", None).await?;
    assert_eq!(status, StatusCode::OK);
    let verify: LedgerVerificationReport = serde_json::from_slice(&body)?;
    assert!(verify.valid);
    assert_eq!(verify.tree_size, 24);
    assert!(verify.signature_valid);
    assert!(verify.merkle_root_valid);
    assert!(verify.all_inclusion_proofs_valid);
    assert!(verify.consistency_valid);
    Ok(())
}

#[tokio::test]
async fn http_reset_clears_ledger_and_counters_cleanly() -> CoreResult<()> {
    let state = AppState::with_seed(DEFAULT_SEED);
    let router = build_router(state);

    let empty = Some("{}".to_owned());
    let _ = req_json(router.clone(), Method::POST, "/api/v1/attest/fleet", empty).await?;

    let (status, body) = req_json(router.clone(), Method::POST, "/api/v1/reset", None).await?;
    assert_eq!(status, StatusCode::OK);
    let reset: ResetResponse = serde_json::from_slice(&body)?;
    assert!(reset.reset);
    assert_eq!(reset.ledger_tree_size, 0);

    let (status, body) = req_json(router, Method::GET, "/api/v1/ledger/verify", None).await?;
    assert_eq!(status, StatusCode::OK);
    let verify: LedgerVerificationReport = serde_json::from_slice(&body)?;
    assert!(verify.valid);
    assert_eq!(verify.tree_size, 0);
    Ok(())
}

#[tokio::test]
async fn http_sse_stream_delivers_attest_quarantine_fleet_and_ledger_events() -> CoreResult<()> {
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

    // Give the SSE subscription a brief moment to attach before publishing events.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Trigger one quarantined scenario and one full fleet attestation over live HTTP.
    let mut client_a = TcpStream::connect(addr).await?;
    let body_a = r#"{"scenario_id":"evil-maid-spi-patch","seed":2026}"#;
    let req_a = format!(
        "POST /api/v1/attest/scenario HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body_a}",
        body_a.len()
    );
    client_a.write_all(req_a.as_bytes()).await?;
    let mut resp_a = Vec::new();
    let _ = client_a.read_to_end(&mut resp_a).await?;

    let mut client_b = TcpStream::connect(addr).await?;
    let body_b = r#"{"seed":2026}"#;
    let req_b = format!(
        "POST /api/v1/attest/fleet HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body_b}",
        body_b.len()
    );
    client_b.write_all(req_b.as_bytes()).await?;
    let mut resp_b = Vec::new();
    let _ = client_b.read_to_end(&mut resp_b).await?;

    let mut collected = String::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(250), sse_stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                collected.push_str(&String::from_utf8_lossy(&buf[..n]));
                if collected.contains("event: attest")
                    && collected.contains("event: quarantine")
                    && collected.contains("event: fleet")
                    && collected.contains("event: ledger")
                {
                    break;
                }
            }
            _ => break,
        }
    }

    server_handle.abort();

    assert!(collected.contains("event: attest"), "missing attest SSE");
    assert!(
        collected.contains("event: quarantine"),
        "missing quarantine SSE"
    );
    assert!(collected.contains("event: fleet"), "missing fleet SSE");
    assert!(collected.contains("event: ledger"), "missing ledger SSE");

    let mut parsed_data_frames = 0usize;
    for line in collected.lines() {
        if let Some(json_str) = line.strip_prefix("data: ") {
            let parsed: SseEventPayload = serde_json::from_str(json_str)?;
            assert!(parsed.seq >= 1);
            assert!(!parsed.ledger_root_hash.is_empty());
            parsed_data_frames += 1;
        }
    }
    assert!(parsed_data_frames >= 4);
    Ok(())
}

#[test]
fn cli_fleet_demo_json_and_ascii_smoke_test() -> CoreResult<()> {
    let bin = env!("CARGO_BIN_EXE_veriboot-core");

    let json_out = Command::new(bin)
        .args(["fleet-demo", "--seed", "2026", "--fleet-size", "8", "--json"])
        .output()?;
    assert!(json_out.status.success());
    let fleet: FleetAttestationReport = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(fleet.total_nodes, 8);
    assert_eq!(fleet.admitted_count, 3);
    assert_eq!(fleet.quarantined_count, 5);

    let ascii_out = Command::new(bin)
        .args(["fleet-demo", "--seed", "2026", "--fleet-size", "8"])
        .output()?;
    assert!(ascii_out.status.success());
    let text = String::from_utf8_lossy(&ascii_out.stdout);
    assert!(text.contains(AUTHOR_ATTRIBUTION));
    assert!(text.contains("enclave-01"));
    assert!(text.contains("enclave-08"));
    assert!(text.contains("3/8 ADMITTED"));
    assert!(text.contains("5/8 QUARANTINED"));
    Ok(())
}

#[test]
fn cli_attest_and_verify_ledger_smoke_test() -> CoreResult<()> {
    let bin = env!("CARGO_BIN_EXE_veriboot-core");

    let spoof_out = Command::new(bin)
        .args(["attest", "--scenario", "eventlog-spoof-desync", "--json"])
        .output()?;
    assert!(spoof_out.status.success());
    let spoof: ScenarioAttestationReport = serde_json::from_slice(&spoof_out.stdout)?;
    assert_eq!(spoof.decision, AdmissionDecision::Quarantined);
    assert_eq!(spoof.event_log_replay.status, "SPOOF_DESYNC_DETECTED");

    let replay_out = Command::new(bin)
        .args(["attest", "--scenario", "healthy-measured-boot"])
        .args(["--simulate-nonce-replay", "--json"])
        .output()?;
    assert!(replay_out.status.success());
    let replay: ScenarioAttestationReport = serde_json::from_slice(&replay_out.stdout)?;
    assert_eq!(replay.decision, AdmissionDecision::Quarantined);
    assert_eq!(replay.tpm_quote.status, "REJECTED_STALE_NONCE");

    let verify_out = Command::new(bin)
        .args(["verify-ledger", "--seed", "2026", "--fleet-size", "8", "--json"])
        .output()?;
    assert!(verify_out.status.success());
    let ledger_report: LedgerVerificationReport = serde_json::from_slice(&verify_out.stdout)?;
    assert!(ledger_report.valid);
    assert_eq!(ledger_report.tree_size, 8);
    assert!(ledger_report.all_inclusion_proofs_valid);
    assert!(ledger_report.consistency_valid);
    Ok(())
}

#[test]
fn cli_serve_emits_veriboot_listen_on_stderr_and_responds_to_health() -> CoreResult<()> {
    let bin = env!("CARGO_BIN_EXE_veriboot-core");
    let mut child = Command::new(bin)
        .args(["serve", "--bind", "127.0.0.1:0", "--seed", "2026"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| test_err("failed to capture child stderr"))?;
    let mut reader = BufReader::new(stderr);
    let mut listen_addr = None;
    let mut line = String::new();
    for _ in 0..16 {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        if let Some(addr) = line.trim().strip_prefix("VERIBOOT_LISTEN=") {
            listen_addr = Some(addr.to_owned());
            break;
        }
    }

    let addr = match listen_addr {
        Some(a) => a,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(test_err("serve did not emit VERIBOOT_LISTEN=<addr>"));
        }
    };

    let mut stream = std::net::TcpStream::connect(&addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let req = format!("GET /api/v1/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    std::io::Write::write_all(&mut stream, req.as_bytes())?;
    let mut raw_resp = String::new();
    std::io::Read::read_to_string(&mut stream, &mut raw_resp)?;

    let _ = child.kill();
    let _ = child.wait();

    assert!(raw_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(raw_resp.contains(SERVICE_NAME));
    assert!(raw_resp.contains(AUTHOR_ATTRIBUTION));
    Ok(())
}

#[test]
fn deterministic_reproducibility_across_repeated_runs() -> CoreResult<()> {
    let mut ledger_a = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters_a = AttestationCounters::default();
    let fleet_a = run_fleet_attestation(DEFAULT_SEED, &mut ledger_a, &counters_a)?;

    let mut ledger_b = TransparencyLedger::with_seed(DEFAULT_SEED);
    let counters_b = AttestationCounters::default();
    let fleet_b = run_fleet_attestation(DEFAULT_SEED, &mut ledger_b, &counters_b)?;

    assert_eq!(
        fleet_a.golden_composite_sha256_hex,
        fleet_b.golden_composite_sha256_hex
    );
    assert_eq!(
        fleet_a.golden_composite_sha384_hex,
        fleet_b.golden_composite_sha384_hex
    );
    assert_eq!(fleet_a.admitted_count, fleet_b.admitted_count);
    assert_eq!(fleet_a.quarantined_count, fleet_b.quarantined_count);

    for (a, b) in fleet_a.nodes.iter().zip(fleet_b.nodes.iter()) {
        assert_eq!(a.decision, b.decision);
        assert_eq!(a.assurance_score, b.assurance_score);
        assert_eq!(a.diverged_pcrs, b.diverged_pcrs);
        assert_eq!(a.attestation.pcr_comparison, b.attestation.pcr_comparison);
        assert_eq!(
            a.attestation.image_meta.image_blake3_hex,
            b.attestation.image_meta.image_blake3_hex
        );
    }
    Ok(())
}
