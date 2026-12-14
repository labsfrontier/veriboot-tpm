//! Async Axum 0.8 HTTP/JSON API and Server-Sent Events (SSE) daemon for `veriboot-core` v2.0.

use std::convert::Infallible;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use firmware_audit::SCENARIO_IDS;
use futures::stream::Stream;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, Mutex};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tpm2_core::DEFAULT_TPM_FIRMWARE_VERSION;

use crate::attest::{
    audit_custom_spi_image, commit_fleet_nodes_with_options, evaluate_fleet_nodes_with_options,
    evaluate_scenario_request, export_scenario_sbom, list_scenarios, measured_boot_pcr_selection,
    resolve_policy_profile, AttestationCounters, CLASSIFIED_FLEET_TOPOLOGY_16,
};
use crate::error::{CoreResult, VeribootError};
use crate::ledger::TransparencyLedger;
use crate::model::{
    AdmissionDecision, AttestFleetRequest, AttestScenarioRequest, CustomSpiAuditRequest,
    CustomSpiAuditResponse, FleetAttestationReport, FleetRemediationReport, HealthResponse,
    LedgerVerificationReport, NodeRemediationReport, RemediateFleetRequest, RemediateNodeRequest,
    ResetResponse, SbomEndpointResponse, ScenarioAttestationReport, ScenariosListResponse,
    SseEventPayload, AUTHOR_ATTRIBUTION, DEFAULT_FLEET_SIZE, DEFAULT_SEED, PQ_EK_ALGORITHM,
    SERVICE_NAME, SERVICE_VERSION,
};
use crate::policy::{list_policy_profiles, PoliciesListResponse, ZeroTrustPolicyProfile};
use crate::remediate::{
    commit_fleet_remediation, commit_node_remediation, evaluate_fleet_remediation,
    evaluate_node_remediation,
};

const SSE_CHANNEL_CAPACITY: usize = 512;

#[derive(Debug, Default, Deserialize)]
struct SbomQuery {
    #[serde(default)]
    seed: Option<u64>,
}

/// Shared thread-safe application state driving all Axum handlers and SSE subscribers.
pub struct AppState {
    started_at: Instant,
    ledger: Mutex<TransparencyLedger>,
    counters: AttestationCounters,
    sse_seq: AtomicU64,
    sse_tx: broadcast::Sender<SseEventPayload>,
}

impl AppState {
    /// Creates fresh daemon state initialized with a deterministic transparency ledger seed.
    #[must_use]
    pub fn with_seed(seed: u64) -> Arc<Self> {
        let (sse_tx, _) = broadcast::channel(SSE_CHANNEL_CAPACITY);
        Arc::new(Self {
            started_at: Instant::now(),
            ledger: Mutex::new(TransparencyLedger::with_seed(seed)),
            counters: AttestationCounters::default(),
            sse_seq: AtomicU64::new(0),
            sse_tx,
        })
    }

    fn emit_event(&self, mut payload: SseEventPayload) {
        let seq = self.sse_seq.fetch_add(1, Ordering::Relaxed) + 1;
        payload.seq = seq;
        let _ = self.sse_tx.send(payload);
    }
}

/// Constructs the complete Axum [`Router`] exposing all v1 + v2.0 JSON and SSE endpoints.
#[must_use]
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/api/v1/health", get(handle_health))
        .route("/api/v1/scenarios", get(handle_scenarios))
        .route("/api/v1/policies", get(handle_policies))
        .route("/api/v1/attest/scenario", post(handle_attest_scenario))
        .route("/api/v1/attest/fleet", post(handle_attest_fleet))
        .route("/api/v1/fleet/attest", post(handle_attest_fleet))
        .route("/api/v1/remediate/fleet", post(handle_remediate_fleet))
        .route("/api/v1/remediate/node", post(handle_remediate_node))
        .route("/api/v1/sbom/{scenario_id}", get(handle_sbom))
        .route("/api/v1/audit/custom-spi", post(handle_audit_custom_spi))
        .route("/api/v1/ledger/verify", get(handle_ledger_verify))
        .route("/api/v1/reset", post(handle_reset))
        .route("/api/v1/stream", get(handle_stream))
        .with_state(state)
}

/// Binds the Axum HTTP/SSE server on `bind_addr`, prints `VERIBOOT_LISTEN=<addr>` to stderr
/// for IPC supervisors, and serves until graceful shutdown (`SIGINT`/`SIGTERM`).
///
/// # Errors
///
/// Returns [`VeribootError::Io`] or [`VeribootError::Server`] if socket binding or serving fails.
pub async fn serve(bind_addr: &str, seed: u64) -> CoreResult<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let state = AppState::with_seed(seed);
    let router = build_router(state);

    eprintln!("VERIBOOT_LISTEN={local_addr}");
    let _ = std::io::stderr().flush();

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|err| VeribootError::Server(err.to_string()))?;

    Ok(())
}

async fn handle_health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    let selection = measured_boot_pcr_selection();
    let (tree_size, root_hash, signer_pk) = {
        let ledger = state.ledger.lock().await;
        (
            ledger.tree_size(),
            ledger.root_hash_hex(),
            ledger.signer_public_key_hex(),
        )
    };
    Json(HealthResponse {
        status: "ok".to_owned(),
        service: SERVICE_NAME.to_owned(),
        version: SERVICE_VERSION.to_owned(),
        author: AUTHOR_ATTRIBUTION.to_owned(),
        tpm_firmware_version: format!("0x{DEFAULT_TPM_FIRMWARE_VERSION:016x}"),
        pcr_selection_mask: selection.mask(),
        pcr_selection_indices: selection.indices(),
        scenarios_available: SCENARIO_IDS.len(),
        scenario_count: SCENARIO_IDS.len(),
        fleet_nodes_configured: CLASSIFIED_FLEET_TOPOLOGY_16.len(),
        policy_profiles: ZeroTrustPolicyProfile::ALL.to_vec(),
        pq_ek_algorithm: PQ_EK_ALGORITHM.to_owned(),
        ledger_tree_size: tree_size,
        ledger_root_hash: root_hash,
        ledger_signer_public_key: signer_pk,
        uptime_secs: state.started_at.elapsed().as_secs(),
    })
}

async fn handle_scenarios() -> Json<ScenariosListResponse> {
    Json(list_scenarios())
}

async fn handle_policies() -> Json<PoliciesListResponse> {
    Json(list_policy_profiles())
}

async fn handle_sbom(
    Path(scenario_id): Path<String>,
    Query(query): Query<SbomQuery>,
) -> CoreResult<Json<SbomEndpointResponse>> {
    let seed = query.seed.unwrap_or(DEFAULT_SEED);
    let resp = tokio::task::spawn_blocking(move || export_scenario_sbom(&scenario_id, seed))
        .await
        .map_err(|err| VeribootError::Server(format!("sbom worker join failed: {err}")))??;
    Ok(Json(resp))
}

async fn handle_audit_custom_spi(
    Json(req): Json<CustomSpiAuditRequest>,
) -> CoreResult<Json<CustomSpiAuditResponse>> {
    let resp = tokio::task::spawn_blocking(move || audit_custom_spi_image(&req))
        .await
        .map_err(|err| VeribootError::Server(format!("custom-spi worker join failed: {err}")))??;
    Ok(Json(resp))
}

async fn handle_attest_scenario(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AttestScenarioRequest>,
) -> CoreResult<Json<ScenarioAttestationReport>> {
    let pending = tokio::task::spawn_blocking(move || evaluate_scenario_request(&req))
        .await
        .map_err(|err| VeribootError::Server(format!("attestation worker join failed: {err}")))??;

    let report = {
        let mut ledger = state.ledger.lock().await;
        pending.commit_to_ledger(&mut ledger, &state.counters)?
    };

    let tree_size = report.ledger_receipt.tree_size;
    let root_hash = report.ledger_receipt.root_hash.clone();

    state.emit_event(SseEventPayload {
        seq: 0,
        event_type: "attest".to_owned(),
        timestamp: report.timestamp.clone(),
        node_id: Some(report.node_id.clone()),
        zone: Some(report.zone.clone()),
        scenario_id: Some(report.scenario_id.clone()),
        decision: Some(report.decision),
        assurance_score: Some(report.assurance_score),
        summary: format!(
            "{} ({}) [{}] -> {} [score={}/100, quote={}, dice={}, pq_ek={}]",
            report.node_id,
            report.scenario_id,
            report.policy_profile,
            report.decision,
            report.assurance_score,
            report.tpm_quote.status,
            report.dice_report.status,
            report.pq_ek_activation.status
        ),
        ledger_tree_size: tree_size,
        ledger_root_hash: root_hash.clone(),
    });

    if report.decision == AdmissionDecision::Quarantined {
        let reason = report
            .denial_reasons
            .first()
            .cloned()
            .unwrap_or_else(|| "attestation gate failed".to_owned());
        state.emit_event(SseEventPayload {
            seq: 0,
            event_type: "quarantine".to_owned(),
            timestamp: report.timestamp.clone(),
            node_id: Some(report.node_id.clone()),
            zone: Some(report.zone.clone()),
            scenario_id: Some(report.scenario_id.clone()),
            decision: Some(AdmissionDecision::Quarantined),
            assurance_score: Some(report.assurance_score),
            summary: format!("QUARANTINED {}: {reason}", report.node_id),
            ledger_tree_size: tree_size,
            ledger_root_hash: root_hash.clone(),
        });
    }

    state.emit_event(SseEventPayload {
        seq: 0,
        event_type: "ledger".to_owned(),
        timestamp: report.ledger_receipt.sth.timestamp.clone(),
        node_id: Some(report.node_id.clone()),
        zone: Some(report.zone.clone()),
        scenario_id: Some(report.scenario_id.clone()),
        decision: Some(report.decision),
        assurance_score: Some(report.assurance_score),
        summary: format!(
            "STH sealed leaf #{} (tree_size={tree_size}, root={}..)",
            report.ledger_receipt.leaf_index,
            short_hex(&root_hash)
        ),
        ledger_tree_size: tree_size,
        ledger_root_hash: root_hash,
    });

    Ok(Json(report))
}

async fn handle_attest_fleet(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> CoreResult<Json<FleetAttestationReport>> {
    let req = if body.is_empty() {
        AttestFleetRequest::default()
    } else {
        serde_json::from_slice::<AttestFleetRequest>(&body)?
    };
    let seed = req.seed.unwrap_or(DEFAULT_SEED);
    let policy_profile = resolve_policy_profile(req.policy_profile.as_deref())?;
    let fleet_size = req.fleet_size.unwrap_or(DEFAULT_FLEET_SIZE);

    let job = move || evaluate_fleet_nodes_with_options(seed, policy_profile, fleet_size);
    let pending_nodes = tokio::task::spawn_blocking(job)
        .await
        .map_err(|err| VeribootError::Server(format!("fleet worker join failed: {err}")))??;

    let report = {
        let mut ledger = state.ledger.lock().await;
        commit_fleet_nodes_with_options(
            seed,
            policy_profile,
            pending_nodes,
            &mut ledger,
            &state.counters,
        )?
    };

    let tree_size = report.ledger_sth.tree_size;
    let root_hash = report.ledger_sth.root_hash.clone();
    let avg_u8 = report.fleet_assurance_avg.round().clamp(0.0, 100.0) as u8;

    state.emit_event(SseEventPayload {
        seq: 0,
        event_type: "fleet".to_owned(),
        timestamp: report.generated_at.clone(),
        node_id: None,
        zone: Some("ALL-ZONES".to_owned()),
        scenario_id: None,
        decision: None,
        assurance_score: Some(avg_u8),
        summary: format!(
            "Fleet {} [{}] complete: {}/{} ADMITTED, {}/{} QUARANTINED (avg={:.2}/100)",
            report.fleet_run_id,
            report.policy_profile,
            report.admitted_count,
            report.total_nodes,
            report.quarantined_count,
            report.total_nodes,
            report.fleet_assurance_avg
        ),
        ledger_tree_size: tree_size,
        ledger_root_hash: root_hash.clone(),
    });

    if report.quarantined_count > 0 {
        let quarantined_ids: Vec<&str> = report
            .nodes
            .iter()
            .filter(|n| n.decision == AdmissionDecision::Quarantined)
            .map(|n| n.node_id.as_str())
            .collect();
        state.emit_event(SseEventPayload {
            seq: 0,
            event_type: "quarantine".to_owned(),
            timestamp: report.generated_at.clone(),
            node_id: None,
            zone: Some("ALL-ZONES".to_owned()),
            scenario_id: None,
            decision: Some(AdmissionDecision::Quarantined),
            assurance_score: Some(avg_u8),
            summary: format!(
                "Fleet quarantined {} nodes: {}",
                quarantined_ids.len(),
                quarantined_ids.join(", ")
            ),
            ledger_tree_size: tree_size,
            ledger_root_hash: root_hash.clone(),
        });
    }

    state.emit_event(SseEventPayload {
        seq: 0,
        event_type: "ledger".to_owned(),
        timestamp: report.ledger_sth.timestamp.clone(),
        node_id: None,
        zone: None,
        scenario_id: None,
        decision: None,
        assurance_score: None,
        summary: format!(
            "Fleet STH sealed (tree_size={tree_size}, root={}..)",
            short_hex(&root_hash)
        ),
        ledger_tree_size: tree_size,
        ledger_root_hash: root_hash,
    });

    Ok(Json(report))
}

async fn handle_remediate_fleet(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> CoreResult<Json<FleetRemediationReport>> {
    let req = if body.is_empty() {
        RemediateFleetRequest::default()
    } else {
        serde_json::from_slice::<RemediateFleetRequest>(&body)?
    };

    let pending = tokio::task::spawn_blocking(move || evaluate_fleet_remediation(&req))
        .await
        .map_err(|err| VeribootError::Server(format!("remediation worker join failed: {err}")))??;

    let report = {
        let mut ledger = state.ledger.lock().await;
        commit_fleet_remediation(pending, &mut ledger, &state.counters)?
    };

    let tree_size = report.ledger_sth.tree_size;
    let root_hash = report.ledger_sth.root_hash.clone();

    state.emit_event(SseEventPayload {
        seq: 0,
        event_type: "remediate".to_owned(),
        timestamp: report.generated_at.clone(),
        node_id: None,
        zone: Some("ALL-ZONES".to_owned()),
        scenario_id: None,
        decision: Some(AdmissionDecision::Admitted),
        assurance_score: Some(100),
        summary: format!(
            "Closed-loop remediation {}: {}/{} -> {}/{} ADMITTED ({} remediated, {} PQ sessions)",
            report.remediation_run_id,
            report.before_admitted,
            report.fleet_size,
            report.after_admitted,
            report.fleet_size,
            report.remediated_nodes,
            report.pq_sessions_reprovisioned
        ),
        ledger_tree_size: tree_size,
        ledger_root_hash: root_hash.clone(),
    });

    state.emit_event(SseEventPayload {
        seq: 0,
        event_type: "ledger".to_owned(),
        timestamp: report.ledger_sth.timestamp.clone(),
        node_id: None,
        zone: None,
        scenario_id: None,
        decision: None,
        assurance_score: None,
        summary: format!(
            "Remediation STH sealed (tree_size={tree_size}, root={}..)",
            short_hex(&root_hash)
        ),
        ledger_tree_size: tree_size,
        ledger_root_hash: root_hash,
    });

    Ok(Json(report))
}

async fn handle_remediate_node(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RemediateNodeRequest>,
) -> CoreResult<Json<NodeRemediationReport>> {
    let pending = tokio::task::spawn_blocking(move || evaluate_node_remediation(&req))
        .await
        .map_err(|err| {
            VeribootError::Server(format!("node remediation worker join failed: {err}"))
        })??;

    let report = {
        let mut ledger = state.ledger.lock().await;
        commit_node_remediation(pending, &mut ledger, &state.counters)?
    };

    let tree_size = report.after_attestation.ledger_receipt.tree_size;
    let root_hash = report.after_attestation.ledger_receipt.root_hash.clone();

    state.emit_event(SseEventPayload {
        seq: 0,
        event_type: "remediate".to_owned(),
        timestamp: report.after_attestation.timestamp.clone(),
        node_id: Some(report.node_id.clone()),
        zone: Some(report.zone.clone()),
        scenario_id: Some(report.initial_scenario_id.clone()),
        decision: Some(report.after_decision),
        assurance_score: Some(report.after_score),
        summary: format!(
            "Node {} remediated: {} ({}/100) -> {} ({}/100) [{} actions]",
            report.node_id,
            report.before_decision,
            report.before_score,
            report.after_decision,
            report.after_score,
            report.actions.len()
        ),
        ledger_tree_size: tree_size,
        ledger_root_hash: root_hash,
    });

    Ok(Json(report))
}

async fn handle_ledger_verify(
    State(state): State<Arc<AppState>>,
) -> Json<LedgerVerificationReport> {
    let report = {
        let ledger = state.ledger.lock().await;
        ledger.verify_full()
    };
    Json(report)
}

async fn handle_reset(State(state): State<Arc<AppState>>) -> Json<ResetResponse> {
    let (tree_size, root_hash) = {
        let mut ledger = state.ledger.lock().await;
        ledger.reset();
        state.counters.reset();
        (ledger.tree_size(), ledger.root_hash_hex())
    };
    let timestamp = Utc::now().to_rfc3339();

    state.emit_event(SseEventPayload {
        seq: 0,
        event_type: "ledger".to_owned(),
        timestamp: timestamp.clone(),
        node_id: None,
        zone: None,
        scenario_id: None,
        decision: None,
        assurance_score: None,
        summary: "Transparency ledger and attestation counters reset to genesis".to_owned(),
        ledger_tree_size: tree_size,
        ledger_root_hash: root_hash.clone(),
    });

    let message =
        "VeriBoot-TPM attestation engine and transparency ledger reset cleanly".to_owned();
    Json(ResetResponse {
        reset: true,
        message,
        ledger_tree_size: tree_size,
        ledger_root_hash: root_hash,
        timestamp,
    })
}

async fn handle_stream(
    State(state): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.sse_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(payload) => {
            let event_name = payload.event_type.clone();
            match serde_json::to_string(&payload) {
                Ok(json) => Some(Ok(Event::default().event(event_name).data(json))),
                Err(_) => None,
            }
        }
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

fn short_hex(s: &str) -> &str {
    s.get(..16).unwrap_or(s)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => {
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
