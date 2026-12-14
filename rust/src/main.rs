#![forbid(unsafe_code)]
//! `veriboot-core` v2.0 CLI and Async Axum HTTP/SSE Silicon-to-Cloud Attestation Daemon.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use veriboot_core::{
    attest_scenario, export_scenario_sbom, list_scenarios, resolve_policy_profile,
    run_fleet_attestation_with_options, run_fleet_remediation, serve, AdmissionDecision,
    AttestScenarioRequest, AttestationCounters, CoreResult, FleetAttestationReport,
    FleetRemediationReport, LedgerVerificationReport, RemediateFleetRequest, SbomEndpointResponse,
    ScenarioAttestationReport, TransparencyLedger, AUTHOR_ATTRIBUTION, DEFAULT_FLEET_SIZE,
    DEFAULT_SEED, SERVICE_NAME, SERVICE_VERSION,
};

#[derive(Debug, Parser)]
#[command(
    name = "veriboot-core",
    version = SERVICE_VERSION,
    author = AUTHOR_ATTRIBUTION,
    about = "VeriBoot-TPM v2.0 Silicon-to-Cloud Attestation, PQ-EK, DICE & Remediation Engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the async Axum HTTP/SSE daemon (emits VERIBOOT_LISTEN=<addr> on stderr).
    Serve {
        /// Socket address to bind (use 127.0.0.1:0 for ephemeral IPC port).
        #[arg(long, default_value = "127.0.0.1:8665")]
        bind: String,
        /// Deterministic seed for the BLAKE3/Ed25519 transparency ledger signer.
        #[arg(long, default_value_t = DEFAULT_SEED)]
        seed: u64,
    },
    /// List all 12 built-in Silicon-to-Cloud hardware-assurance scenarios.
    Scenarios {
        /// Emit canonical snake_case JSON instead of the ASCII catalog.
        #[arg(long)]
        json: bool,
    },
    /// Execute the classified bare-metal fleet attestation demonstration (default 16 nodes).
    FleetDemo {
        /// Deterministic PRNG seed for firmware synthesis and TPM provisioning.
        #[arg(long, default_value_t = DEFAULT_SEED)]
        seed: u64,
        /// Zero-Trust policy profile (CLASSIFIED_TOP_SECRET, CONFIDENTIAL_CLOUD, etc.).
        #[arg(long, default_value = "CLASSIFIED_TOP_SECRET")]
        policy: String,
        /// Fleet topology size (16 for v2 4-zone classified fleet, or 8 for v1 compat).
        #[arg(long, default_value_t = DEFAULT_FLEET_SIZE)]
        fleet_size: usize,
        /// Emit canonical snake_case JSON instead of the ASCII executive report.
        #[arg(long)]
        json: bool,
    },
    /// Attest a single hardware-assurance scenario end-to-end through SoftTpm2 + firmware-audit.
    Attest {
        /// Built-in scenario slug (e.g. healthy-measured-boot, dice-cdi-identity-drift).
        #[arg(long)]
        scenario: String,
        /// Deterministic PRNG seed.
        #[arg(long, default_value_t = DEFAULT_SEED)]
        seed: u64,
        /// Optional 32-byte verifier challenge nonce encoded as 64 hex characters.
        #[arg(long)]
        nonce_hex: Option<String>,
        /// Deliberately inject a stale nonce into the TPM quote to verify anti-replay rejection.
        #[arg(long)]
        simulate_nonce_replay: bool,
        /// Zero-Trust policy profile name.
        #[arg(long, default_value = "CLASSIFIED_TOP_SECRET")]
        policy: String,
        /// Emit canonical snake_case JSON instead of the ASCII report.
        #[arg(long)]
        json: bool,
    },
    /// Run closed-loop autonomous remediation across the classified bare-metal fleet.
    RemediateDemo {
        /// Deterministic PRNG seed.
        #[arg(long, default_value_t = DEFAULT_SEED)]
        seed: u64,
        /// Zero-Trust policy profile name.
        #[arg(long, default_value = "CLASSIFIED_TOP_SECRET")]
        policy: String,
        /// Fleet size (16 default or 8).
        #[arg(long, default_value_t = DEFAULT_FLEET_SIZE)]
        fleet_size: usize,
        /// Emit canonical snake_case JSON instead of the ASCII delta report.
        #[arg(long)]
        json: bool,
    },
    /// Export and verify the signed canonical firmware SBOM (veriboot-sbom-v2) for a scenario.
    Sbom {
        /// Built-in scenario slug.
        scenario_id: String,
        /// Deterministic PRNG seed.
        #[arg(long, default_value_t = DEFAULT_SEED)]
        seed: u64,
        /// Emit canonical snake_case JSON instead of the ASCII summary.
        #[arg(long)]
        json: bool,
    },
    /// Evaluate a scenario against a declarative Zero-Trust policy profile rule by rule.
    PolicyCheck {
        /// Built-in scenario slug.
        scenario_id: String,
        /// Zero-Trust policy profile name.
        #[arg(long, default_value = "CLASSIFIED_TOP_SECRET")]
        policy: String,
        /// Deterministic PRNG seed.
        #[arg(long, default_value_t = DEFAULT_SEED)]
        seed: u64,
        /// Emit canonical snake_case JSON instead of the ASCII checklist.
        #[arg(long)]
        json: bool,
    },
    /// Populate and cryptographically audit the RFC 6962 BLAKE3/Ed25519 transparency ledger.
    VerifyLedger {
        /// Deterministic seed for the fleet attestation ledger audit.
        #[arg(long, default_value_t = DEFAULT_SEED)]
        seed: u64,
        /// Fleet size used to populate the ledger (default 16; 8 for v1 compat).
        #[arg(long, default_value_t = DEFAULT_FLEET_SIZE)]
        fleet_size: usize,
        /// Emit canonical snake_case JSON instead of the ASCII verification report.
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = match EnvFilter::try_from_default_env() {
        Ok(env_filter) => env_filter,
        Err(_) => EnvFilter::new("warn"),
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

async fn run(cli: Cli) -> CoreResult<()> {
    match cli.command {
        Command::Serve { bind, seed } => serve(&bind, seed).await,
        Command::Scenarios { json } => {
            let catalog = list_scenarios();
            if json {
                println!("{}", serde_json::to_string_pretty(&catalog)?);
            } else {
                println!(
                    "VERIBOOT-TPM v{SERVICE_VERSION} SCENARIO CATALOG ({}) — {AUTHOR_ATTRIBUTION}",
                    catalog.count
                );
                for (idx, sc) in catalog.scenarios.iter().enumerate() {
                    println!(
                        " {:>2}. {:<28} [{:<11} {:>3}/100] {}",
                        idx + 1,
                        sc.id,
                        sc.expected_decision.as_str(),
                        sc.expected_score,
                        sc.threat_vector
                    );
                }
            }
            Ok(())
        }
        Command::FleetDemo {
            seed,
            policy,
            fleet_size,
            json,
        } => {
            let profile = resolve_policy_profile(Some(&policy))?;
            let mut ledger = TransparencyLedger::with_seed(seed);
            let counters = AttestationCounters::default();
            let report = run_fleet_attestation_with_options(
                seed,
                profile,
                fleet_size,
                &mut ledger,
                &counters,
            )?;
            let ledger_verify = ledger.verify_full();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_fleet_report(&report, &ledger_verify);
            }
            Ok(())
        }
        Command::Attest {
            scenario,
            seed,
            nonce_hex,
            simulate_nonce_replay,
            policy,
            json,
        } => {
            let mut ledger = TransparencyLedger::with_seed(seed);
            let counters = AttestationCounters::default();
            let req = AttestScenarioRequest {
                scenario_id: scenario,
                seed: Some(seed),
                nonce_hex,
                simulate_nonce_replay,
                policy_profile: Some(policy),
            };
            let report = attest_scenario(&req, &mut ledger, &counters)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_scenario_report(&report);
            }
            Ok(())
        }
        Command::RemediateDemo {
            seed,
            policy,
            fleet_size,
            json,
        } => {
            let mut ledger = TransparencyLedger::with_seed(seed);
            let counters = AttestationCounters::default();
            let req = RemediateFleetRequest {
                seed: Some(seed),
                policy_profile: Some(policy),
                fleet_size: Some(fleet_size),
            };
            let report = run_fleet_remediation(&req, &mut ledger, &counters)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_remediation_report(&report);
            }
            Ok(())
        }
        Command::Sbom {
            scenario_id,
            seed,
            json,
        } => {
            let resp = export_scenario_sbom(&scenario_id, seed)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                print_sbom_report(&resp);
            }
            Ok(())
        }
        Command::PolicyCheck {
            scenario_id,
            policy,
            seed,
            json,
        } => {
            let mut ledger = TransparencyLedger::with_seed(seed);
            let counters = AttestationCounters::default();
            let req = AttestScenarioRequest {
                scenario_id,
                seed: Some(seed),
                nonce_hex: None,
                simulate_nonce_replay: false,
                policy_profile: Some(policy),
            };
            let report = attest_scenario(&req, &mut ledger, &counters)?;
            if json {
                let encoded = serde_json::to_string_pretty(&report.policy_evaluation)?;
                println!("{encoded}");
            } else {
                print_policy_check(&report);
            }
            Ok(())
        }
        Command::VerifyLedger {
            seed,
            fleet_size,
            json,
        } => {
            let mut ledger = TransparencyLedger::with_seed(seed);
            let counters = AttestationCounters::default();
            let profile = resolve_policy_profile(None)?;
            let _ = run_fleet_attestation_with_options(
                seed,
                profile,
                fleet_size,
                &mut ledger,
                &counters,
            )?;
            let report = ledger.verify_full();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_ledger_report(&report);
            }
            Ok(())
        }
    }
}

fn print_fleet_report(report: &FleetAttestationReport, ledger: &LedgerVerificationReport) {
    let banner = "=".repeat(96);
    let divider = "-".repeat(96);
    println!("{banner}");
    println!(
        " VERIBOOT-TPM v{SERVICE_VERSION} // {}-NODE MULTI-ZONE FLEET ATTESTATION ({SERVICE_NAME})",
        report.total_nodes
    );
    println!(
        " Author: {AUTHOR_ATTRIBUTION} | Policy: {} | Seed: {} | Run: {}",
        report.policy_profile, report.seed, report.fleet_run_id
    );
    println!("{banner}");
    println!(
        " {:<10} {:<11} {:<27} {:<11} {:>6} {:<4} {:<4} {:<4} {:<4} {:<4}",
        "NODE", "ZONE", "SCENARIO", "DECISION", "SCORE", "DICE", "PQEK", "NV", "DMAR", "CVM"
    );
    println!("{divider}");
    for node in &report.nodes {
        println!(
            " {:<10} {:<11} {:<27} {:<11} {:>3}/100 {:<4} {:<4} {:<4} {:<4} {:<4}",
            node.node_id,
            node.zone,
            node.scenario_id,
            node.decision.as_str(),
            node.assurance_score,
            ok_tag(node.dice_verified),
            ok_tag(node.pq_ek_verified),
            ok_tag(node.nv_anti_rollback_ok),
            ok_tag(node.acpi_pcie_clean),
            ok_tag(node.cvm_verified)
        );
    }
    println!("{divider}");
    for z in &report.zones {
        println!(
            " ZONE {:<12}: {}/{} ADMITTED | {}/{} QUARANTINED | AVG: {:.2}/100",
            z.zone, z.admitted, z.total, z.quarantined, z.total, z.avg_score
        );
    }
    println!("{divider}");
    println!(
        " FLEET VERDICT : {}/{} ADMITTED | {}/{} QUARANTINED | AVG ASSURANCE: {:.2}/100",
        report.admitted_count,
        report.total_nodes,
        report.quarantined_count,
        report.total_nodes,
        report.fleet_assurance_avg
    );
    println!(
        " LEDGER SEAL   : valid={} | leaves={} | checkpoints={} | root={}",
        ledger.valid, ledger.tree_size, ledger.sth_checkpoints_verified, ledger.root_hash
    );
    println!("{banner}");
}

fn print_remediation_report(report: &FleetRemediationReport) {
    let banner = "=".repeat(96);
    let divider = "-".repeat(96);
    println!("{banner}");
    println!(
        " VERIBOOT-TPM v{SERVICE_VERSION} // CLOSED-LOOP AUTONOMOUS FLEET REMEDIATION ({})",
        report.remediation_run_id
    );
    println!(
        " Author: {AUTHOR_ATTRIBUTION} | Policy: {} | Fleet: {} Nodes",
        report.policy_profile, report.fleet_size
    );
    println!("{banner}");
    println!(
        " BEFORE : {}/{} ADMITTED | {}/{} QUARANTINED | AVG: {:.2}/100",
        report.before_admitted,
        report.fleet_size,
        report.before_quarantined,
        report.fleet_size,
        report.before_avg_score
    );
    println!(
        " AFTER  : {}/{} ADMITTED | {}/{} QUARANTINED | AVG: {:.2}/100",
        report.after_admitted,
        report.fleet_size,
        report.after_quarantined,
        report.fleet_size,
        report.after_avg_score
    );
    println!(
        " RECOVERY: {} nodes remediated | {}/{} PQ ML-KEM-1024+X25519 sessions | DICE={} | NV={}",
        report.remediated_nodes,
        report.pq_sessions_reprovisioned,
        report.fleet_size,
        report.all_dice_verified,
        report.all_nv_policy_unsealed
    );
    println!("{divider}");
    for node in &report.node_results {
        println!(
            " {:<10} {:<11} {:<27} {:>3}->{:>3} {:<11} actions={}",
            node.node_id,
            node.zone,
            node.initial_scenario_id,
            node.before_score,
            node.after_score,
            node.after_decision.as_str(),
            node.actions.len()
        );
    }
    println!("{banner}");
}

fn print_scenario_report(report: &ScenarioAttestationReport) {
    let banner = "=".repeat(84);
    let status_tag = match report.decision {
        AdmissionDecision::Admitted => "ADMITTED",
        AdmissionDecision::Quarantined => "QUARANTINED",
    };
    println!("{banner}");
    println!(
        " VERIBOOT-TPM v{SERVICE_VERSION} ATTESTATION | {} ({})",
        report.scenario_id, status_tag
    );
    println!(
        " Author: {AUTHOR_ATTRIBUTION} | Policy: {} | ID: {}",
        report.policy_profile, report.attestation_id
    );
    println!("{banner}");
    println!(
        " Decision         : {} (Score: {}/100, Firmware: {})",
        report.decision, report.assurance_score, report.firmware_verdict
    );
    println!(
        " TPM 2.0 Quote    : {} (verified={}, mask=0x{:x}, wire={}B)",
        report.tpm_quote.status,
        report.tpm_quote.verified,
        report.tpm_quote.pcr_selection_mask,
        report.tpm_quote.quote_wire_bytes
    );
    println!(
        " PQ Hybrid EK/AIK : {} ({}, session={})",
        report.pq_ek_activation.status,
        report.pq_ek_activation.algorithm,
        report.pq_ek_activation.session_key_provisioned
    );
    println!(
        " TCG DICE Chain   : {} (layers={}, drifted={:?})",
        report.dice_report.status,
        report.dice_report.layers_verified,
        report.dice_report.drifted_layers
    );
    println!(
        " PolicyPCR+NV     : {} (epoch={}/{}, unsealed={})",
        report.nv_policy.status,
        report.nv_policy.observed_nv_epoch,
        report.nv_policy.expected_nv_epoch,
        report.nv_policy.compound_policy_unsealed
    );
    println!(
        " ACPI/PCIe/BG     : passed={} (Profile-{}, locked={}, DMAR={}/{})",
        report.acpi_pcie_report.passed,
        report.acpi_pcie_report.boot_guard_profile_code,
        report.acpi_pcie_report.boot_guard_locked,
        report.acpi_pcie_report.dmar_active_count,
        report.acpi_pcie_report.dmar_units_checked
    );
    println!(
        " CVM Enclave      : passed={} ({}, debug_disabled={}, tcb_ok={})",
        report.cvm_report.passed,
        report.cvm_report.architecture,
        report.cvm_report.debug_disabled,
        report.cvm_report.tcb_compliant
    );
    println!(
        " Signed SBOM      : {} (verified={}, components={}, hex_diffs={})",
        report.sbom_summary.schema,
        report.sbom_summary.signature_verified,
        report.sbom_summary.component_count,
        report.hex_diffs.len()
    );
    println!(" Diverged PCRs    : {:?}", report.diverged_pcrs);
    if !report.denial_reasons.is_empty() {
        println!(" Denial Reasons   :");
        for reason in &report.denial_reasons {
            println!("   - {reason}");
        }
    }
    println!("{banner}");
}

fn print_sbom_report(resp: &SbomEndpointResponse) {
    let banner = "=".repeat(84);
    println!("{banner}");
    println!(
        " VERIBOOT-TPM SIGNED FIRMWARE SBOM | {} ({})",
        resp.scenario_id, resp.sbom.schema
    );
    println!(
        " Author: {} | Signer: {} | Signature Valid: {}",
        resp.author, resp.sbom.signer_key_id, resp.signature_verified
    );
    println!("{banner}");
    for comp in &resp.sbom.components {
        println!(
            " {:<24} {:<10} PCR[{}] SVN={} H={:.2} [{:<17}]",
            comp.name,
            comp.stage.as_str(),
            comp.pcr_target,
            comp.security_version,
            comp.shannon_entropy,
            comp.verdict.as_str()
        );
    }
    println!(" Forensic Hex Diff Hunks: {}", resp.hex_diffs.len());
    println!("{banner}");
}

fn print_policy_check(report: &ScenarioAttestationReport) {
    let eval = &report.policy_evaluation;
    let banner = "=".repeat(84);
    println!("{banner}");
    println!(
        " VERIBOOT-TPM ZERO-TRUST POLICY CHECK | {} | Profile: {}",
        report.scenario_id, eval.profile
    );
    println!(
        " Decision: {} | Score: {}/100 (min {}) | Rules: {}/{} passed ({} failed)",
        eval.decision,
        eval.observed_score,
        eval.min_score,
        eval.rules_passed,
        eval.rules_total,
        eval.rules_failed
    );
    println!("{banner}");
    for rule in &eval.rules {
        let req_tag = if rule.required { "REQ" } else { "OPT" };
        let res_tag = if rule.passed { "PASS" } else { "FAIL" };
        println!(
            " [{res_tag}] [{req_tag}] {:<28} {}",
            rule.rule_id, rule.detail
        );
    }
    println!("{banner}");
}

fn print_ledger_report(report: &LedgerVerificationReport) {
    let banner = "=".repeat(84);
    println!("{banner}");
    println!(" VERIBOOT-TPM // RFC 6962 BLAKE3 + ED25519 TRANSPARENCY LEDGER VERIFICATION");
    println!(" Author: {AUTHOR_ATTRIBUTION}");
    println!("{banner}");
    println!(" Overall Valid      : {}", report.valid);
    println!(" Tree Size (Leaves) : {}", report.tree_size);
    println!(" Merkle Root        : {}", report.root_hash);
    println!(" Signer Public Key  : {}", report.signer_public_key_hex);
    println!(" STH Signature      : {}", report.signature_hex);
    println!(" Signature Valid    : {}", report.signature_valid);
    println!(" Merkle Root Valid  : {}", report.merkle_root_valid);
    println!(
        " Inclusion Proofs   : {} ({} leaves)",
        report.all_inclusion_proofs_valid, report.verified_entries
    );
    println!(
        " Consistency Proofs : {} ({} checkpoints)",
        report.consistency_valid, report.sth_checkpoints_verified
    );
    if let Some(err) = &report.error {
        println!(" Error              : {err}");
    }
    println!("{banner}");
}

const fn ok_tag(passed: bool) -> &'static str {
    if passed {
        "OK"
    } else {
        "FAIL"
    }
}
