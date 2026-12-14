// Package relyingparty implements the pure-Go VeriBoot-TPM v2.0 Remote-Attestation
// Relying Party orchestrator, closed-loop autonomous remediation verifier,
// independent ledger auditor, and concurrent crypto/rand anti-replay stress verifier.
//
// Author: LIMITLESS (Barbu Mario-Mihael)
package relyingparty

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/limitless-mario/veriboot-tpm/go/internal/client"
)

const (
	maxStressWorkers             = 64
	maxStressChallengesPerWorker = 1000
	challengeNonceBytes          = 32
)

// AuditExecutiveSummary aggregates fleet-wide silicon-to-cloud assurance telemetry.
type AuditExecutiveSummary struct {
	PolicyProfile         string              `json:"policy_profile"`
	FleetSize             int                 `json:"fleet_size"`
	TotalNodes            int                 `json:"total_nodes"`
	AdmittedCount         int                 `json:"admitted_count"`
	QuarantinedCount      int                 `json:"quarantined_count"`
	FleetAssuranceAvg     float64             `json:"fleet_assurance_avg"`
	TotalFindings         int                 `json:"total_findings"`
	CriticalFindings      int                 `json:"critical_findings"`
	HighFindings          int                 `json:"high_findings"`
	MediumFindings        int                 `json:"medium_findings"`
	InfoFindings          int                 `json:"info_findings"`
	KeysUnsealed          int                 `json:"keys_unsealed"`
	KeysSealLocked        int                 `json:"keys_seal_locked"`
	QuotesVerified        int                 `json:"quotes_verified"`
	EventLogsVerified     int                 `json:"event_logs_verified"`
	SecureBootPassedCount int                 `json:"secure_boot_passed_count"`
	IsolationPassedCount  int                 `json:"isolation_passed_count"`
	DiceVerifiedCount     int                 `json:"dice_verified_count"`
	PqEkVerifiedCount     int                 `json:"pq_ek_verified_count"`
	PqSessionsProvisioned int                 `json:"pq_sessions_provisioned"`
	CvmVerifiedCount      int                 `json:"cvm_verified_count"`
	AcpiPcieCleanCount    int                 `json:"acpi_pcie_clean_count"`
	NvAntiRollbackCount   int                 `json:"nv_anti_rollback_count"`
	Zones                 []client.ZoneRollup `json:"zones,omitempty"`
	LedgerValid           bool                `json:"ledger_valid"`
	LedgerTreeSize        int                 `json:"ledger_tree_size"`
	MerkleRootHex         string              `json:"merkle_root_hex"`
}

// FleetCacheSummary is returned under GET /api/v1/control/status as cached_fleet.
type FleetCacheSummary struct {
	HasFleet         bool   `json:"has_fleet"`
	HasScenario      bool   `json:"has_scenario"`
	HasRemediation   bool   `json:"has_remediation"`
	Seed             uint64 `json:"seed"`
	PolicyProfile    string `json:"policy_profile,omitempty"`
	TotalNodes       int    `json:"total_nodes"`
	AdmittedCount    int    `json:"admitted_count"`
	QuarantinedCount int    `json:"quarantined_count"`
	LedgerVerified   bool   `json:"ledger_verified"`
	MerkleRootHex    string `json:"merkle_root_hex"`
	LastScenarioID   string `json:"last_scenario_id,omitempty"`
	GeneratedAt      string `json:"generated_at"`
}

// StressReport summarizes a bounded concurrent crypto/rand challenge-nonce stress verification run.
type StressReport struct {
	Workers                  int     `json:"workers"`
	ChallengesPerWorker      int     `json:"challenges_per_worker"`
	TotalChallenges          int     `json:"total_challenges"`
	HealthyChallenges        int     `json:"healthy_challenges"`
	TamperedChallenges       int     `json:"tampered_challenges"`
	ReplayChallenges         int     `json:"replay_challenges"`
	AttackVectorsCovered     int     `json:"attack_vectors_covered"`
	AdmittedCount            int     `json:"admitted_count"`
	QuarantinedCount         int     `json:"quarantined_count"`
	FalseAdmissions          int     `json:"false_admissions"`
	FalseQuarantines         int     `json:"false_quarantines"`
	UniqueNoncesVerified     int     `json:"unique_nonces_verified"`
	DurationMs               float64 `json:"duration_ms"`
	AttestationsPerSec       float64 `json:"attestations_per_sec"`
	LatencyP50Ms             float64 `json:"latency_p50_ms"`
	LatencyP95Ms             float64 `json:"latency_p95_ms"`
	LatencyP99Ms             float64 `json:"latency_p99_ms"`
	MaxLatencyMs             float64 `json:"max_latency_ms"`
	ZeroFalseAdmissionPassed bool    `json:"zero_false_admission_passed"`
}

// ComplianceBundle combines live multi-zone fleet attestation, closed-loop remediation,
// independent BLAKE3/Ed25519 ledger verification, concurrent stress telemetry, and executive metrics.
type ComplianceBundle struct {
	Author         string                            `json:"author"`
	Platform       string                            `json:"platform"`
	ControlPlane   string                            `json:"control_plane"`
	Version        string                            `json:"version"`
	GeneratedAt    string                            `json:"generated_at"`
	Seed           uint64                            `json:"seed"`
	PolicyProfile  string                            `json:"policy_profile"`
	Health         *client.HealthResponse            `json:"health,omitempty"`
	Fleet          *client.FleetAttestationReport    `json:"fleet"`
	Remediation    *client.FleetRemediationReport    `json:"remediation,omitempty"`
	Ledger         *client.LedgerVerificationReport  `json:"ledger"`
	LatestScenario *client.ScenarioAttestationReport `json:"latest_scenario,omitempty"`
	Stress         *StressReport                     `json:"stress,omitempty"`
	Summary        AuditExecutiveSummary             `json:"summary"`
}

// RelyingParty orchestrates distributed remote attestation, remediation, and live state caching.
type RelyingParty struct {
	cli *client.Client

	mu                sync.RWMutex
	cachedBundle      *ComplianceBundle
	cachedFleet       *client.FleetAttestationReport
	cachedRemediation *client.FleetRemediationReport
	cachedScenario    *client.ScenarioAttestationReport
	cachedLedger      *client.LedgerVerificationReport
	cachedStress      *StressReport
	lastUpdatedAt     string
}

// New creates a RelyingParty bound to the given veriboot-core client.
func New(cli *client.Client) (*RelyingParty, error) {
	if cli == nil {
		return nil, errors.New("veriboot-core client is required")
	}
	return &RelyingParty{cli: cli}, nil
}

// Client returns the underlying typed veriboot-core HTTP/SSE client.
func (rp *RelyingParty) Client() *client.Client {
	return rp.cli
}

// RunFleetAudit orchestrates a full 16-node classified multi-zone fleet attestation
// under CLASSIFIED_TOP_SECRET followed by independent BLAKE3/Ed25519 VerifyLedger.
func (rp *RelyingParty) RunFleetAudit(ctx context.Context, seed uint64) (*ComplianceBundle, error) {
	return rp.RunFleetAuditWithOptions(ctx, seed, client.DefaultPolicyProfile, client.DefaultFleetSize)
}

// RunFleetAuditWithOptions orchestrates a fleet attestation with explicit seed,
// Zero-Trust policy profile, and fleet size (16 default, 8 for v1 compat).
func (rp *RelyingParty) RunFleetAuditWithOptions(ctx context.Context, seed uint64, policyProfile string, fleetSize int) (*ComplianceBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if seed == 0 {
		seed = client.DefaultSeed
	}
	policyProfile = normalizePolicyOrDefault(policyProfile)
	if fleetSize <= 0 {
		fleetSize = client.DefaultFleetSize
	}

	health, err := rp.cli.Health(ctx)
	if err != nil {
		return nil, fmt.Errorf("health check before fleet audit: %w", err)
	}

	fleet, err := rp.cli.AttestFleetWithOptions(ctx, seed, policyProfile, fleetSize)
	if err != nil {
		return nil, fmt.Errorf("run fleet attestation (seed=%d, policy=%s, size=%d): %w", seed, policyProfile, fleetSize, err)
	}

	ledger, err := rp.cli.VerifyLedger(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify transparency ledger after fleet audit: %w", err)
	}

	rp.mu.RLock()
	latestScenario := rp.cachedScenario
	stress := rp.cachedStress
	remediation := rp.cachedRemediation
	rp.mu.RUnlock()

	now := time.Now().UTC().Format(time.RFC3339)
	bundle := BuildComplianceBundle(seed, now, health, fleet, ledger, latestScenario, stress)
	bundle.Remediation = remediation

	rp.mu.Lock()
	rp.cachedBundle = bundle
	rp.cachedFleet = fleet
	rp.cachedLedger = ledger
	rp.lastUpdatedAt = now
	rp.mu.Unlock()

	return bundle, nil
}

// RunRemediationCycle executes a full closed-loop autonomous fleet remediation cycle
// (Phase 1 audit -> Phase 2 deterministic remediation -> Phase 3 fresh-nonce re-attestation
// + Post-Quantum ML-KEM-1024+X25519 session re-provisioning) and verifies 100% convergence.
func (rp *RelyingParty) RunRemediationCycle(ctx context.Context, seed uint64, policyProfile string, fleetSize int) (*ComplianceBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if seed == 0 {
		seed = client.DefaultSeed
	}
	policyProfile = normalizePolicyOrDefault(policyProfile)
	if fleetSize <= 0 {
		fleetSize = client.DefaultFleetSize
	}

	health, err := rp.cli.Health(ctx)
	if err != nil {
		return nil, fmt.Errorf("health check before remediation cycle: %w", err)
	}

	rem, err := rp.cli.RemediateFleet(ctx, seed, policyProfile, fleetSize)
	if err != nil {
		return nil, fmt.Errorf("execute autonomous fleet remediation (seed=%d, policy=%s, size=%d): %w", seed, policyProfile, fleetSize, err)
	}

	ledger, err := rp.cli.VerifyLedger(ctx)
	if err != nil {
		return nil, fmt.Errorf("verify transparency ledger after remediation cycle: %w", err)
	}

	if err := validateRemediationConvergence(rem); err != nil {
		return nil, err
	}

	rp.mu.RLock()
	latestScenario := rp.cachedScenario
	stress := rp.cachedStress
	rp.mu.RUnlock()

	afterFleet := rem.AfterFleet
	now := time.Now().UTC().Format(time.RFC3339)
	bundle := BuildComplianceBundle(seed, now, health, &afterFleet, ledger, latestScenario, stress)
	bundle.Remediation = rem

	rp.mu.Lock()
	rp.cachedBundle = bundle
	rp.cachedFleet = &afterFleet
	rp.cachedRemediation = rem
	rp.cachedLedger = ledger
	rp.lastUpdatedAt = now
	rp.mu.Unlock()

	return bundle, nil
}

func validateRemediationConvergence(rem *client.FleetRemediationReport) error {
	if rem == nil {
		return errors.New("remediation report is nil")
	}
	if rem.AfterAdmitted != rem.FleetSize || rem.AfterQuarantined != 0 {
		return fmt.Errorf("remediation did not converge: after_admitted=%d/%d after_quarantined=%d",
			rem.AfterAdmitted, rem.FleetSize, rem.AfterQuarantined)
	}
	if rem.PqSessionsReprovisioned != rem.FleetSize {
		return fmt.Errorf("post-quantum session re-provisioning incomplete: %d/%d",
			rem.PqSessionsReprovisioned, rem.FleetSize)
	}
	if !rem.AllDiceVerified {
		return errors.New("remediation convergence failed: not all nodes passed TCG DICE verification")
	}
	if !rem.AllNvPolicyUnsealed {
		return errors.New("remediation convergence failed: not all nodes passed compound PolicyPCR+PolicyNV unseal")
	}
	if rem.AfterAvgScore < 100.0 {
		return fmt.Errorf("remediation convergence failed: after_avg_score=%.2f (expected 100.0)", rem.AfterAvgScore)
	}
	return nil
}

// ExportSBOM fetches and verifies the signed canonical firmware SBOM for a scenario.
func (rp *RelyingParty) ExportSBOM(ctx context.Context, scenarioID string, seed uint64) (*client.SbomEndpointResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if seed == 0 {
		seed = client.DefaultSeed
	}
	resp, err := rp.cli.GetSBOM(ctx, scenarioID, seed)
	if err != nil {
		return nil, err
	}
	if !resp.SignatureVerified {
		return resp, fmt.Errorf("SBOM Ed25519 signature verification failed for scenario %q", scenarioID)
	}
	return resp, nil
}

// AuditCustomSPI submits raw hex-encoded SPI-flash firmware bytes for forensic hex-diff and entropy auditing.
func (rp *RelyingParty) AuditCustomSPI(ctx context.Context, spiImageHex, policyProfile string) (*client.CustomSpiAuditResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return rp.cli.AuditCustomSPI(ctx, spiImageHex, normalizePolicyOrDefault(policyProfile))
}

// CheckPolicy attests a scenario with a fresh 32-byte crypto/rand nonce against the requested Zero-Trust policy profile.
func (rp *RelyingParty) CheckPolicy(ctx context.Context, scenarioID string, seed uint64, policyProfile string) (*client.ScenarioAttestationReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if seed == 0 {
		seed = client.DefaultSeed
	}
	nonceHex, err := generateChallengeNonceHex()
	if err != nil {
		return nil, fmt.Errorf("generate challenge nonce: %w", err)
	}
	rep, err := rp.cli.AttestScenarioWithPolicy(ctx, scenarioID, nonceHex, seed, normalizePolicyOrDefault(policyProfile))
	if err != nil {
		return nil, err
	}
	rp.RecordScenarioReport(rep)
	return rep, nil
}

// BuildComplianceBundle computes executive hardware-assurance metrics and returns a unified bundle.
func BuildComplianceBundle(
	seed uint64,
	generatedAt string,
	health *client.HealthResponse,
	fleet *client.FleetAttestationReport,
	ledger *client.LedgerVerificationReport,
	latestScenario *client.ScenarioAttestationReport,
	stress *StressReport,
) *ComplianceBundle {
	if generatedAt == "" {
		generatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	summary := computeSummary(fleet, ledger)
	policy := summary.PolicyProfile
	if policy == "" {
		policy = client.DefaultPolicyProfile
	}
	return &ComplianceBundle{
		Author:         client.AuthorAttribution,
		Platform:       client.PlatformName,
		ControlPlane:   client.ControlPlaneName,
		Version:        client.Version,
		GeneratedAt:    generatedAt,
		Seed:           seed,
		PolicyProfile:  policy,
		Health:         health,
		Fleet:          fleet,
		Ledger:         ledger,
		LatestScenario: latestScenario,
		Stress:         stress,
		Summary:        summary,
	}
}

func computeSummary(fleet *client.FleetAttestationReport, ledger *client.LedgerVerificationReport) AuditExecutiveSummary {
	var s AuditExecutiveSummary
	if fleet != nil {
		s.PolicyProfile = fleet.PolicyProfile
		if s.PolicyProfile == "" {
			s.PolicyProfile = client.DefaultPolicyProfile
		}
		s.FleetSize = fleet.FleetSize
		if s.FleetSize == 0 {
			s.FleetSize = fleet.TotalNodes
		}
		s.TotalNodes = fleet.TotalNodes
		s.AdmittedCount = fleet.AdmittedCount
		s.QuarantinedCount = fleet.QuarantinedCount
		s.FleetAssuranceAvg = fleet.FleetAssuranceAvg
		s.Zones = fleet.Zones
		s.MerkleRootHex = fleet.LedgerSTH.RootHash
		s.LedgerTreeSize = fleet.LedgerSTH.TreeSize
		for _, node := range fleet.Nodes {
			if node.KeyUnsealed {
				s.KeysUnsealed++
			} else {
				s.KeysSealLocked++
			}
			if node.QuoteVerified {
				s.QuotesVerified++
			}
			if node.EventLogVerified {
				s.EventLogsVerified++
			}
			if node.SecureBootPassed {
				s.SecureBootPassedCount++
			}
			if node.IsolationPassed {
				s.IsolationPassedCount++
			}
			if node.DiceVerified {
				s.DiceVerifiedCount++
			}
			if node.PqEkVerified {
				s.PqEkVerifiedCount++
			}
			if node.PqSessionProvisioned {
				s.PqSessionsProvisioned++
			}
			if node.CvmVerified {
				s.CvmVerifiedCount++
			}
			if node.AcpiPcieClean {
				s.AcpiPcieCleanCount++
			}
			if node.NvAntiRollbackOk {
				s.NvAntiRollbackCount++
			}
			for _, f := range node.Attestation.Findings {
				s.TotalFindings++
				switch strings.ToUpper(f.Severity) {
				case "CRITICAL":
					s.CriticalFindings++
				case "HIGH":
					s.HighFindings++
				case "MEDIUM":
					s.MediumFindings++
				default:
					s.InfoFindings++
				}
			}
		}
	}
	if ledger != nil {
		s.LedgerValid = ledger.Valid
		s.LedgerTreeSize = ledger.TreeSize
		if ledger.RootHash != "" {
			s.MerkleRootHex = ledger.RootHash
		}
	}
	return s
}

type stressProfile struct {
	scenarioID     string
	replay         bool
	expectAdmitted bool
	category       string // "healthy", "tampered", "replay"
}

// All 12 scenarios + stale-nonce replay (13 distinct profiles covering 100% of v1 + v2.0 attack vectors).
var stressProfiles = []stressProfile{
	{scenarioID: client.ScenarioHealthy, replay: false, expectAdmitted: true, category: "healthy"},
	{scenarioID: client.ScenarioHealthy, replay: true, expectAdmitted: false, category: "replay"},
	{scenarioID: client.ScenarioEvilMaid, replay: false, expectAdmitted: false, category: "tampered"},
	{scenarioID: client.ScenarioRogueDxe, replay: false, expectAdmitted: false, category: "tampered"},
	{scenarioID: client.ScenarioDbxRollback, replay: false, expectAdmitted: false, category: "tampered"},
	{scenarioID: client.ScenarioSmmIommuBreach, replay: false, expectAdmitted: false, category: "tampered"},
	{scenarioID: client.ScenarioEventLogSpoof, replay: false, expectAdmitted: false, category: "tampered"},
	{scenarioID: client.ScenarioPcieDmaAcsBypass, replay: false, expectAdmitted: false, category: "tampered"},
	{scenarioID: client.ScenarioBootGuardDowngrade, replay: false, expectAdmitted: false, category: "tampered"},
	{scenarioID: client.ScenarioCvmDebugLeak, replay: false, expectAdmitted: false, category: "tampered"},
	{scenarioID: client.ScenarioDiceIdentityDrift, replay: false, expectAdmitted: false, category: "tampered"},
	{scenarioID: client.ScenarioFakeAikSpoof, replay: false, expectAdmitted: false, category: "tampered"},
	{scenarioID: client.ScenarioSupplyChainMulti, replay: false, expectAdmitted: false, category: "tampered"},
}

type challengeOutcome struct {
	profile    stressProfile
	nonceHex   string
	decision   string
	latencyMs  float64
	quoteValid bool
	quoteNonce string
	err        error
}

// RunAttestationStress spawns bounded concurrent verifier goroutines generating
// fresh 32-byte crypto/rand anti-replay nonces per challenge and fanning all 12
// scenarios + stale-nonce replay into live Rust veriboot-core under CLASSIFIED_TOP_SECRET.
// It strictly enforces 0 false admissions across all 11 attack vectors and replayed quotes.
func (rp *RelyingParty) RunAttestationStress(ctx context.Context, workers, challengesPerWorker int) (*StressReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if workers < 1 || workers > maxStressWorkers {
		return nil, fmt.Errorf("workers must be between 1 and %d, got %d", maxStressWorkers, workers)
	}
	if challengesPerWorker < 1 || challengesPerWorker > maxStressChallengesPerWorker {
		return nil, fmt.Errorf("challengesPerWorker must be between 1 and %d, got %d", maxStressChallengesPerWorker, challengesPerWorker)
	}

	total := workers * challengesPerWorker
	outcomes := make([]challengeOutcome, total)

	startAll := time.Now()
	var wg sync.WaitGroup
	wg.Add(workers)

	for w := 0; w < workers; w++ {
		workerID := w
		go func() {
			defer wg.Done()
			for i := 0; i < challengesPerWorker; i++ {
				idx := workerID*challengesPerWorker + i
				prof := stressProfiles[idx%len(stressProfiles)]

				nonceHex, err := generateChallengeNonceHex()
				if err != nil {
					outcomes[idx] = challengeOutcome{profile: prof, err: fmt.Errorf("generate crypto/rand nonce: %w", err)}
					continue
				}

				seed := client.DefaultSeed + uint64(idx%17)
				req := client.AttestScenarioRequest{
					ScenarioID:          prof.scenarioID,
					Seed:                &seed,
					NonceHex:            nonceHex,
					SimulateNonceReplay: prof.replay,
					PolicyProfile:       client.PolicyClassifiedTopSecret,
				}

				reqStart := time.Now()
				resp, err := rp.cli.AttestScenario(ctx, req)
				elapsedMs := float64(time.Since(reqStart).Microseconds()) / 1000.0

				if err != nil {
					outcomes[idx] = challengeOutcome{
						profile:   prof,
						nonceHex:  nonceHex,
						latencyMs: elapsedMs,
						err:       fmt.Errorf("worker %d challenge %d (%s): %w", workerID, i, prof.scenarioID, err),
					}
					continue
				}

				outcomes[idx] = challengeOutcome{
					profile:    prof,
					nonceHex:   nonceHex,
					decision:   resp.Decision,
					latencyMs:  elapsedMs,
					quoteValid: resp.TpmQuote.Verified,
					quoteNonce: resp.TpmQuote.QuoteNonceHex,
				}
			}
		}()
	}

	wg.Wait()
	elapsedAll := time.Since(startAll)

	report := &StressReport{
		Workers:             workers,
		ChallengesPerWorker: challengesPerWorker,
		TotalChallenges:     total,
		DurationMs:          round2(float64(elapsedAll.Microseconds()) / 1000.0),
	}

	latencies := make([]float64, 0, total)
	seenNonces := make(map[string]struct{}, total)
	coveredAttackVectors := make(map[string]struct{}, 12)
	var firstErr error
	var nonceBindingErr error

	for _, oc := range outcomes {
		if oc.err != nil {
			if firstErr == nil {
				firstErr = oc.err
			}
			continue
		}
		latencies = append(latencies, oc.latencyMs)
		if oc.nonceHex != "" {
			seenNonces[oc.nonceHex] = struct{}{}
		}

		switch oc.profile.category {
		case "healthy":
			report.HealthyChallenges++
		case "replay":
			report.ReplayChallenges++
			coveredAttackVectors["stale-nonce-replay"] = struct{}{}
		default:
			report.TamperedChallenges++
			coveredAttackVectors[oc.profile.scenarioID] = struct{}{}
		}

		isAdmitted := oc.decision == client.AdmissionAdmitted
		if isAdmitted {
			report.AdmittedCount++
		} else {
			report.QuarantinedCount++
		}

		if oc.profile.expectAdmitted {
			if !isAdmitted {
				report.FalseQuarantines++
			}
			if nonceBindingErr == nil && (!oc.quoteValid || !strings.EqualFold(oc.quoteNonce, oc.nonceHex)) {
				nonceBindingErr = fmt.Errorf("healthy challenge quote nonce mismatch: expected=%s got=%s verified=%v", oc.nonceHex, oc.quoteNonce, oc.quoteValid)
			}
		} else {
			if isAdmitted {
				report.FalseAdmissions++
			}
			if oc.profile.replay && oc.quoteValid && nonceBindingErr == nil {
				nonceBindingErr = fmt.Errorf("replayed stale-nonce challenge unexpectedly passed quote verification")
			}
		}
	}

	if firstErr != nil {
		return nil, firstErr
	}
	if nonceBindingErr != nil {
		return nil, nonceBindingErr
	}

	report.AttackVectorsCovered = len(coveredAttackVectors)
	report.UniqueNoncesVerified = len(seenNonces)
	if report.UniqueNoncesVerified != total {
		return nil, fmt.Errorf("nonce uniqueness violation: expected %d distinct crypto/rand nonces, got %d", total, report.UniqueNoncesVerified)
	}

	if elapsedAll > 0 {
		report.AttestationsPerSec = round2(float64(total) / elapsedAll.Seconds())
	}

	slices.Sort(latencies)
	report.LatencyP50Ms = round2(percentile(latencies, 0.50))
	report.LatencyP95Ms = round2(percentile(latencies, 0.95))
	report.LatencyP99Ms = round2(percentile(latencies, 0.99))
	if len(latencies) > 0 {
		report.MaxLatencyMs = round2(latencies[len(latencies)-1])
	}
	report.ZeroFalseAdmissionPassed = report.FalseAdmissions == 0

	rp.mu.Lock()
	rp.cachedStress = report
	if rp.cachedBundle != nil {
		copied := *rp.cachedBundle
		copied.Stress = report
		rp.cachedBundle = &copied
	}
	rp.mu.Unlock()

	if report.FalseAdmissions > 0 {
		return report, fmt.Errorf("SECURITY VIOLATION: %d tampered/replayed hardware scenarios were falsely ADMITTED (must be 0)", report.FalseAdmissions)
	}
	if report.FalseQuarantines > 0 {
		return report, fmt.Errorf("unexpected healthy quarantine regression: %d healthy challenges were quarantined", report.FalseQuarantines)
	}

	return report, nil
}

// RecordFleetReport updates the live relying-party cache after a proxied fleet attestation.
func (rp *RelyingParty) RecordFleetReport(fleet *client.FleetAttestationReport) {
	if fleet == nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	rp.mu.Lock()
	rp.cachedFleet = fleet
	rp.lastUpdatedAt = now
	if rp.cachedBundle != nil {
		copied := *rp.cachedBundle
		copied.Fleet = fleet
		copied.Seed = fleet.Seed
		if fleet.PolicyProfile != "" {
			copied.PolicyProfile = fleet.PolicyProfile
		}
		copied.GeneratedAt = now
		copied.Summary = computeSummary(fleet, copied.Ledger)
		rp.cachedBundle = &copied
	}
	rp.mu.Unlock()
}

// RecordRemediationReport updates the live cache after a proxied fleet remediation cycle.
func (rp *RelyingParty) RecordRemediationReport(rem *client.FleetRemediationReport) {
	if rem == nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	afterFleet := rem.AfterFleet
	rp.mu.Lock()
	rp.cachedRemediation = rem
	rp.cachedFleet = &afterFleet
	rp.lastUpdatedAt = now
	if rp.cachedBundle != nil {
		copied := *rp.cachedBundle
		copied.Remediation = rem
		copied.Fleet = &afterFleet
		copied.Seed = rem.Seed
		if rem.PolicyProfile != "" {
			copied.PolicyProfile = rem.PolicyProfile
		}
		copied.GeneratedAt = now
		copied.Summary = computeSummary(&afterFleet, copied.Ledger)
		rp.cachedBundle = &copied
	}
	rp.mu.Unlock()
}

// RecordScenarioReport updates the live cache after a proxied single-scenario attestation.
func (rp *RelyingParty) RecordScenarioReport(sc *client.ScenarioAttestationReport) {
	if sc == nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	rp.mu.Lock()
	rp.cachedScenario = sc
	rp.lastUpdatedAt = now
	if rp.cachedBundle != nil {
		copied := *rp.cachedBundle
		copied.LatestScenario = sc
		rp.cachedBundle = &copied
	}
	rp.mu.Unlock()
}

// RecordLedgerReport updates the cached ledger verification status.
func (rp *RelyingParty) RecordLedgerReport(ledger *client.LedgerVerificationReport) {
	if ledger == nil {
		return
	}
	rp.mu.Lock()
	rp.cachedLedger = ledger
	if rp.cachedBundle != nil {
		copied := *rp.cachedBundle
		copied.Ledger = ledger
		copied.Summary = computeSummary(copied.Fleet, ledger)
		rp.cachedBundle = &copied
	}
	rp.mu.Unlock()
}

// ResetCache clears cached fleet, remediation, scenario, ledger, and stress telemetry after /api/v1/reset.
func (rp *RelyingParty) ResetCache() {
	rp.mu.Lock()
	rp.cachedBundle = nil
	rp.cachedFleet = nil
	rp.cachedRemediation = nil
	rp.cachedScenario = nil
	rp.cachedLedger = nil
	rp.cachedStress = nil
	rp.lastUpdatedAt = ""
	rp.mu.Unlock()
}

// CachedSummary returns the control-plane cache summary for GET /api/v1/control/status,
// or nil when no fleet, remediation, or scenario attestation has been observed yet.
func (rp *RelyingParty) CachedSummary() *FleetCacheSummary {
	rp.mu.RLock()
	defer rp.mu.RUnlock()

	if rp.cachedFleet == nil && rp.cachedScenario == nil && rp.cachedRemediation == nil {
		return nil
	}
	s := &FleetCacheSummary{
		HasFleet:       rp.cachedFleet != nil,
		HasScenario:    rp.cachedScenario != nil,
		HasRemediation: rp.cachedRemediation != nil,
		GeneratedAt:    rp.lastUpdatedAt,
	}
	if rp.cachedFleet != nil {
		s.Seed = rp.cachedFleet.Seed
		s.PolicyProfile = rp.cachedFleet.PolicyProfile
		s.TotalNodes = rp.cachedFleet.TotalNodes
		s.AdmittedCount = rp.cachedFleet.AdmittedCount
		s.QuarantinedCount = rp.cachedFleet.QuarantinedCount
		s.MerkleRootHex = rp.cachedFleet.LedgerSTH.RootHash
		if s.GeneratedAt == "" {
			s.GeneratedAt = rp.cachedFleet.GeneratedAt
		}
	}
	if rp.cachedScenario != nil {
		s.LastScenarioID = rp.cachedScenario.ScenarioID
		if s.MerkleRootHex == "" {
			s.MerkleRootHex = rp.cachedScenario.LedgerReceipt.RootHash
		}
		if s.Seed == 0 {
			s.Seed = rp.cachedScenario.Seed
		}
	}
	if rp.cachedLedger != nil {
		s.LedgerVerified = rp.cachedLedger.Valid
		if rp.cachedLedger.RootHash != "" {
			s.MerkleRootHex = rp.cachedLedger.RootHash
		}
	}
	return s
}

// CachedBundle returns the latest ComplianceBundle if a fleet audit or remediation has been run,
// or constructs one from cached fleet/remediation + live VerifyLedger if needed.
func (rp *RelyingParty) CachedBundle(ctx context.Context) (*ComplianceBundle, error) {
	rp.mu.RLock()
	bundle := rp.cachedBundle
	fleet := rp.cachedFleet
	rem := rp.cachedRemediation
	scenario := rp.cachedScenario
	stress := rp.cachedStress
	rp.mu.RUnlock()

	if bundle != nil && bundle.Fleet != nil && bundle.Ledger != nil {
		return bundle, nil
	}
	if fleet != nil {
		health, _ := rp.cli.Health(ctx)
		ledger, err := rp.cli.VerifyLedger(ctx)
		if err != nil {
			return nil, fmt.Errorf("verify ledger for cached fleet: %w", err)
		}
		now := time.Now().UTC().Format(time.RFC3339)
		built := BuildComplianceBundle(fleet.Seed, now, health, fleet, ledger, scenario, stress)
		built.Remediation = rem
		rp.mu.Lock()
		rp.cachedBundle = built
		rp.cachedLedger = ledger
		rp.lastUpdatedAt = now
		rp.mu.Unlock()
		return built, nil
	}
	return nil, nil
}

func normalizePolicyOrDefault(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return client.DefaultPolicyProfile
	}
	return strings.ReplaceAll(strings.ToUpper(trimmed), "-", "_")
}

func generateChallengeNonceHex() (string, error) {
	var buf [challengeNonceBytes]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	rank := p * float64(len(sorted)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return sorted[lo]
	}
	weight := rank - float64(lo)
	return sorted[lo]*(1.0-weight) + sorted[hi]*weight
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
