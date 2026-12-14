package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/limitless-mario/veriboot-tpm/go/internal/client"
	"github.com/limitless-mario/veriboot-tpm/go/internal/dossier"
	"github.com/limitless-mario/veriboot-tpm/go/internal/relyingparty"
	"github.com/limitless-mario/veriboot-tpm/go/internal/webui"
)

func startLiveRustEngine(t *testing.T) *client.ManagedEngine {
	t.Helper()
	binPath, err := client.DiscoverEngineBinary("")
	if err != nil {
		t.Skipf("veriboot-core Rust binary not available yet (set VERIBOOT_CORE_BIN to enforce live E2E): %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	eng, err := client.StartManagedEngine(ctx, binPath)
	if err != nil {
		t.Fatalf("StartManagedEngine(%s) failed: %v", binPath, err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		if stopErr := eng.Stop(stopCtx); stopErr != nil {
			t.Errorf("ManagedEngine.Stop failed: %v", stopErr)
		}
	})
	return eng
}

func TestLiveE2E_HealthV2AndPolicyProfiles(t *testing.T) {
	eng := startLiveRustEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	health, err := eng.Client().Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if health.Version != "2.0.0" || health.ScenarioCount != 12 || health.FleetNodesConfigured != 16 {
		t.Fatalf("unexpected v2.0 health payload: %+v", health)
	}
	if !strings.Contains(health.PqEkAlgorithm, "ML-KEM-1024") || len(health.PolicyProfiles) != 3 {
		t.Fatalf("missing v2.0 PQ-EK / policy profiles in health: %+v", health)
	}

	policies, err := eng.Client().ListPolicies(ctx)
	if err != nil || len(policies.Profiles) != 3 {
		t.Fatalf("ListPolicies expected 3 profiles, got %+v err=%v", policies, err)
	}
	if policies.Profiles[0].ID != client.PolicyClassifiedTopSecret || policies.Profiles[0].MinScore != 100 {
		t.Fatalf("unexpected primary policy profile: %+v", policies.Profiles[0])
	}
}

func TestLiveE2E_All12Scenarios_1Admitted_11Quarantined(t *testing.T) {
	eng := startLiveRustEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	list, err := eng.Client().Scenarios(ctx)
	if err != nil || list.Count != 12 {
		t.Fatalf("GET /api/v1/scenarios expected 12 scenarios, got %+v err=%v", list, err)
	}

	admitted := 0
	quarantined := 0
	for _, scID := range client.AllScenarioIDs {
		rep, err := eng.Client().AttestScenarioWithPolicy(ctx, scID, "", 2026, client.PolicyClassifiedTopSecret)
		if err != nil {
			t.Fatalf("AttestScenario(%s) failed: %v", scID, err)
		}
		if scID == client.ScenarioHealthy {
			admitted++
			if rep.Decision != client.AdmissionAdmitted || rep.AssuranceScore != 100 {
				t.Fatalf("healthy scenario failed: decision=%s score=%d", rep.Decision, rep.AssuranceScore)
			}
			if !rep.DiceReport.Verified || !rep.PqEkActivation.Verified || !rep.PqEkActivation.SessionKeyProvisioned || !rep.NvPolicy.CompoundPolicyUnsealed || !rep.AcpiPcieReport.Passed || !rep.CvmReport.Passed || !rep.SbomSummary.SignatureVerified {
				t.Fatalf("healthy scenario missing v2.0 assurance invariants: dice=%v pq=%v sess=%v nv=%v acpi=%v cvm=%v sbom=%v",
					rep.DiceReport.Verified, rep.PqEkActivation.Verified, rep.PqEkActivation.SessionKeyProvisioned,
					rep.NvPolicy.CompoundPolicyUnsealed, rep.AcpiPcieReport.Passed, rep.CvmReport.Passed, rep.SbomSummary.SignatureVerified)
			}
			continue
		}

		quarantined++
		if rep.Decision != client.AdmissionQuarantined {
			t.Fatalf("SECURITY REGRESSION: compromised scenario %s was %s instead of QUARANTINED", scID, rep.Decision)
		}
		switch scID {
		case client.ScenarioEventLogSpoof:
			if rep.EventLogReplay.Verified || len(rep.EventLogReplay.MismatchedPcrs) == 0 {
				t.Fatalf("eventlog-spoof-desync did not fail event log replay: %+v", rep.EventLogReplay)
			}
		case client.ScenarioSmmIommuBreach:
			if rep.Isolation.Passed || !rep.PaddingEntropy.Suspicious {
				t.Fatalf("smm-iommu-dma-breach expected isolation fail + suspicious entropy")
			}
		case client.ScenarioPcieDmaAcsBypass:
			if rep.AcpiPcieReport.Passed || len(rep.AcpiPcieReport.Violations) == 0 {
				t.Fatalf("pcie-dma-acs-bypass expected ACPI/PCIe violations: %+v", rep.AcpiPcieReport)
			}
		case client.ScenarioBootGuardDowngrade:
			if rep.NvPolicy.NvAntiRollbackOk || rep.NvPolicy.CompoundPolicyUnsealed || rep.AcpiPcieReport.Passed {
				t.Fatalf("bootguard-profile-downgrade expected NV rollback & BootGuard fail: nv=%+v acpi=%+v", rep.NvPolicy, rep.AcpiPcieReport)
			}
		case client.ScenarioCvmDebugLeak:
			if rep.CvmReport.Passed || rep.CvmReport.DebugDisabled {
				t.Fatalf("cvm-debug-enclave-leak expected CVM debug fail: %+v", rep.CvmReport)
			}
		case client.ScenarioDiceIdentityDrift:
			if rep.DiceReport.Verified || len(rep.DiceReport.DriftedLayers) == 0 {
				t.Fatalf("dice-cdi-identity-drift expected drifted DICE layers: %+v", rep.DiceReport)
			}
		case client.ScenarioFakeAikSpoof:
			if rep.PqEkActivation.Verified || rep.PqEkActivation.Status != client.PqEkStatusRejectedAik {
				t.Fatalf("fake-aik-mitm-spoof expected REJECTED_FAKE_AIK: %+v", rep.PqEkActivation)
			}
		case client.ScenarioSupplyChainMulti:
			if len(rep.Findings) < 2 || len(rep.HexDiffs) == 0 {
				t.Fatalf("supply-chain-multi-fault expected multi-fault findings + hex diffs")
			}
		}
	}
	if admitted != 1 || quarantined != 11 {
		t.Fatalf("expected 1 ADMITTED / 11 QUARANTINED across 12 scenarios, got %d / %d", admitted, quarantined)
	}
}

func TestLiveE2E_FleetAudit_16Nodes_4Zones(t *testing.T) {
	eng := startLiveRustEngine(t)
	rp, err := relyingparty.New(eng.Client())
	if err != nil {
		t.Fatalf("relyingparty.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	bundle, err := rp.RunFleetAudit(ctx, 2026)
	if err != nil {
		t.Fatalf("RunFleetAudit (16-node): %v", err)
	}
	if bundle.Fleet.TotalNodes != 16 || bundle.Fleet.AdmittedCount != 5 || bundle.Fleet.QuarantinedCount != 11 {
		t.Fatalf("expected 5/16 ADMITTED & 11/16 QUARANTINED, got %d/%d & %d",
			bundle.Fleet.AdmittedCount, bundle.Fleet.TotalNodes, bundle.Fleet.QuarantinedCount)
	}
	if len(bundle.Fleet.Zones) != 4 {
		t.Fatalf("expected 4 security zones, got %d", len(bundle.Fleet.Zones))
	}
	if bundle.Ledger == nil || !bundle.Ledger.Valid || bundle.Ledger.TreeSize < 16 {
		t.Fatalf("expected valid ledger after 16-node fleet, got %+v", bundle.Ledger)
	}

	// Render all 4 v2.0 dossier formats against real 16-node Rust payloads.
	asciiOut, err := dossier.RenderASCII(bundle)
	if err != nil || !strings.Contains(asciiOut, "5/16 ADMITTED") || !strings.Contains(asciiOut, "11/16 QUARANTINED") {
		t.Fatalf("RenderASCII failed: err=%v", err)
	}
	mdOut, err := dossier.RenderMarkdown(bundle)
	if err != nil || !strings.Contains(mdOut, client.AuthorAttribution) {
		t.Fatalf("RenderMarkdown failed: err=%v", err)
	}
	jsonOut, err := dossier.RenderJSON(bundle)
	if err != nil || !strings.Contains(jsonOut, dossier.SchemaVersion) {
		t.Fatalf("RenderJSON failed: err=%v", err)
	}
	htmlOut, err := dossier.RenderHTML(bundle)
	if err != nil || !strings.Contains(htmlOut, client.AuthorAttribution) || strings.Contains(htmlOut, "https://") {
		t.Fatalf("RenderHTML failed or contained external URL: err=%v", err)
	}
}

func TestLiveE2E_FleetAudit_8Nodes_V1Compat(t *testing.T) {
	eng := startLiveRustEngine(t)
	rp, err := relyingparty.New(eng.Client())
	if err != nil {
		t.Fatalf("relyingparty.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	bundle, err := rp.RunFleetAuditWithOptions(ctx, 2026, client.PolicyClassifiedTopSecret, 8)
	if err != nil {
		t.Fatalf("RunFleetAuditWithOptions(8): %v", err)
	}
	if bundle.Fleet.TotalNodes != 8 || bundle.Fleet.AdmittedCount != 3 || bundle.Fleet.QuarantinedCount != 5 {
		t.Fatalf("expected v1-compat 3/8 ADMITTED & 5/8 QUARANTINED, got %d/%d",
			bundle.Fleet.AdmittedCount, bundle.Fleet.QuarantinedCount)
	}
}

func TestLiveE2E_ZeroTrustPolicyProfileDifferential(t *testing.T) {
	eng := startLiveRustEngine(t)
	rp, err := relyingparty.New(eng.Client())
	if err != nil {
		t.Fatalf("relyingparty.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for _, profile := range []string{client.PolicyClassifiedTopSecret, client.PolicyConfidentialCloud, client.PolicyStandardEnterprise} {
		rep, err := rp.CheckPolicy(ctx, client.ScenarioHealthy, 2026, profile)
		if err != nil {
			t.Fatalf("CheckPolicy(%s) failed: %v", profile, err)
		}
		if rep.PolicyProfile != profile || !rep.PolicyEvaluation.Passed || rep.Decision != client.AdmissionAdmitted {
			t.Fatalf("expected healthy host ADMITTED under %s, got %+v", profile, rep.PolicyEvaluation)
		}
	}

	// Fake AIK spoof must be quarantined under CLASSIFIED_TOP_SECRET with failed PQ_EK_CREDENTIAL_ACTIVATED rule.
	fakeAik, err := rp.CheckPolicy(ctx, client.ScenarioFakeAikSpoof, 2026, client.PolicyClassifiedTopSecret)
	if err != nil {
		t.Fatalf("CheckPolicy(fake-aik) failed: %v", err)
	}
	if fakeAik.Decision != client.AdmissionQuarantined || fakeAik.PolicyEvaluation.Passed {
		t.Fatalf("expected fake-aik QUARANTINED under CLASSIFIED_TOP_SECRET")
	}
}

func TestLiveE2E_ClosedLoopAutonomousFleetRemediation(t *testing.T) {
	eng := startLiveRustEngine(t)
	rp, err := relyingparty.New(eng.Client())
	if err != nil {
		t.Fatalf("relyingparty.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	bundle, err := rp.RunRemediationCycle(ctx, 2026, client.PolicyClassifiedTopSecret, 16)
	if err != nil {
		t.Fatalf("RunRemediationCycle failed: %v", err)
	}
	rem := bundle.Remediation
	if rem.BeforeAdmitted != 5 || rem.BeforeQuarantined != 11 {
		t.Fatalf("unexpected before counts: %d/%d", rem.BeforeAdmitted, rem.BeforeQuarantined)
	}
	if rem.AfterAdmitted != 16 || rem.AfterQuarantined != 0 || rem.RemediatedNodes != 11 {
		t.Fatalf("unexpected after counts: admitted=%d quarantined=%d remediated=%d",
			rem.AfterAdmitted, rem.AfterQuarantined, rem.RemediatedNodes)
	}
	if rem.PqSessionsReprovisioned != 16 || !rem.AllDiceVerified || !rem.AllNvPolicyUnsealed || rem.AfterAvgScore != 100.0 {
		t.Fatalf("unexpected remediation post-conditions: pq=%d dice=%v nv=%v avg=%.2f",
			rem.PqSessionsReprovisioned, rem.AllDiceVerified, rem.AllNvPolicyUnsealed, rem.AfterAvgScore)
	}
	if bundle.Ledger == nil || !bundle.Ledger.Valid {
		t.Fatalf("ledger invalid after remediation: %+v", bundle.Ledger)
	}

	// Render remediation compliance dossier in ASCII and HTML.
	asciiOut, err := dossier.RenderASCII(bundle)
	if err != nil || !strings.Contains(asciiOut, "CLOSED-LOOP AUTONOMOUS FIRMWARE REMEDIATION DELTA") {
		t.Fatalf("remediation RenderASCII failed: err=%v", err)
	}
	htmlOut, err := dossier.RenderHTML(bundle)
	if err != nil || !strings.Contains(htmlOut, "Closed-Loop Autonomous Firmware Remediation Delta") {
		t.Fatalf("remediation RenderHTML failed: err=%v", err)
	}
}

func TestLiveE2E_SingleNodeRemediation(t *testing.T) {
	eng := startLiveRustEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for _, sc := range []string{client.ScenarioFakeAikSpoof, client.ScenarioDiceIdentityDrift} {
		rep, err := eng.Client().RemediateNode(ctx, "enclave-test", sc, 2026, client.PolicyClassifiedTopSecret)
		if err != nil {
			t.Fatalf("RemediateNode(%s) failed: %v", sc, err)
		}
		if !rep.Remediated || rep.BeforeDecision != client.AdmissionQuarantined || rep.AfterDecision != client.AdmissionAdmitted || rep.AfterScore != 100 {
			t.Fatalf("unexpected single-node remediation (%s): before=%s(%d) after=%s(%d)",
				sc, rep.BeforeDecision, rep.BeforeScore, rep.AfterDecision, rep.AfterScore)
		}
		if !rep.PqSessionProvisioned || !rep.DiceVerifiedAfter || !rep.NvPolicyUnsealedAfter || len(rep.Actions) == 0 {
			t.Fatalf("incomplete single-node post-remediation state (%s): %+v", sc, rep)
		}
	}
}

func TestLiveE2E_SignedSBOMExportAndHexDiffs(t *testing.T) {
	eng := startLiveRustEngine(t)
	rp, err := relyingparty.New(eng.Client())
	if err != nil {
		t.Fatalf("relyingparty.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cleanSBOM, err := rp.ExportSBOM(ctx, client.ScenarioHealthy, 2026)
	if err != nil {
		t.Fatalf("ExportSBOM(healthy) failed: %v", err)
	}
	if !cleanSBOM.SignatureVerified || cleanSBOM.SBOM.Schema != "veriboot-sbom-v2" || len(cleanSBOM.SBOM.Components) < 7 || len(cleanSBOM.HexDiffs) != 0 {
		t.Fatalf("unexpected clean SBOM: sig=%v schema=%s comps=%d diffs=%d",
			cleanSBOM.SignatureVerified, cleanSBOM.SBOM.Schema, len(cleanSBOM.SBOM.Components), len(cleanSBOM.HexDiffs))
	}

	tamperedSBOM, err := rp.ExportSBOM(ctx, client.ScenarioEvilMaid, 2026)
	if err != nil {
		t.Fatalf("ExportSBOM(evil-maid) failed: %v", err)
	}
	if !tamperedSBOM.SignatureVerified || len(tamperedSBOM.HexDiffs) == 0 || tamperedSBOM.HexDiffs[0].ChangedBits == 0 {
		t.Fatalf("expected verified SBOM with non-empty forensic hex diffs on evil-maid")
	}
}

func TestLiveE2E_CustomSpiHexAuditCleanTamperedAndInvalid(t *testing.T) {
	eng := startLiveRustEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Invalid hex must be rejected with HTTP 400 INVALID_SPI_HEX.
	_, err := eng.Client().AuditCustomSPI(ctx, "not-valid-hex!", client.PolicyClassifiedTopSecret)
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 APIError on malformed SPI hex, got %v", err)
	}

	// Synthetic tampered payload must be QUARANTINED with forensic hex diffs vs golden image.
	tampered := make([]byte, 512)
	copy(tampered, []byte("FVH1TAMPERED_PAYLOAD"))
	res, err := eng.Client().AuditCustomSPI(ctx, hex.EncodeToString(tampered), client.PolicyClassifiedTopSecret)
	if err != nil {
		t.Fatalf("AuditCustomSPI tampered failed: %v", err)
	}
	if res.Decision != client.AdmissionQuarantined || res.TotalChangedBytes == 0 || res.DiffHunkCount == 0 {
		t.Fatalf("expected QUARANTINED with hex diffs for tampered SPI, got %+v", res)
	}
}

func TestLiveE2E_StaleNonceReplayRejected(t *testing.T) {
	eng := startLiveRustEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var rawNonce [32]byte
	if _, err := rand.Read(rawNonce[:]); err != nil {
		t.Fatalf("crypto/rand: %v", err)
	}
	nonceHex := hex.EncodeToString(rawNonce[:])
	seed := uint64(2026)

	fresh, err := eng.Client().AttestScenario(ctx, client.AttestScenarioRequest{
		ScenarioID:          client.ScenarioHealthy,
		Seed:                &seed,
		NonceHex:            nonceHex,
		SimulateNonceReplay: false,
		PolicyProfile:       client.PolicyClassifiedTopSecret,
	})
	if err != nil {
		t.Fatalf("fresh AttestScenario failed: %v", err)
	}
	if fresh.Decision != client.AdmissionAdmitted || !fresh.TpmQuote.Verified || !strings.EqualFold(fresh.TpmQuote.QuoteNonceHex, nonceHex) {
		t.Fatalf("expected fresh healthy attestation ADMITTED with matching nonce, got decision=%s verified=%v",
			fresh.Decision, fresh.TpmQuote.Verified)
	}

	replayed, err := eng.Client().AttestScenario(ctx, client.AttestScenarioRequest{
		ScenarioID:          client.ScenarioHealthy,
		Seed:                &seed,
		NonceHex:            nonceHex,
		SimulateNonceReplay: true,
		PolicyProfile:       client.PolicyClassifiedTopSecret,
	})
	if err != nil {
		t.Fatalf("replayed AttestScenario failed: %v", err)
	}
	if replayed.Decision != client.AdmissionQuarantined || replayed.TpmQuote.Verified {
		t.Fatalf("SECURITY REGRESSION: stale-nonce replay must be QUARANTINED with quote.verified=false")
	}
}

func TestLiveE2E_ConcurrentAll12ScenariosStressZeroFalseAdmissions(t *testing.T) {
	eng := startLiveRustEngine(t)
	rp, err := relyingparty.New(eng.Client())
	if err != nil {
		t.Fatalf("relyingparty.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 4 concurrent Go workers x 13 challenges = 52 live Rust<->Go attestations across ALL 12 scenarios + replay.
	report, err := rp.RunAttestationStress(ctx, 4, 13)
	if err != nil {
		t.Fatalf("RunAttestationStress failed: %v", err)
	}
	if report.TotalChallenges != 52 || report.UniqueNoncesVerified != 52 || report.AttackVectorsCovered != 12 {
		t.Fatalf("unexpected challenge/nonce/vector counts: %+v", report)
	}
	if report.FalseAdmissions != 0 || report.FalseQuarantines != 0 || !report.ZeroFalseAdmissionPassed {
		t.Fatalf("stress gate violation: %+v", report)
	}
	t.Logf("Live Rust<->Go v2.0 Concurrent Stress (12 scenarios + replay): %d challenges in %.2f ms (%.2f att/s, p50=%.2fms p95=%.2fms p99=%.2fms, 0 false admissions)",
		report.TotalChallenges, report.DurationMs, report.AttestationsPerSec,
		report.LatencyP50Ms, report.LatencyP95Ms, report.LatencyP99Ms)
}

func TestLiveE2E_LedgerResetSSEAndWebConsoleV2Smoke(t *testing.T) {
	eng := startLiveRustEngine(t)
	rp, err := relyingparty.New(eng.Client())
	if err != nil {
		t.Fatalf("relyingparty.New: %v", err)
	}
	srv, err := webui.NewServer(rp)
	if err != nil {
		t.Fatalf("webui.NewServer: %v", err)
	}
	web := httptest.NewServer(srv.Handler())
	defer web.Close()

	// 1. Verify embedded console HTML & JS + strict CSP headers.
	for _, asset := range []string{"/", "/app.js"} {
		resp, err := http.Get(web.URL + asset)
		if err != nil {
			t.Fatalf("GET %s failed: %v", asset, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("GET %s returned status=%d len=%d", asset, resp.StatusCode, len(body))
		}
		if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("GET %s missing security headers", asset)
		}
	}

	// 2. Verify Go control status & proxied v2.0 policies + SBOM + custom-spi.
	stResp, err := http.Get(web.URL + "/api/v1/control/status")
	if err != nil {
		t.Fatalf("GET /api/v1/control/status: %v", err)
	}
	var status webui.ControlStatus
	_ = json.NewDecoder(stResp.Body).Decode(&status)
	stResp.Body.Close()
	if !status.EngineHealthy || status.Version != "2.0.0" || status.Engine == nil || status.Engine.ScenarioCount != 12 {
		t.Fatalf("unexpected v2.0 ControlStatus: %+v", status)
	}

	polResp, err := http.Get(web.URL + "/api/v1/policies")
	if err != nil || polResp.StatusCode != http.StatusOK {
		t.Fatalf("proxied GET /api/v1/policies failed: err=%v", err)
	}
	polResp.Body.Close()

	sbomResp, err := http.Get(web.URL + "/api/v1/sbom/" + client.ScenarioHealthy)
	if err != nil || sbomResp.StatusCode != http.StatusOK {
		t.Fatalf("proxied GET /api/v1/sbom failed: err=%v", err)
	}
	sbomResp.Body.Close()

	// 3. Subscribe to live SSE stream and trigger proxied remediation + reset.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	eventCh := make(chan client.StreamEvent, 32)
	streamErrCh := make(chan error, 1)
	go func() {
		streamErrCh <- eng.Client().StreamEvents(streamCtx, func(ev client.StreamEvent) error {
			select {
			case eventCh <- ev:
			default:
			}
			return nil
		})
	}()
	time.Sleep(100 * time.Millisecond)

	remResp, err := http.Post(web.URL+"/api/v1/remediate/fleet", "application/json", strings.NewReader(`{"seed":2026,"fleet_size":16}`))
	if err != nil {
		t.Fatalf("POST /api/v1/remediate/fleet via proxy: %v", err)
	}
	var rem client.FleetRemediationReport
	_ = json.NewDecoder(remResp.Body).Decode(&rem)
	remResp.Body.Close()
	if rem.AfterAdmitted != 16 || rem.AfterQuarantined != 0 {
		t.Fatalf("proxied remediation unexpected result: %d/%d", rem.AfterAdmitted, rem.AfterQuarantined)
	}

	select {
	case ev := <-eventCh:
		if ev.Payload == nil || ev.Payload.Summary == "" {
			t.Fatalf("unexpected SSE event payload: %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for live Rust SSE event")
	}
	cancelStream()
	<-streamErrCh

	// 4. Export live compliance dossiers (html, md, json) after remediation.
	for _, format := range []string{"html", "md", "json"} {
		resp, err := http.Get(web.URL + "/api/v1/control/dossier?format=" + format)
		if err != nil {
			t.Fatalf("GET dossier format=%s: %v", format, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), client.AuthorAttribution) {
			t.Fatalf("live dossier format=%s failed: status=%d", format, resp.StatusCode)
		}
	}

	// 5. Reset ledger and confirm clean tree_size == 0.
	reset, err := eng.Client().Reset(ctx)
	if err != nil || !reset.Reset || reset.LedgerTreeSize != 0 {
		t.Fatalf("Reset failed: %+v err=%v", reset, err)
	}
}
