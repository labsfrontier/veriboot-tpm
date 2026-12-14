package relyingparty

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/limitless-mario/veriboot-tpm/go/internal/client"
)

type mockEngineOpts struct {
	injectFalseAdmission bool
	breakRemediation     bool
	invalidSbomSignature bool
}

func newMockEngineServer(t *testing.T, opts mockEngineOpts) *httptest.Server {
	t.Helper()

	var mu sync.Mutex
	seenNonces := make(map[string]int)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.HealthResponse{
			Status:               "ok",
			Service:              "veriboot-core",
			Version:              "2.0.0",
			Author:               client.AuthorAttribution,
			TpmFirmwareVersion:   "0x20260401",
			PcrSelectionMask:     919,
			PcrSelectionIndices:  []uint32{0, 1, 2, 4, 7, 8, 9},
			ScenariosAvailable:   12,
			ScenarioCount:        12,
			FleetNodesConfigured: 16,
			PolicyProfiles:       []string{client.PolicyClassifiedTopSecret, client.PolicyConfidentialCloud, client.PolicyStandardEnterprise},
			PqEkAlgorithm:        "ML-KEM-1024+X25519+ChaCha20Poly1305",
			LedgerTreeSize:       16,
			LedgerRootHash:       strings.Repeat("ab", 32),
		})
	})

	fleetHandler := func(w http.ResponseWriter, r *http.Request) {
		var req client.AttestFleetRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		seed := client.DefaultSeed
		if req.Seed != nil {
			seed = *req.Seed
		}
		fleetSize := client.DefaultFleetSize
		if req.FleetSize != nil && *req.FleetSize > 0 {
			fleetSize = *req.FleetSize
		}
		policy := req.PolicyProfile
		if policy == "" {
			policy = client.PolicyClassifiedTopSecret
		}

		nodes := buildMockFleetNodes(fleetSize, false)
		admitted, quarantined := countNodeDecisions(nodes)
		_ = json.NewEncoder(w).Encode(client.FleetAttestationReport{
			FleetRunID:               "fleet-v2-001",
			Seed:                     seed,
			PolicyProfile:            policy,
			FleetSize:                fleetSize,
			GeneratedAt:              "2026-12-14T05:15:00Z",
			TotalNodes:               len(nodes),
			AdmittedCount:            admitted,
			QuarantinedCount:         quarantined,
			FleetAssuranceAvg:        56.25,
			GoldenCompositeSha256Hex: strings.Repeat("aa", 32),
			GoldenCompositeSha384Hex: strings.Repeat("bb", 48),
			Zones: []client.ZoneRollup{
				{Zone: "DC-EAST", Total: 4, Admitted: 2, Quarantined: 2, AvgScore: 70.0},
				{Zone: "DC-WEST", Total: 4, Admitted: 1, Quarantined: 3, AvgScore: 55.0},
				{Zone: "AIRGAP-EU", Total: 4, Admitted: 1, Quarantined: 3, AvgScore: 52.0},
				{Zone: "SAT-OT-EDGE", Total: 4, Admitted: 1, Quarantined: 3, AvgScore: 48.0},
			},
			Nodes: nodes,
			LedgerSTH: client.SignedTreeHead{
				TreeSize:           len(nodes),
				RootHash:           strings.Repeat("cc", 32),
				SignerPublicKeyHex: strings.Repeat("dd", 32),
				SignatureHex:       strings.Repeat("ee", 64),
			},
		})
	}
	mux.HandleFunc("POST /api/v1/fleet/attest", fleetHandler)
	mux.HandleFunc("POST /api/v1/attest/fleet", fleetHandler)

	mux.HandleFunc("POST /api/v1/remediate/fleet", func(w http.ResponseWriter, r *http.Request) {
		var req client.RemediateFleetRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		fleetSize := client.DefaultFleetSize
		if req.FleetSize != nil && *req.FleetSize > 0 {
			fleetSize = *req.FleetSize
		}
		policy := req.PolicyProfile
		if policy == "" {
			policy = client.PolicyClassifiedTopSecret
		}

		afterNodes := buildMockFleetNodes(fleetSize, true)
		afterAdmitted := fleetSize
		afterQuarantined := 0
		afterAvg := 100.0
		if opts.breakRemediation {
			afterAdmitted = fleetSize - 1
			afterQuarantined = 1
			afterAvg = 93.75
		}
		_ = json.NewEncoder(w).Encode(client.FleetRemediationReport{
			RemediationRunID:        "rem-000001",
			Seed:                    client.DefaultSeed,
			PolicyProfile:           policy,
			FleetSize:               fleetSize,
			GeneratedAt:             "2026-12-14T05:16:00Z",
			BeforeAdmitted:          5,
			BeforeQuarantined:       11,
			BeforeAvgScore:          52.5,
			AfterAdmitted:           afterAdmitted,
			AfterQuarantined:        afterQuarantined,
			AfterAvgScore:           afterAvg,
			RemediatedNodes:         11,
			PqSessionsReprovisioned: afterAdmitted,
			AllDiceVerified:         !opts.breakRemediation,
			AllNvPolicyUnsealed:     !opts.breakRemediation,
			AfterFleet: client.FleetAttestationReport{
				FleetRunID:        "fleet-after-rem",
				Seed:              client.DefaultSeed,
				PolicyProfile:     policy,
				FleetSize:         fleetSize,
				TotalNodes:        fleetSize,
				AdmittedCount:     afterAdmitted,
				QuarantinedCount:  afterQuarantined,
				FleetAssuranceAvg: afterAvg,
				Nodes:             afterNodes,
				LedgerSTH: client.SignedTreeHead{
					TreeSize:           fleetSize * 2,
					RootHash:           strings.Repeat("ff", 32),
					SignerPublicKeyHex: strings.Repeat("dd", 32),
					SignatureHex:       strings.Repeat("ee", 64),
				},
			},
			LedgerSTH: client.SignedTreeHead{
				TreeSize: fleetSize * 2,
				RootHash: strings.Repeat("ff", 32),
			},
		})
	})

	mux.HandleFunc("GET /api/v1/sbom/{scenario_id}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.SbomEndpointResponse{
			ScenarioID:        r.PathValue("scenario_id"),
			Seed:              2026,
			SignatureVerified: !opts.invalidSbomSignature,
			Author:            client.AuthorAttribution,
			SBOM: client.FirmwareSbom{
				Schema:     "veriboot-sbom-v2",
				Author:     client.AuthorAttribution,
				PlatformID: "VERIBOOT-X86-64-Q35",
			},
		})
	})

	mux.HandleFunc("POST /api/v1/audit/custom-spi", func(w http.ResponseWriter, r *http.Request) {
		var req client.CustomSpiAuditRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(client.CustomSpiAuditResponse{
			Verdict:           "COMPROMISED",
			Decision:          client.AdmissionQuarantined,
			AssuranceScore:    45,
			BytesInspected:    len(req.SpiImageHex) / 2,
			GoldenBytes:       1024,
			ValidFvh1Header:   true,
			DiffHunkCount:     1,
			TotalChangedBytes: 1,
			TotalChangedBits:  1,
			PolicyProfile:     req.PolicyProfile,
			Author:            client.AuthorAttribution,
		})
	})

	mux.HandleFunc("GET /api/v1/ledger/verify", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.LedgerVerificationReport{
			Valid:                   true,
			TreeSize:                16,
			RootHash:                strings.Repeat("cc", 32),
			SignerPublicKeyHex:      strings.Repeat("dd", 32),
			SignatureHex:            strings.Repeat("ee", 64),
			SignatureValid:          true,
			MerkleRootValid:         true,
			AllInclusionProofsValid: true,
			ConsistencyValid:        true,
			VerifiedEntries:         16,
			SthCheckpointsVerified:  16,
		})
	})

	mux.HandleFunc("POST /api/v1/attest/scenario", func(w http.ResponseWriter, r *http.Request) {
		var req client.AttestScenarioRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if len(req.NonceHex) != 64 {
			http.Error(w, "expected 64-char nonce_hex", http.StatusBadRequest)
			return
		}
		mu.Lock()
		seenNonces[req.NonceHex]++
		mu.Unlock()

		isHealthy := req.ScenarioID == client.ScenarioHealthy && !req.SimulateNonceReplay
		decision := client.AdmissionQuarantined
		score := uint8(40)
		quoteValid := !req.SimulateNonceReplay
		quoteNonce := req.NonceHex
		if req.SimulateNonceReplay {
			quoteNonce = strings.Repeat("00", 32)
		}
		if isHealthy {
			decision = client.AdmissionAdmitted
			score = 100
		}
		if opts.injectFalseAdmission && req.ScenarioID == client.ScenarioFakeAikSpoof {
			decision = client.AdmissionAdmitted
		}

		_ = json.NewEncoder(w).Encode(client.ScenarioAttestationReport{
			AttestationID:  "att-stress",
			NodeID:         "stress-node",
			ScenarioID:     req.ScenarioID,
			PolicyProfile:  req.PolicyProfile,
			Decision:       decision,
			AssuranceScore: score,
			TpmQuote: client.TpmQuoteSummary{
				Verified:             quoteValid,
				ExpectedNonceHex:     req.NonceHex,
				QuoteNonceHex:        quoteNonce,
				NonceReplaySimulated: req.SimulateNonceReplay,
			},
			PolicySeal: client.PolicySealSummary{
				KeyUnsealed:  isHealthy,
				UnsealStatus: map[bool]string{true: client.UnsealStatusUnsealed, false: client.UnsealStatusDeniedMatch}[isHealthy],
			},
		})
	})

	return httptest.NewServer(mux)
}

func buildMockFleetNodes(size int, allHealthy bool) []client.FleetNodeAttestation {
	zones := []string{"DC-EAST", "DC-WEST", "AIRGAP-EU", "SAT-OT-EDGE"}
	compromised := client.AllScenarioIDs[1:]
	healthyCount := 5
	if size == 8 {
		healthyCount = 3
	}
	nodes := make([]client.FleetNodeAttestation, 0, size)
	for i := 0; i < size; i++ {
		nodeID := "enclave-" + twoDigit(i+1)
		zone := zones[i%len(zones)]
		if allHealthy || i < healthyCount {
			nodes = append(nodes, mockNode(nodeID, zone, client.ScenarioHealthy, true, 100, nil))
		} else {
			sc := compromised[(i-healthyCount)%len(compromised)]
			nodes = append(nodes, mockNode(nodeID, zone, sc, false, 35, []client.AuditFinding{{Code: "CRITICAL_BREACH", Severity: "CRITICAL"}}))
		}
	}
	return nodes
}

func twoDigit(n int) string {
	if n < 10 {
		return "0" + string(rune('0'+n))
	}
	return string(rune('0'+n/10)) + string(rune('0'+n%10))
}

func countNodeDecisions(nodes []client.FleetNodeAttestation) (int, int) {
	admitted, quarantined := 0, 0
	for _, n := range nodes {
		if n.Decision == client.AdmissionAdmitted {
			admitted++
		} else {
			quarantined++
		}
	}
	return admitted, quarantined
}

func mockNode(nodeID, zone, scenario string, admitted bool, score uint8, findings []client.AuditFinding) client.FleetNodeAttestation {
	decision := client.AdmissionQuarantined
	unseal := client.UnsealStatusDeniedMatch
	if admitted {
		decision = client.AdmissionAdmitted
		unseal = client.UnsealStatusUnsealed
	}
	return client.FleetNodeAttestation{
		NodeID:               nodeID,
		Zone:                 zone,
		ScenarioID:           scenario,
		Decision:             decision,
		AssuranceScore:       score,
		PolicyProfile:        client.PolicyClassifiedTopSecret,
		PolicyPassed:         admitted,
		QuoteVerified:        true,
		EventLogVerified:     scenario != client.ScenarioEventLogSpoof,
		KeyUnsealed:          admitted,
		UnsealStatus:         unseal,
		SecureBootPassed:     admitted,
		IsolationPassed:      scenario != client.ScenarioSmmIommuBreach,
		DiceVerified:         admitted || scenario != client.ScenarioDiceIdentityDrift,
		PqEkVerified:         scenario != client.ScenarioFakeAikSpoof,
		PqSessionProvisioned: admitted,
		CvmVerified:          scenario != client.ScenarioCvmDebugLeak,
		AcpiPcieClean:        scenario != client.ScenarioPcieDmaAcsBypass && scenario != client.ScenarioBootGuardDowngrade,
		NvAntiRollbackOk:     scenario != client.ScenarioBootGuardDowngrade,
		FindingsCount:        len(findings),
		Attestation: client.ScenarioAttestationReport{
			NodeID:         nodeID,
			Zone:           zone,
			ScenarioID:     scenario,
			Decision:       decision,
			AssuranceScore: score,
			Findings:       findings,
		},
	}
}

func TestRunFleetAudit16NodeAndSummary(t *testing.T) {
	ts := newMockEngineServer(t, mockEngineOpts{})
	defer ts.Close()

	cli, err := client.NewClient(ts.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	rp, err := New(cli)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	bundle, err := rp.RunFleetAudit(context.Background(), 2026)
	if err != nil {
		t.Fatalf("RunFleetAudit: %v", err)
	}

	if bundle.Author != client.AuthorAttribution || bundle.Version != client.Version {
		t.Fatalf("unexpected bundle metadata: author=%q version=%q", bundle.Author, bundle.Version)
	}
	if bundle.Summary.TotalNodes != 16 || bundle.Summary.AdmittedCount != 5 || bundle.Summary.QuarantinedCount != 11 {
		t.Fatalf("unexpected 16-node fleet counts: %+v", bundle.Summary)
	}
	if bundle.Summary.PqSessionsProvisioned != 5 || bundle.Summary.KeysUnsealed != 5 || bundle.Summary.KeysSealLocked != 11 {
		t.Fatalf("unexpected v2 assurance counts: %+v", bundle.Summary)
	}
	if len(bundle.Summary.Zones) != 4 {
		t.Fatalf("expected 4 zone rollups, got %d", len(bundle.Summary.Zones))
	}

	cached := rp.CachedSummary()
	if cached == nil || !cached.HasFleet || !cached.LedgerVerified || cached.AdmittedCount != 5 {
		t.Fatalf("unexpected CachedSummary: %+v", cached)
	}

	rp.ResetCache()
	if rp.CachedSummary() != nil {
		t.Fatal("expected nil CachedSummary after ResetCache")
	}
}

func TestRunRemediationCycleConvergenceAndFailureGuard(t *testing.T) {
	ts := newMockEngineServer(t, mockEngineOpts{})
	defer ts.Close()

	cli, _ := client.NewClient(ts.URL)
	rp, _ := New(cli)

	bundle, err := rp.RunRemediationCycle(context.Background(), 2026, client.PolicyClassifiedTopSecret, 16)
	if err != nil {
		t.Fatalf("RunRemediationCycle failed: %v", err)
	}
	if bundle.Remediation == nil || bundle.Remediation.BeforeAdmitted != 5 || bundle.Remediation.AfterAdmitted != 16 || bundle.Remediation.AfterQuarantined != 0 {
		t.Fatalf("unexpected remediation delta: %+v", bundle.Remediation)
	}
	if cached := rp.CachedSummary(); cached == nil || !cached.HasRemediation || cached.AdmittedCount != 16 {
		t.Fatalf("expected cached remediation summary, got %+v", cached)
	}

	// Verify convergence guard rejects incomplete remediation.
	badTS := newMockEngineServer(t, mockEngineOpts{breakRemediation: true})
	defer badTS.Close()
	badCli, _ := client.NewClient(badTS.URL)
	badRP, _ := New(badCli)
	if _, err := badRP.RunRemediationCycle(context.Background(), 2026, client.PolicyClassifiedTopSecret, 16); err == nil {
		t.Fatal("expected convergence error when remediation leaves quarantined nodes")
	}
}

func TestRunAttestationStressAll12ScenariosAndZeroFalseAdmissions(t *testing.T) {
	ts := newMockEngineServer(t, mockEngineOpts{})
	defer ts.Close()

	cli, _ := client.NewClient(ts.URL)
	rp, _ := New(cli)

	// 4 workers x 13 challenges = 52 challenges -> exercises every single 1 of 13 profiles 4 times!
	report, err := rp.RunAttestationStress(context.Background(), 4, 13)
	if err != nil {
		t.Fatalf("RunAttestationStress failed: %v", err)
	}
	if report.TotalChallenges != 52 || report.UniqueNoncesVerified != 52 {
		t.Fatalf("expected 52 challenges & unique nonces, got %+v", report)
	}
	if report.AttackVectorsCovered != 12 {
		t.Fatalf("expected all 12 attack vectors covered (11 scenarios + replay), got %d", report.AttackVectorsCovered)
	}
	if report.FalseAdmissions != 0 || !report.ZeroFalseAdmissionPassed {
		t.Fatalf("expected 0 false admissions, got %+v", report)
	}
	if report.HealthyChallenges != 4 || report.ReplayChallenges != 4 || report.TamperedChallenges != 44 {
		t.Fatalf("unexpected challenge split: %+v", report)
	}
}

func TestRunAttestationStressRejectsFalseAdmission(t *testing.T) {
	ts := newMockEngineServer(t, mockEngineOpts{injectFalseAdmission: true})
	defer ts.Close()

	cli, _ := client.NewClient(ts.URL)
	rp, _ := New(cli)

	report, err := rp.RunAttestationStress(context.Background(), 2, 13)
	if err == nil || !strings.Contains(err.Error(), "SECURITY VIOLATION") {
		t.Fatalf("expected SECURITY VIOLATION error, got err=%v", err)
	}
	if report == nil || report.FalseAdmissions == 0 || report.ZeroFalseAdmissionPassed {
		t.Fatalf("expected non-zero false admissions in report, got %+v", report)
	}
}

func TestExportSBOMAndAuditCustomSPIAndCheckPolicy(t *testing.T) {
	ts := newMockEngineServer(t, mockEngineOpts{})
	defer ts.Close()

	cli, _ := client.NewClient(ts.URL)
	rp, _ := New(cli)

	sbom, err := rp.ExportSBOM(context.Background(), client.ScenarioHealthy, 2026)
	if err != nil || !sbom.SignatureVerified {
		t.Fatalf("ExportSBOM failed: %+v err=%v", sbom, err)
	}

	spi, err := rp.AuditCustomSPI(context.Background(), "465648310001", client.PolicyClassifiedTopSecret)
	if err != nil || spi.TotalChangedBits != 1 {
		t.Fatalf("AuditCustomSPI failed: %+v err=%v", spi, err)
	}

	pol, err := rp.CheckPolicy(context.Background(), client.ScenarioHealthy, 2026, client.PolicyStandardEnterprise)
	if err != nil || pol.Decision != client.AdmissionAdmitted || pol.PolicyProfile != client.PolicyStandardEnterprise {
		t.Fatalf("CheckPolicy failed: %+v err=%v", pol, err)
	}

	// Verify unsigned/invalid SBOM returns an error.
	badTS := newMockEngineServer(t, mockEngineOpts{invalidSbomSignature: true})
	defer badTS.Close()
	badCli, _ := client.NewClient(badTS.URL)
	badRP, _ := New(badCli)
	if _, err := badRP.ExportSBOM(context.Background(), client.ScenarioHealthy, 2026); err == nil {
		t.Fatal("expected error when SBOM signature_verified=false")
	}
}

func TestRunAttestationStressBoundsValidation(t *testing.T) {
	ts := newMockEngineServer(t, mockEngineOpts{})
	defer ts.Close()

	cli, _ := client.NewClient(ts.URL)
	rp, _ := New(cli)
	if _, err := rp.RunAttestationStress(context.Background(), 0, 5); err == nil {
		t.Fatal("expected error for 0 workers")
	}
	if _, err := rp.RunAttestationStress(context.Background(), 4, 0); err == nil {
		t.Fatal("expected error for 0 challenges")
	}
}
