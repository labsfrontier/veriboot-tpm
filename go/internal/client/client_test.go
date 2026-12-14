package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewClientValidation(t *testing.T) {
	if _, err := NewClient(""); err == nil {
		t.Fatal("expected error for empty URL")
	}
	cli, err := NewClient("127.0.0.1:8666/")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cli.BaseURL() != "http://127.0.0.1:8666" {
		t.Fatalf("unexpected normalized BaseURL: %q", cli.BaseURL())
	}
}

func TestClientEndpointsRoundTrip(t *testing.T) {
	seed := uint64(2026)
	nonce := strings.Repeat("ab", 32)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(HealthResponse{
			Status:               "ok",
			Service:              "veriboot-core",
			Version:              "2.0.0",
			Author:               AuthorAttribution,
			TpmFirmwareVersion:   "0x20260401",
			PcrSelectionMask:     919,
			PcrSelectionIndices:  []uint32{0, 1, 2, 4, 7, 8, 9},
			ScenariosAvailable:   12,
			ScenarioCount:        12,
			FleetNodesConfigured: 16,
			PolicyProfiles:       []string{PolicyClassifiedTopSecret, PolicyConfidentialCloud, PolicyStandardEnterprise},
			PqEkAlgorithm:        "ML-KEM-1024+X25519+ChaCha20Poly1305",
			LedgerTreeSize:       16,
			LedgerRootHash:       strings.Repeat("11", 32),
		})
	})
	mux.HandleFunc("GET /api/v1/scenarios", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ScenariosListResponse{
			Count: 2,
			Scenarios: []ScenarioDescriptor{
				{ID: ScenarioHealthy, Title: "Healthy Measured Boot", ExpectedDecision: AdmissionAdmitted, ExpectedScore: 100},
				{ID: ScenarioEvilMaid, Title: "Evil-Maid SPI Patch", ExpectedDecision: AdmissionQuarantined, ExpectedScore: 45},
			},
		})
	})
	mux.HandleFunc("POST /api/v1/attest/scenario", func(w http.ResponseWriter, r *http.Request) {
		var req AttestScenarioRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if req.ScenarioID == "unknown" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"code":  "UNKNOWN_SCENARIO",
				"error": "unknown scenario id",
			})
			return
		}
		if req.NonceHex != nonce {
			t.Errorf("expected nonce %s, got %s", nonce, req.NonceHex)
		}
		_ = json.NewEncoder(w).Encode(ScenarioAttestationReport{
			AttestationID:  "att-000001",
			NodeID:         "standalone-01",
			ScenarioID:     req.ScenarioID,
			PolicyProfile:  PolicyClassifiedTopSecret,
			Decision:       AdmissionAdmitted,
			AssuranceScore: 100,
			TpmQuote: TpmQuoteSummary{
				Verified:         true,
				Status:           "VERIFIED",
				ExpectedNonceHex: req.NonceHex,
				QuoteNonceHex:    req.NonceHex,
			},
			PolicySeal: PolicySealSummary{
				KeyUnsealed:  true,
				UnsealStatus: UnsealStatusUnsealed,
			},
		})
	})
	mux.HandleFunc("POST /api/v1/attest/fleet", func(w http.ResponseWriter, r *http.Request) {
		var req AttestFleetRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotSeed := DefaultSeed
		if req.Seed != nil {
			gotSeed = *req.Seed
		}
		_ = json.NewEncoder(w).Encode(FleetAttestationReport{
			FleetRunID:       "fleet-000001",
			Seed:             gotSeed,
			FleetSize:        16,
			TotalNodes:       16,
			AdmittedCount:    5,
			QuarantinedCount: 11,
		})
	})
	mux.HandleFunc("GET /api/v1/ledger/verify", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(LedgerVerificationReport{
			Valid:                   true,
			TreeSize:                16,
			SignatureValid:          true,
			MerkleRootValid:         true,
			AllInclusionProofsValid: true,
			ConsistencyValid:        true,
			VerifiedEntries:         16,
		})
	})
	mux.HandleFunc("POST /api/v1/reset", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ResetResponse{
			Reset:          true,
			Message:        "ledger reset",
			LedgerTreeSize: 0,
		})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	cli, err := NewClient(ts.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()

	health, err := cli.Health(ctx)
	if err != nil || health.Status != "ok" || health.Version != "2.0.0" || health.ScenarioCount != 12 {
		t.Fatalf("Health failed: %+v, err=%v", health, err)
	}

	scenarios, err := cli.Scenarios(ctx)
	if err != nil || scenarios.Count != 2 {
		t.Fatalf("Scenarios failed: %+v, err=%v", scenarios, err)
	}

	att, err := cli.AttestScenarioWithPolicy(ctx, ScenarioHealthy, nonce, seed, PolicyClassifiedTopSecret)
	if err != nil || att.Decision != AdmissionAdmitted || !att.PolicySeal.KeyUnsealed {
		t.Fatalf("AttestScenarioWithPolicy failed: %+v, err=%v", att, err)
	}

	_, err = cli.AttestScenario(ctx, AttestScenarioRequest{ScenarioID: "unknown"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || apiErr.Code != "UNKNOWN_SCENARIO" {
		t.Fatalf("expected structured APIError 400/UNKNOWN_SCENARIO, got %v", err)
	}

	fleet, err := cli.AttestFleet(ctx, &seed)
	if err != nil || fleet.AdmittedCount != 5 || fleet.QuarantinedCount != 11 {
		t.Fatalf("AttestFleet failed: %+v, err=%v", fleet, err)
	}

	ledger, err := cli.VerifyLedger(ctx)
	if err != nil || !ledger.Valid || ledger.VerifiedEntries != 16 {
		t.Fatalf("VerifyLedger failed: %+v, err=%v", ledger, err)
	}

	reset, err := cli.Reset(ctx)
	if err != nil || !reset.Reset || reset.LedgerTreeSize != 0 {
		t.Fatalf("Reset failed: %+v, err=%v", reset, err)
	}
}

func TestClientV2EndpointsRoundTrip(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/policies", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(PoliciesListResponse{
			Profiles: []PolicyProfileDescriptor{
				{ID: PolicyClassifiedTopSecret, Name: "Classified Top Secret", MinScore: 100, RequiredRules: []string{"TPM_QUOTE_VERIFIED"}},
				{ID: PolicyConfidentialCloud, Name: "Confidential Cloud", MinScore: 90, RequiredRules: []string{"CVM_ENCLAVE_ATTESTED"}},
				{ID: PolicyStandardEnterprise, Name: "Standard Enterprise", MinScore: 80, RequiredRules: []string{"SECURE_BOOT_VERIFIED"}},
			},
		})
	})
	mux.HandleFunc("POST /api/v1/fleet/attest", func(w http.ResponseWriter, r *http.Request) {
		var req AttestFleetRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		size := DefaultFleetSize
		if req.FleetSize != nil {
			size = *req.FleetSize
		}
		_ = json.NewEncoder(w).Encode(FleetAttestationReport{
			FleetRunID:       "fleet-v2",
			PolicyProfile:    req.PolicyProfile,
			FleetSize:        size,
			TotalNodes:       size,
			AdmittedCount:    5,
			QuarantinedCount: 11,
			Zones: []ZoneRollup{
				{Zone: "DC-EAST", Total: 4, Admitted: 2, Quarantined: 2, AvgScore: 72.5},
			},
		})
	})
	mux.HandleFunc("POST /api/v1/remediate/fleet", func(w http.ResponseWriter, r *http.Request) {
		var req RemediateFleetRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(FleetRemediationReport{
			RemediationRunID:        "rem-000001",
			PolicyProfile:           req.PolicyProfile,
			FleetSize:               16,
			BeforeAdmitted:          5,
			BeforeQuarantined:       11,
			AfterAdmitted:           16,
			AfterQuarantined:        0,
			AfterAvgScore:           100.0,
			RemediatedNodes:         11,
			PqSessionsReprovisioned: 16,
			AllDiceVerified:         true,
			AllNvPolicyUnsealed:     true,
		})
	})
	mux.HandleFunc("POST /api/v1/remediate/node", func(w http.ResponseWriter, r *http.Request) {
		var req RemediateNodeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(NodeRemediationReport{
			NodeID:                req.NodeID,
			InitialScenarioID:     req.ScenarioID,
			PolicyProfile:         req.PolicyProfile,
			Remediated:            true,
			BeforeDecision:        AdmissionQuarantined,
			AfterDecision:         AdmissionAdmitted,
			BeforeScore:           45,
			AfterScore:            100,
			PqSessionProvisioned:  true,
			DiceVerifiedAfter:     true,
			NvPolicyUnsealedAfter: true,
			Actions:               []RemediationAction{{Step: 1, ActionCode: "SPI_GOLDEN_REFLASH", Verified: true}},
		})
	})
	mux.HandleFunc("GET /api/v1/sbom/{scenario_id}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(SbomEndpointResponse{
			ScenarioID:        r.PathValue("scenario_id"),
			Seed:              2026,
			SignatureVerified: true,
			Author:            AuthorAttribution,
			SBOM: FirmwareSbom{
				Schema:     "veriboot-sbom-v2",
				Author:     AuthorAttribution,
				PlatformID: "VERIBOOT-X86-64-Q35",
				Components: []SbomComponent{{Name: "SecRom", Stage: "SecRom", Verdict: "VERIFIED"}},
			},
		})
	})
	mux.HandleFunc("POST /api/v1/audit/custom-spi", func(w http.ResponseWriter, r *http.Request) {
		var req CustomSpiAuditRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.SpiImageHex == "zzzz" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "INVALID_SPI_HEX", "error": "malformed hex"})
			return
		}
		_ = json.NewEncoder(w).Encode(CustomSpiAuditResponse{
			Verdict:           "COMPROMISED",
			Decision:          AdmissionQuarantined,
			AssuranceScore:    45,
			BytesInspected:    512,
			GoldenBytes:       512,
			ValidFvh1Header:   true,
			DiffHunkCount:     1,
			TotalChangedBytes: 1,
			TotalChangedBits:  1,
			PolicyProfile:     req.PolicyProfile,
			Author:            AuthorAttribution,
		})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	cli, err := NewClient(ts.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()

	policies, err := cli.ListPolicies(ctx)
	if err != nil || len(policies.Profiles) != 3 {
		t.Fatalf("ListPolicies failed: %+v err=%v", policies, err)
	}

	fleet, err := cli.AttestFleetWithOptions(ctx, 2026, PolicyConfidentialCloud, 16)
	if err != nil || fleet.FleetSize != 16 || fleet.PolicyProfile != PolicyConfidentialCloud || len(fleet.Zones) != 1 {
		t.Fatalf("AttestFleetWithOptions failed: %+v err=%v", fleet, err)
	}

	remFleet, err := cli.RemediateFleet(ctx, 2026, PolicyClassifiedTopSecret, 16)
	if err != nil || remFleet.AfterAdmitted != 16 || remFleet.AfterQuarantined != 0 || !remFleet.AllDiceVerified {
		t.Fatalf("RemediateFleet failed: %+v err=%v", remFleet, err)
	}

	remNode, err := cli.RemediateNode(ctx, "enclave-04", ScenarioEvilMaid, 2026, PolicyClassifiedTopSecret)
	if err != nil || !remNode.Remediated || remNode.AfterDecision != AdmissionAdmitted || len(remNode.Actions) != 1 {
		t.Fatalf("RemediateNode failed: %+v err=%v", remNode, err)
	}

	sbomResp, err := cli.GetSBOM(ctx, ScenarioHealthy, 2026)
	if err != nil || !sbomResp.SignatureVerified || sbomResp.SBOM.Schema != "veriboot-sbom-v2" {
		t.Fatalf("GetSBOM failed: %+v err=%v", sbomResp, err)
	}

	spiResp, err := cli.AuditCustomSPI(ctx, "465648310000", PolicyClassifiedTopSecret)
	if err != nil || spiResp.TotalChangedBits != 1 || spiResp.Decision != AdmissionQuarantined {
		t.Fatalf("AuditCustomSPI failed: %+v err=%v", spiResp, err)
	}

	_, err = cli.AuditCustomSPI(ctx, "zzzz", PolicyClassifiedTopSecret)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || apiErr.Code != "INVALID_SPI_HEX" {
		t.Fatalf("expected INVALID_SPI_HEX 400, got %v", err)
	}
}

func TestClientStreamEventsAndCancellation(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)

		_, _ = fmt.Fprint(w, ": keepalive\n\n")
		_, _ = fmt.Fprint(w, "id: 1\nevent: attest\ndata: {\"seq\":1,\"event_type\":\"attest\",\"timestamp\":\"2026-12-14T00:00:00Z\",\"summary\":\"enclave-01 admitted\",\"ledger_tree_size\":1,\"ledger_root_hash\":\"aaaa\"}\n\n")
		flusher.Flush()

		_, _ = fmt.Fprint(w, "id: 2\nevent: remediate\ndata: {\"seq\":2,\"event_type\":\"remediate\",\"timestamp\":\"2026-12-14T00:00:01Z\",\"summary\":\"11 nodes remediated\",\"ledger_tree_size\":17,\"ledger_root_hash\":\"bbbb\"}\n\n")
		flusher.Flush()

		<-r.Context().Done()
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	cli, err := NewClient(ts.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var events []StreamEvent
	err = cli.StreamEvents(ctx, func(ev StreamEvent) error {
		events = append(events, ev)
		if len(events) == 2 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 SSE events, got %d", len(events))
	}
	if events[0].Event != "attest" || events[0].Payload == nil || events[0].Payload.Seq != 1 {
		t.Fatalf("unexpected first event: %+v", events[0])
	}
	if events[1].Event != "remediate" || events[1].Payload == nil || events[1].Payload.LedgerTreeSize != 17 {
		t.Fatalf("unexpected second event: %+v", events[1])
	}
}

func TestParseListenAnnouncementAndDiscover(t *testing.T) {
	cases := []struct {
		line string
		want string
		ok   bool
	}{
		{"VERIBOOT_LISTEN=127.0.0.1:41234", "127.0.0.1:41234", true},
		{"2026-12-14 INFO VERIBOOT_LISTEN=127.0.0.1:9999 ready", "127.0.0.1:9999", true},
		{"VERIBOOT_LISTEN=   ", "", false},
		{"no listen token here", "", false},
	}
	for _, tc := range cases {
		got, ok := parseListenAnnouncement(tc.line)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("parseListenAnnouncement(%q) = (%q, %v), want (%q, %v)", tc.line, got, ok, tc.want, tc.ok)
		}
	}

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "veriboot-core-fake")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}

	got, err := DiscoverEngineBinary(fakeBin)
	if err != nil || got != fakeBin {
		t.Fatalf("DiscoverEngineBinary override failed: got=%q err=%v", got, err)
	}

	t.Setenv("VERIBOOT_CORE_BIN", fakeBin)
	gotEnv, err := DiscoverEngineBinary("")
	if err != nil || gotEnv != fakeBin {
		t.Fatalf("DiscoverEngineBinary env failed: got=%q err=%v", gotEnv, err)
	}
}

func TestSupervisorStartAndCleanStop(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/health" {
			_ = json.NewEncoder(w).Encode(HealthResponse{Status: "ok", Service: "veriboot-core", Version: "2.0.0"})
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	listenAddr := strings.TrimPrefix(ts.URL, "http://")
	tmpDir := t.TempDir()
	mockBin := filepath.Join(tmpDir, "mock-veriboot-core")
	script := fmt.Sprintf("#!/bin/sh\necho 'VERIBOOT_LISTEN=%s' >&2\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n", listenAddr)
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write mock engine script: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	eng, err := StartManagedEngine(ctx, mockBin)
	if err != nil {
		t.Fatalf("StartManagedEngine failed: %v", err)
	}
	if eng.ListenAddr() != listenAddr {
		t.Fatalf("unexpected ListenAddr: %q", eng.ListenAddr())
	}
	if eng.BaseURL() != ts.URL {
		t.Fatalf("unexpected BaseURL: %q", eng.BaseURL())
	}

	if err := eng.Stop(ctx); err != nil {
		t.Fatalf("first Stop failed: %v", err)
	}
	if err := eng.Stop(ctx); err != nil {
		t.Fatalf("second Stop failed: %v", err)
	}
}

func TestClientInputValidationGuards(t *testing.T) {
	cli, err := NewClient("http://127.0.0.1:9999")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()
	if _, err := cli.AttestScenario(ctx, AttestScenarioRequest{}); err == nil {
		t.Fatal("expected error for empty scenario_id")
	}
	if _, err := cli.RemediateNode(ctx, "enclave-01", "", 2026, ""); err == nil {
		t.Fatal("expected error for empty scenario_id in RemediateNode")
	}
	if _, err := cli.GetSBOM(ctx, "", 2026); err == nil {
		t.Fatal("expected error for empty scenario_id in GetSBOM")
	}
	if _, err := cli.AuditCustomSPI(ctx, "   ", ""); err == nil {
		t.Fatal("expected error for empty spi_image_hex")
	}
	if err := cli.StreamEvents(ctx, nil); err == nil {
		t.Fatal("expected error for nil SSE handler")
	}
}
