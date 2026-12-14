package webui

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/limitless-mario/veriboot-tpm/go/internal/client"
	"github.com/limitless-mario/veriboot-tpm/go/internal/dossier"
	"github.com/limitless-mario/veriboot-tpm/go/internal/relyingparty"
)

func newMockCoreForWebUI(t *testing.T, healthy bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	healthFn := func(w http.ResponseWriter, _ *http.Request) {
		if !healthy {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(client.HealthResponse{
			Status:               "ok",
			Service:              "veriboot-core",
			Version:              "2.0.0",
			Author:               client.AuthorAttribution,
			FleetNodesConfigured: 16,
			ScenariosAvailable:   12,
			ScenarioCount:        12,
			PolicyProfiles:       []string{client.PolicyClassifiedTopSecret, client.PolicyConfidentialCloud, client.PolicyStandardEnterprise},
			PqEkAlgorithm:        "ML-KEM-1024+X25519+ChaCha20Poly1305",
			LedgerTreeSize:       16,
			LedgerRootHash:       strings.Repeat("ab", 32),
		})
	}
	mux.HandleFunc("GET /health", healthFn)
	mux.HandleFunc("GET /api/v1/health", healthFn)

	mux.HandleFunc("GET /api/v1/policies", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.PoliciesListResponse{
			Profiles: []client.PolicyProfileDescriptor{
				{ID: client.PolicyClassifiedTopSecret, MinScore: 100},
				{ID: client.PolicyConfidentialCloud, MinScore: 90},
				{ID: client.PolicyStandardEnterprise, MinScore: 80},
			},
		})
	})

	fleetFn := func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.FleetAttestationReport{
			FleetRunID:               "fleet-webui-v2",
			Seed:                     2026,
			PolicyProfile:            client.PolicyClassifiedTopSecret,
			FleetSize:                16,
			GeneratedAt:              "2026-12-14T05:25:00Z",
			TotalNodes:               16,
			AdmittedCount:            5,
			QuarantinedCount:         11,
			FleetAssuranceAvg:        46.88,
			GoldenCompositeSha256Hex: strings.Repeat("11", 32),
			GoldenCompositeSha384Hex: strings.Repeat("22", 48),
			Nodes: []client.FleetNodeAttestation{
				{
					NodeID:               "enclave-01",
					Zone:                 "DC-EAST",
					ScenarioID:           client.ScenarioHealthy,
					Decision:             client.AdmissionAdmitted,
					AssuranceScore:       100,
					QuoteVerified:        true,
					EventLogVerified:     true,
					KeyUnsealed:          true,
					UnsealStatus:         client.UnsealStatusUnsealed,
					SecureBootPassed:     true,
					IsolationPassed:      true,
					DiceVerified:         true,
					PqEkVerified:         true,
					PqSessionProvisioned: true,
					CvmVerified:          true,
					AcpiPcieClean:        true,
					NvAntiRollbackOk:     true,
				},
			},
			LedgerSTH: client.SignedTreeHead{
				TreeSize:           16,
				RootHash:           strings.Repeat("ab", 32),
				SignerPublicKeyHex: strings.Repeat("cd", 32),
				SignatureHex:       strings.Repeat("ef", 64),
			},
		})
	}
	mux.HandleFunc("POST /api/v1/fleet/attest", fleetFn)
	mux.HandleFunc("POST /api/v1/attest/fleet", fleetFn)

	mux.HandleFunc("POST /api/v1/remediate/fleet", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.FleetRemediationReport{
			RemediationRunID:        "rem-webui-1",
			Seed:                    2026,
			PolicyProfile:           client.PolicyClassifiedTopSecret,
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
			AfterFleet: client.FleetAttestationReport{
				FleetRunID:        "fleet-after",
				Seed:              2026,
				PolicyProfile:     client.PolicyClassifiedTopSecret,
				FleetSize:         16,
				TotalNodes:        16,
				AdmittedCount:     16,
				QuarantinedCount:  0,
				FleetAssuranceAvg: 100.0,
				Nodes: []client.FleetNodeAttestation{
					{NodeID: "enclave-01", Zone: "DC-EAST", ScenarioID: client.ScenarioHealthy, Decision: client.AdmissionAdmitted, AssuranceScore: 100},
				},
			},
		})
	})

	mux.HandleFunc("POST /api/v1/remediate/node", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.NodeRemediationReport{
			NodeID:        "enclave-04",
			Remediated:    true,
			AfterDecision: client.AdmissionAdmitted,
			AfterScore:    100,
		})
	})

	mux.HandleFunc("GET /api/v1/sbom/{scenario_id}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.SbomEndpointResponse{
			ScenarioID:        r.PathValue("scenario_id"),
			SignatureVerified: true,
			Author:            client.AuthorAttribution,
			SBOM:              client.FirmwareSbom{Schema: "veriboot-sbom-v2", Author: client.AuthorAttribution},
		})
	})

	mux.HandleFunc("POST /api/v1/audit/custom-spi", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.CustomSpiAuditResponse{
			Verdict:        "COMPROMISED",
			Decision:       client.AdmissionQuarantined,
			AssuranceScore: 45,
			Author:         client.AuthorAttribution,
		})
	})

	mux.HandleFunc("GET /api/v1/ledger/verify", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.LedgerVerificationReport{
			Valid:                   true,
			TreeSize:                16,
			RootHash:                strings.Repeat("ab", 32),
			SignerPublicKeyHex:      strings.Repeat("cd", 32),
			SignatureHex:            strings.Repeat("ef", 64),
			SignatureValid:          true,
			MerkleRootValid:         true,
			AllInclusionProofsValid: true,
			ConsistencyValid:        true,
			VerifiedEntries:         16,
			SthCheckpointsVerified:  16,
		})
	})
	mux.HandleFunc("POST /api/v1/reset", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.ResetResponse{
			Reset:          true,
			Message:        "reset complete",
			LedgerTreeSize: 0,
		})
	})
	mux.HandleFunc("GET /api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "event: remediate\ndata: {\"seq\":1,\"event_type\":\"remediate\",\"summary\":\"16 nodes converged\"}\n\n")
		flusher.Flush()
		<-r.Context().Done()
	})
	return httptest.NewServer(mux)
}

func newTestServer(t *testing.T, healthy bool) (*httptest.Server, *httptest.Server) {
	t.Helper()
	core := newMockCoreForWebUI(t, healthy)
	cli, err := client.NewClient(core.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	rp, err := relyingparty.New(cli)
	if err != nil {
		t.Fatalf("relyingparty.New: %v", err)
	}
	srv, err := NewServer(rp)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	web := httptest.NewServer(srv.Handler())
	return core, web
}

func TestStaticHeadersAndControlStatus(t *testing.T) {
	core, web := newTestServer(t, true)
	defer core.Close()
	defer web.Close()

	resp, err := http.Get(web.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Security-Policy"); got != strictUICSP {
		t.Fatalf("unexpected CSP header: %q", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("unexpected X-Content-Type-Options: %q", got)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("unexpected X-Frame-Options: %q", got)
	}

	statusResp, err := http.Get(web.URL + "/api/v1/control/status")
	if err != nil {
		t.Fatalf("GET /api/v1/control/status: %v", err)
	}
	defer statusResp.Body.Close()

	var status ControlStatus
	if err := json.NewDecoder(statusResp.Body).Decode(&status); err != nil {
		t.Fatalf("decode ControlStatus: %v", err)
	}
	if status.Status != "ok" || status.Version != "2.0.0" || status.Author != client.AuthorAttribution || !status.EngineHealthy {
		t.Fatalf("unexpected ControlStatus: %+v", status)
	}
}

func TestProxyV2EndpointsPoliciesSbomCustomSpiAndRemediation(t *testing.T) {
	core, web := newTestServer(t, true)
	defer core.Close()
	defer web.Close()

	// GET /health alias
	hResp, err := http.Get(web.URL + "/health")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health proxy failed: err=%v", err)
	}
	hResp.Body.Close()

	// GET /api/v1/policies
	pResp, err := http.Get(web.URL + "/api/v1/policies")
	if err != nil {
		t.Fatalf("GET /api/v1/policies: %v", err)
	}
	var policies client.PoliciesListResponse
	_ = json.NewDecoder(pResp.Body).Decode(&policies)
	pResp.Body.Close()
	if len(policies.Profiles) != 3 {
		t.Fatalf("expected 3 policy profiles, got %+v", policies)
	}

	// GET /api/v1/sbom/healthy-measured-boot
	sResp, err := http.Get(web.URL + "/api/v1/sbom/" + client.ScenarioHealthy)
	if err != nil {
		t.Fatalf("GET /api/v1/sbom: %v", err)
	}
	var sbom client.SbomEndpointResponse
	_ = json.NewDecoder(sResp.Body).Decode(&sbom)
	sResp.Body.Close()
	if !sbom.SignatureVerified || sbom.SBOM.Schema != "veriboot-sbom-v2" {
		t.Fatalf("unexpected proxied SBOM: %+v", sbom)
	}

	// POST /api/v1/audit/custom-spi
	spiResp, err := http.Post(web.URL+"/api/v1/audit/custom-spi", "application/json", strings.NewReader(`{"spi_image_hex":"46564831"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/audit/custom-spi: %v", err)
	}
	var spi client.CustomSpiAuditResponse
	_ = json.NewDecoder(spiResp.Body).Decode(&spi)
	spiResp.Body.Close()
	if spi.Decision != client.AdmissionQuarantined {
		t.Fatalf("unexpected custom-spi response: %+v", spi)
	}

	// POST /api/v1/remediate/fleet updates cached_fleet + remediation inside dossier!
	remResp, err := http.Post(web.URL+"/api/v1/remediate/fleet", "application/json", strings.NewReader(`{"seed":2026}`))
	if err != nil {
		t.Fatalf("POST /api/v1/remediate/fleet: %v", err)
	}
	remResp.Body.Close()
	if remResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on remediate/fleet, got %d", remResp.StatusCode)
	}

	// Control status must reflect cached remediation with 16/16 admitted.
	stResp, err := http.Get(web.URL + "/api/v1/control/status")
	if err != nil {
		t.Fatalf("GET status after remediation: %v", err)
	}
	var status ControlStatus
	_ = json.NewDecoder(stResp.Body).Decode(&status)
	stResp.Body.Close()
	if status.CachedFleet == nil || !status.CachedFleet.HasRemediation || status.CachedFleet.AdmittedCount != 16 {
		t.Fatalf("expected cached remediation in status, got %+v", status.CachedFleet)
	}

	// Dossier JSON export should now embed the remediation report!
	dosResp, err := http.Get(web.URL + "/api/v1/control/dossier?format=json")
	if err != nil {
		t.Fatalf("GET dossier JSON after remediation: %v", err)
	}
	var env dossier.JSONEnvelope
	_ = json.NewDecoder(dosResp.Body).Decode(&env)
	dosResp.Body.Close()
	if env.SchemaVersion != dossier.SchemaVersion || env.Bundle == nil || env.Bundle.Remediation == nil {
		t.Fatalf("expected remediation in JSON dossier, got %+v", env)
	}
}

func TestProxyCacheSyncAndDossierExports(t *testing.T) {
	core, web := newTestServer(t, true)
	defer core.Close()
	defer web.Close()

	fleetResp, err := http.Post(web.URL+"/api/v1/fleet/attest", "application/json", strings.NewReader(`{"seed":2026,"fleet_size":16}`))
	if err != nil {
		t.Fatalf("POST /api/v1/fleet/attest: %v", err)
	}
	fleetResp.Body.Close()
	if fleetResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from fleet proxy, got %d", fleetResp.StatusCode)
	}

	for _, tc := range []struct {
		query  string
		wantCT string
		needle string
	}{
		{"format=html&download=1", "text/html", client.AuthorAttribution},
		{"format=md", "text/markdown", "# VERIBOOT-TPM v2.0"},
		{"format=json", "application/json", dossier.SchemaVersion},
	} {
		resp, err := http.Get(web.URL + "/api/v1/control/dossier?" + tc.query)
		if err != nil {
			t.Fatalf("GET dossier %s: %v", tc.query, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("dossier %s returned %d: %s", tc.query, resp.StatusCode, string(body))
		}
		if !strings.Contains(resp.Header.Get("Content-Type"), tc.wantCT) {
			t.Fatalf("dossier %s unexpected Content-Type %q", tc.query, resp.Header.Get("Content-Type"))
		}
		if !strings.Contains(string(body), tc.needle) {
			t.Fatalf("dossier %s missing %q", tc.query, tc.needle)
		}
	}

	badResp, err := http.Get(web.URL + "/api/v1/control/dossier?format=exe")
	if err != nil {
		t.Fatalf("GET invalid dossier format: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid format, got %d", badResp.StatusCode)
	}

	resetResp, err := http.Post(web.URL+"/api/v1/reset", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /api/v1/reset: %v", err)
	}
	resetResp.Body.Close()

	statusResp, err := http.Get(web.URL + "/api/v1/control/status")
	if err != nil {
		t.Fatalf("GET status after reset: %v", err)
	}
	defer statusResp.Body.Close()
	var status ControlStatus
	_ = json.NewDecoder(statusResp.Body).Decode(&status)
	if status.CachedFleet != nil {
		t.Fatalf("expected CachedFleet nil after reset, got %+v", status.CachedFleet)
	}
}

func TestUnbufferedSSEProxy(t *testing.T) {
	core, web := newTestServer(t, true)
	defer core.Close()
	defer web.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, web.URL+"/api/v1/stream", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/stream: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on SSE stream, got %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE Content-Type: %q", resp.Header.Get("Content-Type"))
	}

	scanner := bufio.NewScanner(resp.Body)
	gotEvent := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "16 nodes converged") {
			gotEvent = true
			cancel()
			break
		}
	}
	if !gotEvent {
		t.Fatalf("did not receive streamed SSE event before timeout (err=%v)", scanner.Err())
	}
}

func TestUnhealthyEngineStatusReportsGracefully(t *testing.T) {
	core, web := newTestServer(t, false)
	defer core.Close()
	defer web.Close()

	resp, err := http.Get(web.URL + "/api/v1/control/status")
	if err != nil {
		t.Fatalf("GET status: %v", err)
	}
	defer resp.Body.Close()

	var status ControlStatus
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if status.Status != "ok" || status.EngineHealthy {
		t.Fatalf("expected healthy=false graceful status, got %+v", status)
	}
}
