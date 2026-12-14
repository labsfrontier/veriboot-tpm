package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/limitless-mario/veriboot-tpm/go/internal/client"
	"github.com/limitless-mario/veriboot-tpm/go/internal/dossier"
	"github.com/limitless-mario/veriboot-tpm/go/internal/webui"
)

func newMockCLIEngine(t *testing.T, ledgerValid bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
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
			LedgerRootHash:       strings.Repeat("1a", 32),
		})
	})
	mux.HandleFunc("GET /api/v1/scenarios", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.ScenariosListResponse{
			Count: 2,
			Scenarios: []client.ScenarioDescriptor{
				{ID: client.ScenarioHealthy, Title: "Healthy Measured Boot", ExpectedDecision: client.AdmissionAdmitted, ExpectedScore: 100},
				{ID: client.ScenarioFakeAikSpoof, Title: "Fake AIK MitM Spoof", ExpectedDecision: client.AdmissionQuarantined, ExpectedScore: 55},
			},
		})
	})
	fleetHandler := func(w http.ResponseWriter, r *http.Request) {
		var req client.AttestFleetRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		size := client.DefaultFleetSize
		if req.FleetSize != nil && *req.FleetSize > 0 {
			size = *req.FleetSize
		}
		_ = json.NewEncoder(w).Encode(client.FleetAttestationReport{
			FleetRunID:               "fleet-cli-v2",
			Seed:                     2026,
			PolicyProfile:            client.PolicyClassifiedTopSecret,
			FleetSize:                size,
			GeneratedAt:              "2026-12-14T05:30:00Z",
			TotalNodes:               size,
			AdmittedCount:            5,
			QuarantinedCount:         11,
			FleetAssuranceAvg:        46.88,
			GoldenCompositeSha256Hex: strings.Repeat("aa", 32),
			GoldenCompositeSha384Hex: strings.Repeat("bb", 48),
			Zones:                    []client.ZoneRollup{{Zone: "DC-EAST", Total: 4, Admitted: 2, Quarantined: 2, AvgScore: 72.5}},
			Nodes: []client.FleetNodeAttestation{
				{NodeID: "enclave-01", Zone: "DC-EAST", ScenarioID: client.ScenarioHealthy, Decision: client.AdmissionAdmitted, AssuranceScore: 100, QuoteVerified: true, EventLogVerified: true, KeyUnsealed: true, UnsealStatus: client.UnsealStatusUnsealed, SecureBootPassed: true, IsolationPassed: true, DiceVerified: true, PqEkVerified: true, PqSessionProvisioned: true, CvmVerified: true, AcpiPcieClean: true, NvAntiRollbackOk: true},
				{NodeID: "enclave-04", Zone: "DC-WEST", ScenarioID: client.ScenarioEvilMaid, Decision: client.AdmissionQuarantined, AssuranceScore: 45, QuoteVerified: true, EventLogVerified: true, KeyUnsealed: false, UnsealStatus: client.UnsealStatusDeniedMatch, IsolationPassed: true, FindingsCount: 1},
			},
			LedgerSTH: client.SignedTreeHead{
				TreeSize:           16,
				RootHash:           strings.Repeat("1a", 32),
				SignerPublicKeyHex: strings.Repeat("2b", 32),
				SignatureHex:       strings.Repeat("3c", 64),
			},
		})
	}
	mux.HandleFunc("POST /api/v1/fleet/attest", fleetHandler)
	mux.HandleFunc("POST /api/v1/attest/fleet", fleetHandler)

	mux.HandleFunc("POST /api/v1/remediate/fleet", func(w http.ResponseWriter, r *http.Request) {
		var req client.RemediateFleetRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		size := client.DefaultFleetSize
		if req.FleetSize != nil && *req.FleetSize > 0 {
			size = *req.FleetSize
		}
		_ = json.NewEncoder(w).Encode(client.FleetRemediationReport{
			RemediationRunID:        "rem-cli-v2",
			Seed:                    2026,
			PolicyProfile:           client.PolicyClassifiedTopSecret,
			FleetSize:               size,
			BeforeAdmitted:          5,
			BeforeQuarantined:       11,
			BeforeAvgScore:          46.88,
			AfterAdmitted:           size,
			AfterQuarantined:        0,
			AfterAvgScore:           100.0,
			RemediatedNodes:         11,
			PqSessionsReprovisioned: size,
			AllDiceVerified:         true,
			AllNvPolicyUnsealed:     true,
			AfterFleet: client.FleetAttestationReport{
				FleetRunID:        "fleet-after",
				Seed:              2026,
				PolicyProfile:     client.PolicyClassifiedTopSecret,
				FleetSize:         size,
				TotalNodes:        size,
				AdmittedCount:     size,
				QuarantinedCount:  0,
				FleetAssuranceAvg: 100.0,
				Nodes: []client.FleetNodeAttestation{
					{NodeID: "enclave-01", Zone: "DC-EAST", ScenarioID: client.ScenarioHealthy, Decision: client.AdmissionAdmitted, AssuranceScore: 100, DiceVerified: true, PqEkVerified: true, PqSessionProvisioned: true, CvmVerified: true, AcpiPcieClean: true, NvAntiRollbackOk: true},
				},
			},
		})
	})

	mux.HandleFunc("GET /api/v1/sbom/{scenario_id}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.SbomEndpointResponse{
			ScenarioID:        r.PathValue("scenario_id"),
			Seed:              2026,
			SignatureVerified: true,
			Author:            client.AuthorAttribution,
			SBOM: client.FirmwareSbom{
				Schema:     "veriboot-sbom-v2",
				Author:     client.AuthorAttribution,
				Components: []client.SbomComponent{{Name: "SecRom", Stage: "SecRom", Verdict: "VERIFIED"}},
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
			GoldenBytes:       512,
			ValidFvh1Header:   true,
			DiffHunkCount:     1,
			TotalChangedBytes: 1,
			TotalChangedBits:  1,
			PolicyProfile:     req.PolicyProfile,
			Author:            client.AuthorAttribution,
		})
	})

	mux.HandleFunc("POST /api/v1/attest/scenario", func(w http.ResponseWriter, r *http.Request) {
		var req client.AttestScenarioRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		isHealthy := req.ScenarioID == client.ScenarioHealthy && !req.SimulateNonceReplay
		decision := client.AdmissionQuarantined
		if isHealthy {
			decision = client.AdmissionAdmitted
		}
		quoteNonce := req.NonceHex
		if req.SimulateNonceReplay {
			quoteNonce = strings.Repeat("00", 32)
		}
		policy := req.PolicyProfile
		if policy == "" {
			policy = client.PolicyClassifiedTopSecret
		}
		_ = json.NewEncoder(w).Encode(client.ScenarioAttestationReport{
			AttestationID:  "att-cli",
			ScenarioID:     req.ScenarioID,
			PolicyProfile:  policy,
			Decision:       decision,
			AssuranceScore: map[bool]uint8{true: 100, false: 40}[isHealthy],
			PolicyEvaluation: client.PolicyEvaluation{
				Profile: policy,
				Passed:  isHealthy,
				Rules:   []client.PolicyRuleResult{{RuleID: "TPM_QUOTE_VERIFIED", Passed: !req.SimulateNonceReplay, Required: true, Detail: "checked"}},
			},
			TpmQuote: client.TpmQuoteSummary{
				Verified:         !req.SimulateNonceReplay,
				Status:           map[bool]string{true: "VERIFIED", false: "REJECTED_STALE_NONCE"}[!req.SimulateNonceReplay],
				ExpectedNonceHex: req.NonceHex,
				QuoteNonceHex:    quoteNonce,
			},
			PolicySeal: client.PolicySealSummary{KeyUnsealed: isHealthy, UnsealStatus: map[bool]string{true: "UNSEALED", false: "DENIED_PCR_MISMATCH"}[isHealthy]},
		})
	})

	mux.HandleFunc("GET /api/v1/ledger/verify", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.LedgerVerificationReport{
			Valid:                   ledgerValid,
			TreeSize:                16,
			RootHash:                strings.Repeat("1a", 32),
			SignerPublicKeyHex:      strings.Repeat("2b", 32),
			SignatureHex:            strings.Repeat("3c", 64),
			SignatureValid:          ledgerValid,
			MerkleRootValid:         ledgerValid,
			AllInclusionProofsValid: ledgerValid,
			ConsistencyValid:        ledgerValid,
			VerifiedEntries:         16,
			SthCheckpointsVerified:  16,
		})
	})
	return httptest.NewServer(mux)
}

func TestRunVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"version"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("version exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), client.AuthorAttribution) || !strings.Contains(out.String(), "2.0.0") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	code = run(context.Background(), []string{"version", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("version --json exited %d", code)
	}
	var parsed map[string]string
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON from version --json: %v", err)
	}
	if parsed["author"] != client.AuthorAttribution || parsed["version"] != "2.0.0" {
		t.Fatalf("unexpected JSON version: %+v", parsed)
	}
}

func TestRunHelpAndUnknownCommand(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run(context.Background(), []string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on --help, got %d", code)
	}
	if code := run(context.Background(), []string{"does-not-exist"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on unknown command, got %d", code)
	}
	if code := run(context.Background(), nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 with no args, got %d", code)
	}
}

func TestRunVerifyPassAndFail(t *testing.T) {
	okCore := newMockCLIEngine(t, true)
	defer okCore.Close()

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"verify", "--core-url", okCore.URL}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "VERIFIED") {
		t.Fatalf("verify pass failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	badCore := newMockCLIEngine(t, false)
	defer badCore.Close()

	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"verify", "--engine-url", badCore.URL}, &out, &errBuf)
	if code == 0 {
		t.Fatal("expected non-zero exit when ledger is invalid")
	}
}

func TestRunFleetDemoASCIIAndDossierFiles(t *testing.T) {
	core := newMockCLIEngine(t, true)
	defer core.Close()

	tmpDir := t.TempDir()
	htmlPath := filepath.Join(tmpDir, "out", "dossier.html")
	mdPath := filepath.Join(tmpDir, "out", "dossier.md")

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{
		"fleet-demo",
		"--engine-url", core.URL,
		"--seed", "2026",
		"--stress",
		"--workers", "2",
		"--challenges", "13",
		"--dossier-html", htmlPath,
		"--dossier-md", mdPath,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("fleet-demo failed: code=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "VERIBOOT-TPM v2.0") || !strings.Contains(out.String(), "PASS (0 FALSE ADMISSIONS)") {
		t.Fatalf("unexpected ASCII output: %s", out.String())
	}

	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil || !strings.Contains(string(htmlBytes), client.AuthorAttribution) {
		t.Fatalf("HTML dossier file missing or invalid: err=%v", err)
	}
	mdBytes, err := os.ReadFile(mdPath)
	if err != nil || !strings.Contains(string(mdBytes), "# VERIBOOT-TPM v2.0") {
		t.Fatalf("Markdown dossier file missing or invalid: err=%v", err)
	}
}

func TestRunFleetDemoJSON(t *testing.T) {
	core := newMockCLIEngine(t, true)
	defer core.Close()

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{
		"fleet-demo",
		"--engine-url", core.URL,
		"--json",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("fleet-demo --json failed: code=%d err=%s", code, errBuf.String())
	}

	var env dossier.JSONEnvelope
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("invalid JSON dossier: %v", err)
	}
	if env.SchemaVersion != dossier.SchemaVersion || env.Bundle == nil || env.Bundle.Fleet.TotalNodes != 16 {
		t.Fatalf("unexpected JSON dossier envelope: %+v", env)
	}
}

func TestRunRemediationDemoAllFormats(t *testing.T) {
	core := newMockCLIEngine(t, true)
	defer core.Close()

	tmpDir := t.TempDir()
	for _, tc := range []struct {
		format string
		needle string
	}{
		{"ascii", "CLOSED-LOOP AUTONOMOUS FIRMWARE REMEDIATION DELTA"},
		{"md", "## Closed-Loop Autonomous Firmware Remediation Delta"},
		{"html", "Closed-Loop Autonomous Firmware Remediation Delta"},
		{"json", dossier.SchemaVersion},
	} {
		outFile := filepath.Join(tmpDir, "rem."+tc.format)
		var out, errBuf bytes.Buffer
		code := run(context.Background(), []string{
			"remediate-demo",
			"--core-url", core.URL,
			"--seed", "2026",
			"--policy", client.PolicyClassifiedTopSecret,
			"--fleet-size", "16",
			"--format", tc.format,
			"--out", outFile,
		}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("remediate-demo format=%s failed: code=%d err=%s", tc.format, code, errBuf.String())
		}
		raw, err := os.ReadFile(outFile)
		if err != nil || !strings.Contains(string(raw), tc.needle) {
			t.Fatalf("remediate-demo format=%s missing %q (err=%v)", tc.format, tc.needle, err)
		}
	}
}

func TestRunSBOMAndOutputFile(t *testing.T) {
	core := newMockCLIEngine(t, true)
	defer core.Close()

	tmpFile := filepath.Join(t.TempDir(), "sbom.json")
	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{
		"sbom",
		"--scenario", client.ScenarioHealthy,
		"--core-url", core.URL,
		"--out", tmpFile,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("sbom failed: code=%d err=%s", code, errBuf.String())
	}
	raw, err := os.ReadFile(tmpFile)
	if err != nil || !strings.Contains(string(raw), "veriboot-sbom-v2") {
		t.Fatalf("sbom output file invalid: err=%v", err)
	}
}

func TestRunPolicyCheckASCIIAndJSON(t *testing.T) {
	core := newMockCLIEngine(t, true)
	defer core.Close()

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{
		"policy-check",
		"--scenario", client.ScenarioHealthy,
		"--policy", client.PolicyConfidentialCloud,
		"--core-url", core.URL,
	}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "TPM_QUOTE_VERIFIED") {
		t.Fatalf("policy-check ascii failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	code = run(context.Background(), []string{
		"policy-check",
		"--scenario", client.ScenarioHealthy,
		"--policy", client.PolicyStandardEnterprise,
		"--core-url", core.URL,
		"--format", "json",
	}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), client.PolicyStandardEnterprise) {
		t.Fatalf("policy-check json failed: code=%d out=%q", code, out.String())
	}
}

func TestRunAuditSPIHexAndFile(t *testing.T) {
	core := newMockCLIEngine(t, true)
	defer core.Close()

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{
		"audit-spi",
		"--hex", "4656483100010203",
		"--policy", client.PolicyClassifiedTopSecret,
		"--core-url", core.URL,
	}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "Custom SPI-Flash Audit") {
		t.Fatalf("audit-spi --hex failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	spiFile := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(spiFile, []byte("FVH1\x00\x01\x02\x03"), 0o644); err != nil {
		t.Fatalf("write sample bin: %v", err)
	}
	out.Reset()
	code = run(context.Background(), []string{
		"audit-spi",
		"--file", spiFile,
		"--core-url", core.URL,
		"--json",
	}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"decision": "QUARANTINED"`) {
		t.Fatalf("audit-spi --file failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestRunScenariosAndAttest(t *testing.T) {
	core := newMockCLIEngine(t, true)
	defer core.Close()

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"scenarios", "--core-url", core.URL}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), client.ScenarioFakeAikSpoof) {
		t.Fatalf("scenarios failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	code = run(context.Background(), []string{"attest", "--scenario", client.ScenarioHealthy, "--core-url", core.URL, "--json"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `"decision": "ADMITTED"`) {
		t.Fatalf("attest failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestRunReportShortcut(t *testing.T) {
	core := newMockCLIEngine(t, true)
	defer core.Close()

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"report", "--core-url", core.URL, "--format", "md"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "# VERIBOOT-TPM v2.0") {
		t.Fatalf("report failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestRunServeEphemeralBindAndGracefulShutdown(t *testing.T) {
	core := newMockCLIEngine(t, true)
	defer core.Close()

	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	doneCh := make(chan int, 1)
	go func() {
		var stdout bytes.Buffer
		code := run(ctx, []string{"serve", "--bind", "127.0.0.1:0", "--core-url", core.URL}, &stdout, pw)
		_ = pw.Close()
		doneCh <- code
	}()

	urlCh := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(pr)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, ctlListenPrefix) {
				urlCh <- strings.TrimSpace(strings.TrimPrefix(line, ctlListenPrefix))
			}
		}
	}()

	var baseURL string
	select {
	case baseURL = <-urlCh:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for VERIBOOT_CTL_LISTEN announcement")
	}

	resp, err := http.Get(baseURL + "/api/v1/control/status")
	if err != nil {
		cancel()
		t.Fatalf("GET /api/v1/control/status: %v", err)
	}
	var status webui.ControlStatus
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		resp.Body.Close()
		cancel()
		t.Fatalf("decode ControlStatus: %v", err)
	}
	resp.Body.Close()
	if !status.EngineHealthy || status.Version != "2.0.0" || status.Author != client.AuthorAttribution {
		cancel()
		t.Fatalf("unexpected serve ControlStatus: %+v", status)
	}

	cancel()
	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("expected clean exit 0 on shutdown, got %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for serve shutdown")
	}
}
