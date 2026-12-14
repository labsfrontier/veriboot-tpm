package dossier

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/limitless-mario/veriboot-tpm/go/internal/client"
	"github.com/limitless-mario/veriboot-tpm/go/internal/relyingparty"
)

func sampleComplianceBundle() *relyingparty.ComplianceBundle {
	fleet := &client.FleetAttestationReport{
		FleetRunID:               "fleet-v2-042",
		Seed:                     2026,
		PolicyProfile:            client.PolicyClassifiedTopSecret,
		FleetSize:                16,
		GeneratedAt:              "2026-12-14T05:20:00Z",
		TotalNodes:               2,
		AdmittedCount:            1,
		QuarantinedCount:         1,
		FleetAssuranceAvg:        70.0,
		GoldenCompositeSha256Hex: strings.Repeat("aa", 32),
		GoldenCompositeSha384Hex: strings.Repeat("bb", 48),
		Zones: []client.ZoneRollup{
			{Zone: "DC-EAST", Total: 1, Admitted: 1, Quarantined: 0, AvgScore: 100.0},
			{Zone: "DC-WEST", Total: 1, Admitted: 0, Quarantined: 1, AvgScore: 40.0},
		},
		Nodes: []client.FleetNodeAttestation{
			{
				NodeID:               "enclave-01",
				Zone:                 "DC-EAST",
				ScenarioID:           client.ScenarioHealthy,
				Decision:             client.AdmissionAdmitted,
				AssuranceScore:       100,
				PolicyProfile:        client.PolicyClassifiedTopSecret,
				PolicyPassed:         true,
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
				Attestation: client.ScenarioAttestationReport{
					NodeID:        "enclave-01",
					ScenarioID:    client.ScenarioHealthy,
					PolicyProfile: client.PolicyClassifiedTopSecret,
					PolicyEvaluation: client.PolicyEvaluation{
						Profile:     client.PolicyClassifiedTopSecret,
						Passed:      true,
						MinScore:    100,
						RulesTotal:  14,
						RulesPassed: 14,
					},
					DiceReport: client.DiceIdentityReport{
						Verified:       true,
						Status:         client.DiceStatusVerified,
						DeviceIDPubHex: strings.Repeat("12", 32),
						LayersVerified: 3,
					},
					PqEkActivation: client.PqEkActivationReport{
						Algorithm:             "ML-KEM-1024+X25519+ChaCha20Poly1305",
						Verified:              true,
						Status:                client.PqEkStatusActivated,
						MlKemEkBytes:          1568,
						X25519PubBytes:        32,
						SessionKeyProvisioned: true,
					},
					NvPolicy: client.NvPolicySummary{
						NvAntiRollbackOk:       true,
						CompoundPolicyUnsealed: true,
						Status:                 client.UnsealStatusUnsealed,
						BootEpoch:              5,
						MinSvnCounter:          3,
						PolicyEpoch:            5,
						ExpectedNvEpoch:        5,
						ObservedNvEpoch:        5,
					},
					AcpiPcieReport: client.AcpiPcieDetails{
						Passed:               true,
						DmarUnitsChecked:     2,
						DmarActiveCount:      2,
						PcieDevicesChecked:   4,
						BootGuardProfileCode: 5,
						BootGuardLocked:      true,
					},
					CvmReport: client.CvmDetails{
						Passed:           true,
						Architecture:     "SEV_SNP",
						SignatureValid:   true,
						DebugDisabled:    true,
						TcbBootloaderSvn: 4,
						TcbTeeSvn:        6,
						TcbMicrocodeSvn:  18,
					},
					SbomSummary: client.SbomSummary{
						Schema:             "veriboot-sbom-v2",
						Author:             client.AuthorAttribution,
						ComponentCount:     7,
						VerifiedComponents: 7,
						SignatureVerified:  true,
						ImageBlake3Hex:     strings.Repeat("55", 32),
					},
				},
			},
			{
				NodeID:           "enclave-04",
				Zone:             "DC-WEST",
				ScenarioID:       client.ScenarioEvilMaid,
				Decision:         client.AdmissionQuarantined,
				AssuranceScore:   40,
				PolicyProfile:    client.PolicyClassifiedTopSecret,
				QuoteVerified:    true,
				EventLogVerified: true,
				KeyUnsealed:      false,
				UnsealStatus:     client.UnsealStatusDeniedMatch,
				IsolationPassed:  true,
				FindingsCount:    1,
				Attestation: client.ScenarioAttestationReport{
					NodeID:     "enclave-04",
					ScenarioID: client.ScenarioEvilMaid,
					HexDiffs: []client.HexDiffHunk{
						{
							ModuleName:      "vmlinuz-veriboot<script>alert(2)</script>",
							FirstDiffOffset: 0x40,
							ChangedBytes:    1,
							ChangedBits:     1,
							GoldenHex:       "ec010203",
							ObservedHex:     "ed010203",
							XorDeltaHex:     "01000000",
						},
					},
					Findings: []client.AuditFinding{
						{
							Code:           "SB_INVALID_SIGNATURE",
							Category:       "SECURE_BOOT",
							Severity:       "CRITICAL",
							Subject:        "dxe_core.efi",
							Message:        "1-bit SPI flash tamper detected <script>alert('xss')</script>",
							ScoreDeduction: 35,
						},
					},
				},
			},
		},
		LedgerSTH: client.SignedTreeHead{
			TreeSize:           2,
			RootHash:           strings.Repeat("cc", 32),
			SignerPublicKeyHex: strings.Repeat("dd", 32),
			SignatureHex:       strings.Repeat("ee", 64),
		},
	}

	ledger := &client.LedgerVerificationReport{
		Valid:                   true,
		TreeSize:                2,
		RootHash:                strings.Repeat("cc", 32),
		SignerPublicKeyHex:      strings.Repeat("dd", 32),
		SignatureHex:            strings.Repeat("ee", 64),
		SignatureValid:          true,
		MerkleRootValid:         true,
		AllInclusionProofsValid: true,
		ConsistencyValid:        true,
		VerifiedEntries:         2,
		SthCheckpointsVerified:  2,
	}

	stress := &relyingparty.StressReport{
		Workers:                  4,
		ChallengesPerWorker:      13,
		TotalChallenges:          52,
		HealthyChallenges:        4,
		TamperedChallenges:       44,
		ReplayChallenges:         4,
		AttackVectorsCovered:     12,
		AdmittedCount:            4,
		QuarantinedCount:         48,
		FalseAdmissions:          0,
		UniqueNoncesVerified:     52,
		DurationMs:               85.4,
		AttestationsPerSec:       608.9,
		LatencyP50Ms:             6.1,
		LatencyP95Ms:             11.2,
		LatencyP99Ms:             13.9,
		MaxLatencyMs:             15.4,
		ZeroFalseAdmissionPassed: true,
	}

	bundle := relyingparty.BuildComplianceBundle(2026, "2026-12-14T05:20:00Z", nil, fleet, ledger, nil, stress)
	bundle.Remediation = &client.FleetRemediationReport{
		RemediationRunID:        "rem-000001",
		PolicyProfile:           client.PolicyClassifiedTopSecret,
		FleetSize:               16,
		BeforeAdmitted:          5,
		BeforeQuarantined:       11,
		BeforeAvgScore:          52.5,
		AfterAdmitted:           16,
		AfterQuarantined:        0,
		AfterAvgScore:           100.0,
		RemediatedNodes:         11,
		PqSessionsReprovisioned: 16,
		AllDiceVerified:         true,
		AllNvPolicyUnsealed:     true,
		NodeResults: []client.NodeRemediationReport{
			{
				NodeID:            "enclave-04",
				Zone:              "DC-WEST",
				InitialScenarioID: client.ScenarioEvilMaid,
				Remediated:        true,
				BeforeDecision:    client.AdmissionQuarantined,
				AfterDecision:     client.AdmissionAdmitted,
				BeforeScore:       45,
				AfterScore:        100,
				Actions: []client.RemediationAction{
					{Step: 1, ActionCode: "SPI_GOLDEN_REFLASH", Verified: true},
				},
			},
		},
	}
	return bundle
}

func TestRenderASCIIIncludesAllV2Sections(t *testing.T) {
	out, err := RenderASCII(sampleComplianceBundle())
	if err != nil {
		t.Fatalf("RenderASCII: %v", err)
	}
	required := []string{
		"VERIBOOT-TPM v2.0",
		client.AuthorAttribution,
		"CLOSED-LOOP AUTONOMOUS FIRMWARE REMEDIATION DELTA",
		"SPI_GOLDEN_REFLASH",
		"MULTI-ZONE ENCLAVE ASSURANCE ROLLUPS",
		"DC-EAST",
		"ML-KEM-1024+X25519+ChaCha20Poly1305",
		"veriboot-sbom-v2",
		"SEV_SNP",
		"SB_INVALID_SIGNATURE",
		"PASS (0 FALSE ADMISSIONS)",
		"RFC 6962 BLAKE3 + ED25519 TRANSPARENCY LEDGER SEAL",
	}
	for _, needle := range required {
		if !strings.Contains(out, needle) {
			t.Fatalf("ASCII report missing %q", needle)
		}
	}
}

func TestRenderMarkdownStructureV2(t *testing.T) {
	out, err := RenderMarkdown(sampleComplianceBundle())
	if err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}
	required := []string{
		"# VERIBOOT-TPM v2.0",
		client.AuthorAttribution,
		"## Closed-Loop Autonomous Firmware Remediation Delta",
		"## Multi-Zone Enclave Rollups",
		"## Silicon-to-Cloud Subsystems & Zero-Trust Policy Trace",
		"## Forensic Byte-Level Hex-Dump Diffs",
		"## Concurrent Challenge-Nonce Anti-Replay Stress Verification",
		"## RFC 6962 BLAKE3 + Ed25519 Transparency Ledger Seal",
	}
	for _, needle := range required {
		if !strings.Contains(out, needle) {
			t.Fatalf("Markdown dossier missing %q", needle)
		}
	}
}

func TestRenderJSONRoundTripV2(t *testing.T) {
	out, err := RenderJSON(sampleComplianceBundle())
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var env JSONEnvelope
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("JSON unmarshal failed: %v", err)
	}
	if env.SchemaVersion != SchemaVersion || env.Author != client.AuthorAttribution || env.Version != client.Version {
		t.Fatalf("unexpected JSON envelope metadata: %+v", env)
	}
	if env.Bundle == nil || env.Bundle.Remediation == nil || env.Bundle.Remediation.AfterAdmitted != 16 {
		t.Fatalf("unexpected JSON remediation payload: %+v", env.Bundle)
	}
}

func TestRenderHTMLXSSSafeAndZeroExternalAssets(t *testing.T) {
	out, err := RenderHTML(sampleComplianceBundle())
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	if !strings.Contains(out, client.AuthorAttribution) || !strings.Contains(out, "SPI_GOLDEN_REFLASH") {
		t.Fatal("HTML dossier missing expected v2.0 content")
	}
	if strings.Contains(out, "<script>alert('xss')</script>") || strings.Contains(out, "<script>alert(2)</script>") {
		t.Fatal("HTML dossier failed to escape injected script tags")
	}
	if strings.Contains(out, "http://") || strings.Contains(out, "https://") {
		t.Fatal("HTML dossier must not reference any external http/https resources")
	}
}

func TestRenderScenarioASCII(t *testing.T) {
	rep := &client.ScenarioAttestationReport{
		ScenarioID:     client.ScenarioHealthy,
		PolicyProfile:  client.PolicyClassifiedTopSecret,
		Decision:       client.AdmissionAdmitted,
		AssuranceScore: 100,
		TpmQuote:       client.TpmQuoteSummary{Status: "VERIFIED"},
		DiceReport:     client.DiceIdentityReport{Status: client.DiceStatusVerified},
		PqEkActivation: client.PqEkActivationReport{Status: client.PqEkStatusActivated},
		PolicyEvaluation: client.PolicyEvaluation{
			Rules: []client.PolicyRuleResult{{RuleID: "TPM_QUOTE_VERIFIED", Passed: true, Required: true, Detail: "ok"}},
		},
	}
	out, err := RenderScenarioASCII(rep)
	if err != nil || !strings.Contains(out, "TPM_QUOTE_VERIFIED") || !strings.Contains(out, client.AuthorAttribution) {
		t.Fatalf("RenderScenarioASCII failed: err=%v out=%q", err, out)
	}
	if _, err := RenderScenarioASCII(nil); err == nil {
		t.Fatal("expected error for nil scenario report")
	}
}

func TestRenderRejectsNilBundle(t *testing.T) {
	if _, err := RenderASCII(nil); err == nil {
		t.Fatal("expected error for nil bundle in RenderASCII")
	}
	if _, err := RenderMarkdown(nil); err == nil {
		t.Fatal("expected error for nil bundle in RenderMarkdown")
	}
	if _, err := RenderJSON(nil); err == nil {
		t.Fatal("expected error for nil bundle in RenderJSON")
	}
	if _, err := RenderHTML(nil); err == nil {
		t.Fatal("expected error for nil bundle in RenderHTML")
	}
}
