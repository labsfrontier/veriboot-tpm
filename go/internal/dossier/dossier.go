// Package dossier renders executive VeriBoot-TPM v2.0 Silicon-to-Cloud
// Hardware-Assurance compliance dossiers in four standalone formats:
// ASCII CLI report, GFM Markdown, JSON, and XSS-escaped Dark-Ops standalone HTML.
//
// Author: LIMITLESS (Barbu Mario-Mihael)
package dossier

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"strings"
	"sync"

	"github.com/limitless-mario/veriboot-tpm/go/internal/client"
	"github.com/limitless-mario/veriboot-tpm/go/internal/relyingparty"
)

const (
	// SchemaVersion identifies the v2.0 JSON compliance dossier envelope.
	SchemaVersion = "veriboot-tpm.compliance-dossier.v2"
)

// JSONEnvelope wraps a ComplianceBundle for machine-consumable dossier exports.
type JSONEnvelope struct {
	SchemaVersion string                         `json:"schema_version"`
	Author        string                         `json:"author"`
	Platform      string                         `json:"platform"`
	ControlPlane  string                         `json:"control_plane"`
	Version       string                         `json:"version"`
	GeneratedAt   string                         `json:"generated_at"`
	Bundle        *relyingparty.ComplianceBundle `json:"bundle"`
}

// RenderASCII builds the executive v2.0 ASCII Silicon-to-Cloud Hardware-Assurance Report.
func RenderASCII(bundle *relyingparty.ComplianceBundle) (string, error) {
	if bundle == nil || bundle.Fleet == nil {
		return "", errors.New("compliance bundle with fleet attestation report is required")
	}

	var b strings.Builder
	hr := strings.Repeat("=", 132)
	sub := strings.Repeat("-", 132)
	policy := policyOrDefault(bundle.PolicyProfile)

	b.WriteString(hr + "\n")
	b.WriteString("  VERIBOOT-TPM v2.0 // SILICON-TO-CLOUD HARDWARE ASSURANCE, PQ-EK, DICE & FLEET ATTESTATION DOSSIER\n")
	fmt.Fprintf(&b, "  Author: %-44s  Platform: %s (%s v%s)\n",
		authorOrDefault(bundle.Author), client.PlatformName, client.ControlPlaneName, client.Version)
	fmt.Fprintf(&b, "  Run ID: %-18s  Policy: %-22s  Seed: %-8d  Generated: %s\n",
		bundle.Fleet.FleetRunID, policy, bundle.Seed, bundle.GeneratedAt)
	fmt.Fprintf(&b, "  Golden PCR[0,1,2,4,7,8,9] SHA-256: %s\n",
		shortHash(bundle.Fleet.GoldenCompositeSha256Hex, 64))
	b.WriteString(hr + "\n\n")

	fmt.Fprintf(&b, "  FLEET VERDICT: %d/%d ADMITTED | %d/%d QUARANTINED | AVG SCORE: %.2f/100 | DICE: %d/%d | PQ-EK: %d/%d | PQ-SESS: %d/%d | CVM: %d/%d | DMAR: %d/%d | NV: %d/%d\n\n",
		bundle.Summary.AdmittedCount, bundle.Summary.TotalNodes,
		bundle.Summary.QuarantinedCount, bundle.Summary.TotalNodes,
		bundle.Summary.FleetAssuranceAvg,
		bundle.Summary.DiceVerifiedCount, bundle.Summary.TotalNodes,
		bundle.Summary.PqEkVerifiedCount, bundle.Summary.TotalNodes,
		bundle.Summary.PqSessionsProvisioned, bundle.Summary.TotalNodes,
		bundle.Summary.CvmVerifiedCount, bundle.Summary.TotalNodes,
		bundle.Summary.AcpiPcieCleanCount, bundle.Summary.TotalNodes,
		bundle.Summary.NvAntiRollbackCount, bundle.Summary.TotalNodes,
	)

	// Closed-Loop Remediation Delta (if present)
	if bundle.Remediation != nil {
		rem := bundle.Remediation
		b.WriteString("  [0] CLOSED-LOOP AUTONOMOUS FIRMWARE REMEDIATION DELTA\n")
		b.WriteString("  " + sub + "\n")
		fmt.Fprintf(&b, "  Run ID: %-16s  Policy: %-22s  Remediated Nodes: %d/%d\n",
			rem.RemediationRunID, rem.PolicyProfile, rem.RemediatedNodes, rem.FleetSize)
		fmt.Fprintf(&b, "  BEFORE: %2d/%d ADMITTED  |  %2d/%d QUARANTINED  |  AVG SCORE: %6.2f/100\n",
			rem.BeforeAdmitted, rem.FleetSize, rem.BeforeQuarantined, rem.FleetSize, rem.BeforeAvgScore)
		fmt.Fprintf(&b, "  AFTER:  %2d/%d ADMITTED  |  %2d/%d QUARANTINED  |  AVG SCORE: %6.2f/100\n",
			rem.AfterAdmitted, rem.FleetSize, rem.AfterQuarantined, rem.FleetSize, rem.AfterAvgScore)
		fmt.Fprintf(&b, "  PQ ML-KEM-1024+X25519 Sessions Re-Provisioned: %d/%d  |  All DICE Verified: %v  |  All PolicyPCR+NV Unsealed: %v\n",
			rem.PqSessionsReprovisioned, rem.FleetSize, rem.AllDiceVerified, rem.AllNvPolicyUnsealed)
		for _, nr := range rem.NodeResults {
			if !nr.Remediated {
				continue
			}
			codes := make([]string, 0, len(nr.Actions))
			for _, a := range nr.Actions {
				codes = append(codes, a.ActionCode)
			}
			fmt.Fprintf(&b, "    * %-10s [%-11s] %s -> %s (%3d->%3d) Actions: %s\n",
				nr.NodeID, nr.Zone, nr.BeforeDecision, nr.AfterDecision,
				nr.BeforeScore, nr.AfterScore, strings.Join(codes, ", "))
		}
		b.WriteString("\n")
	}

	// Zone Rollups
	if len(bundle.Fleet.Zones) > 0 {
		b.WriteString("  [1] MULTI-ZONE ENCLAVE ASSURANCE ROLLUPS\n")
		b.WriteString("  " + sub + "\n")
		fmt.Fprintf(&b, "  %-14s %6s %9s %12s %11s\n", "ZONE", "NODES", "ADMITTED", "QUARANTINED", "AVG SCORE")
		b.WriteString("  " + sub + "\n")
		for _, z := range bundle.Fleet.Zones {
			fmt.Fprintf(&b, "  %-14s %6d %9d %12d %8.2f/100\n",
				z.Zone, z.Total, z.Admitted, z.Quarantined, z.AvgScore)
		}
		b.WriteString("\n")
	}

	// Fleet Matrix
	fmt.Fprintf(&b, "  [2] CLASSIFIED BARE-METAL FLEET ATTESTATION MATRIX (%d NODES)\n", bundle.Fleet.TotalNodes)
	b.WriteString("  " + sub + "\n")
	fmt.Fprintf(&b, "  %-10s %-11s %-26s %-11s %-7s %-5s %-5s %-5s %-5s %-5s %-5s %-5s %-5s %4s\n",
		"NODE", "ZONE", "SCENARIO", "DECISION", "SCORE", "QUOTE", "LOG", "NV", "DICE", "PQ-EK", "CVM", "DMAR", "ISO", "FIND")
	b.WriteString("  " + sub + "\n")

	for _, n := range bundle.Fleet.Nodes {
		fmt.Fprintf(&b, "  %-10s %-11s %-26s %-11s %3d/100 %-5s %-5s %-5s %-5s %-5s %-5s %-5s %-5s %4d\n",
			truncate(n.NodeID, 10),
			truncate(n.Zone, 11),
			truncate(n.ScenarioID, 26),
			n.Decision,
			n.AssuranceScore,
			passFail(n.QuoteVerified),
			passFail(n.EventLogVerified),
			passFail(n.NvAntiRollbackOk),
			passFail(n.DiceVerified),
			passFail(n.PqEkVerified),
			passFail(n.CvmVerified),
			passFail(n.AcpiPcieClean),
			passFail(n.IsolationPassed),
			n.FindingsCount,
		)
	}
	b.WriteString("  " + sub + "\n\n")

	// Silicon-to-Cloud Subsystems Snapshot (DICE, PQ-EK, NV, ACPI/BootGuard, CVM, SBOM, Hex Diffs)
	b.WriteString("  [3] SILICON-TO-CLOUD CRYPTOGRAPHIC SUBSYSTEMS (DICE / PQ-EK / NV / DMAR / CVM / SBOM / HEX DIFFS)\n")
	b.WriteString("  " + sub + "\n")
	if rep := pickReferenceNodeReport(bundle); rep != nil {
		fmt.Fprintf(&b, "  Zero-Trust Policy:   %-22s  Rules: %d/%d passed (min_score=%d)\n",
			rep.PolicyEvaluation.Profile, rep.PolicyEvaluation.RulesPassed, rep.PolicyEvaluation.RulesTotal, rep.PolicyEvaluation.MinScore)
		fmt.Fprintf(&b, "  TCG DICE Identity:   %-22s  Layers: %d  DeviceID: %s\n",
			rep.DiceReport.Status, rep.DiceReport.LayersVerified, shortHash(rep.DiceReport.DeviceIDPubHex, 32))
		fmt.Fprintf(&b, "  PQ Hybrid EK/AIK:    %-22s  Suite: %s (ML-KEM=%dB, X25519=%dB)\n",
			rep.PqEkActivation.Status, rep.PqEkActivation.Algorithm, rep.PqEkActivation.MlKemEkBytes, rep.PqEkActivation.X25519PubBytes)
		fmt.Fprintf(&b, "  Monotonic NV Policy: %-22s  boot_epoch=%d min_svn=%d policy_epoch=%d (obs=%d/exp=%d)\n",
			rep.NvPolicy.Status, rep.NvPolicy.BootEpoch, rep.NvPolicy.MinSvnCounter, rep.NvPolicy.PolicyEpoch,
			rep.NvPolicy.ObservedNvEpoch, rep.NvPolicy.ExpectedNvEpoch)
		fmt.Fprintf(&b, "  ACPI DMAR/BootGuard: %-22s  DMAR Active: %d/%d  PCIe Devices: %d  BootGuard: Profile-%d (Locked=%v)\n",
			passFail(rep.AcpiPcieReport.Passed), rep.AcpiPcieReport.DmarActiveCount, rep.AcpiPcieReport.DmarUnitsChecked,
			rep.AcpiPcieReport.PcieDevicesChecked, rep.AcpiPcieReport.BootGuardProfileCode, rep.AcpiPcieReport.BootGuardLocked)
		fmt.Fprintf(&b, "  Confidential VM:     %-22s  Arch: %s  VCEK=%v  DebugDisabled=%v  TCB(BL=%d,TEE=%d,uCode=%d)\n",
			passFail(rep.CvmReport.Passed), rep.CvmReport.Architecture, rep.CvmReport.SignatureValid, rep.CvmReport.DebugDisabled,
			rep.CvmReport.TcbBootloaderSvn, rep.CvmReport.TcbTeeSvn, rep.CvmReport.TcbMicrocodeSvn)
		fmt.Fprintf(&b, "  Signed SBOM:         %-22s  Schema: %s  Components: %d/%d verified  Ed25519Sig=%v\n",
			passFail(rep.SbomSummary.SignatureVerified), rep.SbomSummary.Schema,
			rep.SbomSummary.VerifiedComponents, rep.SbomSummary.ComponentCount, rep.SbomSummary.SignatureVerified)
	}
	hexDiffs := collectHexDiffs(bundle)
	if len(hexDiffs) > 0 {
		fmt.Fprintf(&b, "  Forensic Hex Diffs:  %d hunk(s) pinpointed across tampered SPI modules:\n", len(hexDiffs))
		for i, hd := range hexDiffs {
			if i >= 6 {
				fmt.Fprintf(&b, "    ... (%d additional hex diff hunks omitted)\n", len(hexDiffs)-i)
				break
			}
			fmt.Fprintf(&b, "    * %-10s module=%-20s offset=0x%04x changed=%dB/%dbits golden=%s observed=%s xor=%s\n",
				hd.NodeID, truncate(hd.Hunk.ModuleName, 20), hd.Hunk.FirstDiffOffset,
				hd.Hunk.ChangedBytes, hd.Hunk.ChangedBits,
				shortHash(hd.Hunk.GoldenHex, 24), shortHash(hd.Hunk.ObservedHex, 24), shortHash(hd.Hunk.XorDeltaHex, 24))
		}
	}
	b.WriteString("\n")

	// Critical & High Findings Summary
	b.WriteString("  [4] CRITICAL & HIGH HARDWARE-ASSURANCE FINDINGS\n")
	b.WriteString("  " + sub + "\n")
	findingCount := 0
	for _, n := range bundle.Fleet.Nodes {
		for _, f := range n.Attestation.Findings {
			sev := strings.ToUpper(f.Severity)
			if sev != "CRITICAL" && sev != "HIGH" {
				continue
			}
			findingCount++
			fmt.Fprintf(&b, "  [%-8s] %-10s %-26s (-%2d pts) %s :: %s\n",
				sev, n.NodeID, truncate(f.Code, 26), f.ScoreDeduction, truncate(f.Subject, 22), f.Message)
		}
	}
	if findingCount == 0 {
		b.WriteString("  (none - all fleet silicon-to-cloud hardware-assurance invariants passed cleanly)\n")
	}
	b.WriteString("\n")

	// Optional Concurrent Challenge-Nonce Stress Metrics
	if bundle.Stress != nil {
		st := bundle.Stress
		verdict := "PASS (0 FALSE ADMISSIONS)"
		if !st.ZeroFalseAdmissionPassed {
			verdict = fmt.Sprintf("FAIL (%d FALSE ADMISSIONS)", st.FalseAdmissions)
		}
		b.WriteString("  [5] CONCURRENT CRYPTO/RAND CHALLENGE-NONCE STRESS VERIFIER (ALL 12 SCENARIOS + REPLAY)\n")
		b.WriteString("  " + sub + "\n")
		fmt.Fprintf(&b, "  Workers: %-4d  Challenges: %-5d (Healthy: %d | Tampered: %d | Stale-Nonce Replay: %d | Attack Vectors: %d)\n",
			st.Workers, st.TotalChallenges, st.HealthyChallenges, st.TamperedChallenges, st.ReplayChallenges, st.AttackVectorsCovered)
		fmt.Fprintf(&b, "  Throughput: %.2f attestations/sec  |  Latency p50=%.2fms  p95=%.2fms  p99=%.2fms  max=%.2fms\n",
			st.AttestationsPerSec, st.LatencyP50Ms, st.LatencyP95Ms, st.LatencyP99Ms, st.MaxLatencyMs)
		fmt.Fprintf(&b, "  Unique 32-Byte Nonces Verified: %d/%d  |  Anti-Tamper Gate: %s\n\n",
			st.UniqueNoncesVerified, st.TotalChallenges, verdict)
	}

	// BLAKE3 / Ed25519 Transparency Seal
	b.WriteString("  [6] RFC 6962 BLAKE3 + ED25519 TRANSPARENCY LEDGER SEAL\n")
	b.WriteString("  " + sub + "\n")
	if bundle.Ledger != nil {
		status := "VERIFIED"
		if !bundle.Ledger.Valid {
			status = "FAILED"
		}
		fmt.Fprintf(&b, "  Seal Status: %-10s  Tree Size: %-5d  Verified Leaves: %-5d  STH Checkpoints: %d\n",
			status, bundle.Ledger.TreeSize, bundle.Ledger.VerifiedEntries, bundle.Ledger.SthCheckpointsVerified)
		fmt.Fprintf(&b, "  Checks:      Ed25519_STH=%s  Merkle_Root=%s  Inclusion_Proofs=%s  Consistency=%s\n",
			passFail(bundle.Ledger.SignatureValid),
			passFail(bundle.Ledger.MerkleRootValid),
			passFail(bundle.Ledger.AllInclusionProofsValid),
			passFail(bundle.Ledger.ConsistencyValid),
		)
		fmt.Fprintf(&b, "  Merkle Root: %s\n", bundle.Ledger.RootHash)
		fmt.Fprintf(&b, "  Signer Key:  %s\n", bundle.Ledger.SignerPublicKeyHex)
		fmt.Fprintf(&b, "  Ed25519 Sig: %s\n", shortHash(bundle.Ledger.SignatureHex, 64))
	} else {
		fmt.Fprintf(&b, "  Merkle Root: %s (Tree Size: %d)\n", bundle.Fleet.LedgerSTH.RootHash, bundle.Fleet.LedgerSTH.TreeSize)
	}
	b.WriteString(hr + "\n")

	return b.String(), nil
}

// RenderMarkdown builds a GitHub-Flavored Markdown v2.0 Silicon-to-Cloud Compliance Dossier.
func RenderMarkdown(bundle *relyingparty.ComplianceBundle) (string, error) {
	if bundle == nil || bundle.Fleet == nil {
		return "", errors.New("compliance bundle with fleet attestation report is required")
	}

	var b strings.Builder
	b.WriteString("# VERIBOOT-TPM v2.0 // Silicon-to-Cloud Hardware Assurance Compliance Dossier\n\n")
	fmt.Fprintf(&b, "- **Author:** %s\n", authorOrDefault(bundle.Author))
	fmt.Fprintf(&b, "- **Platform:** `%s` (`%s` v%s)\n", client.PlatformName, client.ControlPlaneName, client.Version)
	fmt.Fprintf(&b, "- **Policy Profile:** `%s` | **Fleet Run ID:** `%s` | **Seed:** `%d` | **Generated:** `%s`\n",
		policyOrDefault(bundle.PolicyProfile), bundle.Fleet.FleetRunID, bundle.Seed, bundle.GeneratedAt)
	fmt.Fprintf(&b, "- **Golden PCR Composite (SHA-256):** `%s`\n\n", bundle.Fleet.GoldenCompositeSha256Hex)

	b.WriteString("## Executive Summary\n\n")
	b.WriteString("| Metric | Value |\n")
	b.WriteString("| --- | --- |\n")
	fmt.Fprintf(&b, "| Bare-Metal Fleet Admitted | **%d / %d** |\n", bundle.Summary.AdmittedCount, bundle.Summary.TotalNodes)
	fmt.Fprintf(&b, "| Bare-Metal Fleet Quarantined | **%d / %d** |\n", bundle.Summary.QuarantinedCount, bundle.Summary.TotalNodes)
	fmt.Fprintf(&b, "| Mean Hardware Assurance Score | **%.2f / 100** |\n", bundle.Summary.FleetAssuranceAvg)
	fmt.Fprintf(&b, "| TPM2_PolicyPCR + PolicyNV Mission Keys | **%d UNSEALED** / **%d SEAL LOCKED** (NV Anti-Rollback: %d/%d) |\n",
		bundle.Summary.KeysUnsealed, bundle.Summary.KeysSealLocked, bundle.Summary.NvAntiRollbackCount, bundle.Summary.TotalNodes)
	fmt.Fprintf(&b, "| TCG DICE Layered Identity (`UDS->CDI_0..2`) | **%d / %d VERIFIED** |\n", bundle.Summary.DiceVerifiedCount, bundle.Summary.TotalNodes)
	fmt.Fprintf(&b, "| Post-Quantum Hybrid EK (`ML-KEM-1024+X25519`) | **%d / %d ACTIVATED** (%d PQ sessions provisioned) |\n",
		bundle.Summary.PqEkVerifiedCount, bundle.Summary.TotalNodes, bundle.Summary.PqSessionsProvisioned)
	fmt.Fprintf(&b, "| Confidential VM (`SEV-SNP`/`TDX`) & ACPI DMAR/PCIe ACS | CVM **%d/%d** | DMAR/BootGuard **%d/%d** |\n",
		bundle.Summary.CvmVerifiedCount, bundle.Summary.TotalNodes, bundle.Summary.AcpiPcieCleanCount, bundle.Summary.TotalNodes)
	fmt.Fprintf(&b, "| Forensic Findings | **%d total** (%d CRITICAL, %d HIGH, %d MEDIUM, %d INFO) |\n",
		bundle.Summary.TotalFindings, bundle.Summary.CriticalFindings, bundle.Summary.HighFindings, bundle.Summary.MediumFindings, bundle.Summary.InfoFindings)
	fmt.Fprintf(&b, "| BLAKE3/Ed25519 Ledger Seal | **%s** (Tree Size: %d) |\n\n",
		map[bool]string{true: "VERIFIED", false: "FAILED"}[bundle.Summary.LedgerValid], bundle.Summary.LedgerTreeSize)

	if bundle.Remediation != nil {
		rem := bundle.Remediation
		b.WriteString("## Closed-Loop Autonomous Firmware Remediation Delta\n\n")
		b.WriteString("| Phase | Admitted | Quarantined | Avg Score | PQ Sessions | DICE Verified | PolicyPCR+NV |\n")
		b.WriteString("| --- | ---: | ---: | ---: | ---: | --- | --- |\n")
		fmt.Fprintf(&b, "| **Before Remediation** | %d / %d | %d / %d | %.2f | %d / %d | - | - |\n",
			rem.BeforeAdmitted, rem.FleetSize, rem.BeforeQuarantined, rem.FleetSize, rem.BeforeAvgScore, rem.BeforeAdmitted, rem.FleetSize)
		fmt.Fprintf(&b, "| **After Remediation** | **%d / %d** | **%d / %d** | **%.2f** | **%d / %d** | `%v` | `%v` |\n\n",
			rem.AfterAdmitted, rem.FleetSize, rem.AfterQuarantined, rem.FleetSize, rem.AfterAvgScore,
			rem.PqSessionsReprovisioned, rem.FleetSize, rem.AllDiceVerified, rem.AllNvPolicyUnsealed)
	}

	if len(bundle.Fleet.Zones) > 0 {
		b.WriteString("## Multi-Zone Enclave Rollups\n\n")
		b.WriteString("| Zone | Nodes | Admitted | Quarantined | Avg Score |\n")
		b.WriteString("| --- | ---: | ---: | ---: | ---: |\n")
		for _, z := range bundle.Fleet.Zones {
			fmt.Fprintf(&b, "| `%s` | %d | %d | %d | %.2f/100 |\n",
				mdEscape(z.Zone), z.Total, z.Admitted, z.Quarantined, z.AvgScore)
		}
		b.WriteString("\n")
	}

	fmt.Fprintf(&b, "## Classified Bare-Metal Fleet Matrix (%d Nodes)\n\n", bundle.Fleet.TotalNodes)
	b.WriteString("| Node | Zone | Scenario | Decision | Score | Quote | EventLog | NV | DICE | PQ-EK | CVM | DMAR/BG | Isolation | Findings |\n")
	b.WriteString("| --- | --- | --- | --- | ---: | --- | --- | --- | --- | --- | --- | --- | --- | ---: |\n")
	for _, n := range bundle.Fleet.Nodes {
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | **%s** | %d/100 | %s | %s | %s | %s | %s | %s | %s | %s | %d |\n",
			mdEscape(n.NodeID),
			mdEscape(n.Zone),
			mdEscape(n.ScenarioID),
			mdEscape(n.Decision),
			n.AssuranceScore,
			passFail(n.QuoteVerified),
			passFail(n.EventLogVerified),
			passFail(n.NvAntiRollbackOk),
			passFail(n.DiceVerified),
			passFail(n.PqEkVerified),
			passFail(n.CvmVerified),
			passFail(n.AcpiPcieClean),
			passFail(n.IsolationPassed),
			n.FindingsCount,
		)
	}
	b.WriteString("\n")

	if rep := pickReferenceNodeReport(bundle); rep != nil {
		b.WriteString("## Silicon-to-Cloud Subsystems & Zero-Trust Policy Trace\n\n")
		fmt.Fprintf(&b, "- **Zero-Trust Policy:** `%s` (`%d/%d` rules passed, min score `%d`)\n",
			rep.PolicyEvaluation.Profile, rep.PolicyEvaluation.RulesPassed, rep.PolicyEvaluation.RulesTotal, rep.PolicyEvaluation.MinScore)
		fmt.Fprintf(&b, "- **TCG DICE Layered Identity:** `%s` (%d layers, DeviceID `%s`, Leaf Alias `%s`)\n",
			rep.DiceReport.Status, rep.DiceReport.LayersVerified, shortHash(rep.DiceReport.DeviceIDPubHex, 24), shortHash(rep.DiceReport.LeafAliasPubHex, 24))
		fmt.Fprintf(&b, "- **Post-Quantum Hybrid EK:** `%s` (`%s`, ML-KEM `%d`B, X25519 `%d`B, Session Provisioned=`%v`)\n",
			rep.PqEkActivation.Status, rep.PqEkActivation.Algorithm, rep.PqEkActivation.MlKemEkBytes, rep.PqEkActivation.X25519PubBytes, rep.PqEkActivation.SessionKeyProvisioned)
		fmt.Fprintf(&b, "- **Monotonic NV Counters:** `%s` (`boot_epoch=%d`, `min_svn=%d`, `policy_epoch=%d`, `observed=%d / expected=%d`)\n",
			rep.NvPolicy.Status, rep.NvPolicy.BootEpoch, rep.NvPolicy.MinSvnCounter, rep.NvPolicy.PolicyEpoch, rep.NvPolicy.ObservedNvEpoch, rep.NvPolicy.ExpectedNvEpoch)
		fmt.Fprintf(&b, "- **ACPI DMAR / PCIe ACS / Boot Guard:** `%s` (DMAR `%d/%d`, PCIe `%d`, BootGuard `Profile-%d`, Locked=`%v`)\n",
			passFail(rep.AcpiPcieReport.Passed), rep.AcpiPcieReport.DmarActiveCount, rep.AcpiPcieReport.DmarUnitsChecked,
			rep.AcpiPcieReport.PcieDevicesChecked, rep.AcpiPcieReport.BootGuardProfileCode, rep.AcpiPcieReport.BootGuardLocked)
		fmt.Fprintf(&b, "- **Confidential VM Enclave:** `%s` (`%s`, VCEK=`%v`, DebugDisabled=`%v`, TCB BL=`%d`/TEE=`%d`/uCode=`%d`)\n",
			passFail(rep.CvmReport.Passed), rep.CvmReport.Architecture, rep.CvmReport.SignatureValid, rep.CvmReport.DebugDisabled,
			rep.CvmReport.TcbBootloaderSvn, rep.CvmReport.TcbTeeSvn, rep.CvmReport.TcbMicrocodeSvn)
		fmt.Fprintf(&b, "- **Signed Firmware SBOM:** `%s` (`%d/%d` components verified, Ed25519 Signature=`%v`, BLAKE3 `%s`)\n\n",
			rep.SbomSummary.Schema, rep.SbomSummary.VerifiedComponents, rep.SbomSummary.ComponentCount,
			rep.SbomSummary.SignatureVerified, shortHash(rep.SbomSummary.ImageBlake3Hex, 24))
	}

	if hexDiffs := collectHexDiffs(bundle); len(hexDiffs) > 0 {
		b.WriteString("## Forensic Byte-Level Hex-Dump Diffs\n\n")
		b.WriteString("| Node | Module | First Offset | Changed Bytes | Changed Bits | Golden Hex | Observed Hex | XOR Delta |\n")
		b.WriteString("| --- | --- | ---: | ---: | ---: | --- | --- | --- |\n")
		for _, hd := range hexDiffs {
			fmt.Fprintf(&b, "| `%s` | `%s` | `0x%04x` | %d | %d | `%s` | `%s` | `%s` |\n",
				mdEscape(hd.NodeID), mdEscape(hd.Hunk.ModuleName), hd.Hunk.FirstDiffOffset,
				hd.Hunk.ChangedBytes, hd.Hunk.ChangedBits,
				mdEscape(shortHash(hd.Hunk.GoldenHex, 32)),
				mdEscape(shortHash(hd.Hunk.ObservedHex, 32)),
				mdEscape(shortHash(hd.Hunk.XorDeltaHex, 32)),
			)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Forensic Findings Register\n\n")
	b.WriteString("| Node | Severity | Category | Code | Subject | Deduction | Message |\n")
	b.WriteString("| --- | --- | --- | --- | --- | ---: | --- |\n")
	hasFindings := false
	for _, n := range bundle.Fleet.Nodes {
		for _, f := range n.Attestation.Findings {
			hasFindings = true
			fmt.Fprintf(&b, "| `%s` | **%s** | `%s` | `%s` | `%s` | -%d | %s |\n",
				mdEscape(n.NodeID), mdEscape(f.Severity), mdEscape(f.Category),
				mdEscape(f.Code), mdEscape(f.Subject), f.ScoreDeduction, mdEscape(f.Message))
		}
	}
	if !hasFindings {
		b.WriteString("| - | INFO | NONE | - | - | 0 | Zero hardware-assurance findings detected. |\n")
	}
	b.WriteString("\n")

	if bundle.Stress != nil {
		st := bundle.Stress
		b.WriteString("## Concurrent Challenge-Nonce Anti-Replay Stress Verification\n\n")
		b.WriteString("| Metric | Result |\n")
		b.WriteString("| --- | --- |\n")
		fmt.Fprintf(&b, "| Concurrency | %d workers x %d challenges = **%d total** |\n", st.Workers, st.ChallengesPerWorker, st.TotalChallenges)
		fmt.Fprintf(&b, "| Coverage | %d Healthy / %d Tampered / %d Stale-Nonce Replay (**%d distinct attack vectors**) |\n",
			st.HealthyChallenges, st.TamperedChallenges, st.ReplayChallenges, st.AttackVectorsCovered)
		fmt.Fprintf(&b, "| Throughput | **%.2f attestations/sec** (%.2f ms total) |\n", st.AttestationsPerSec, st.DurationMs)
		fmt.Fprintf(&b, "| Latency | p50: %.2f ms | p95: %.2f ms | p99: %.2f ms | max: %.2f ms |\n",
			st.LatencyP50Ms, st.LatencyP95Ms, st.LatencyP99Ms, st.MaxLatencyMs)
		fmt.Fprintf(&b, "| Unique 32-Byte Nonces (`crypto/rand`) | **%d / %d** |\n", st.UniqueNoncesVerified, st.TotalChallenges)
		fmt.Fprintf(&b, "| False Admissions | **%d** (`%s`) |\n\n", st.FalseAdmissions, passFail(st.ZeroFalseAdmissionPassed))
	}

	b.WriteString("## RFC 6962 BLAKE3 + Ed25519 Transparency Ledger Seal\n\n")
	if bundle.Ledger != nil {
		fmt.Fprintf(&b, "- **Valid:** `%v` (Ed25519 STH: `%v`, Merkle Root: `%v`, Inclusion Proofs: `%v`, Consistency: `%v`)\n",
			bundle.Ledger.Valid, bundle.Ledger.SignatureValid, bundle.Ledger.MerkleRootValid,
			bundle.Ledger.AllInclusionProofsValid, bundle.Ledger.ConsistencyValid)
		fmt.Fprintf(&b, "- **Tree Size:** `%d` leaves (`%d` STH checkpoints verified)\n",
			bundle.Ledger.TreeSize, bundle.Ledger.SthCheckpointsVerified)
		fmt.Fprintf(&b, "- **BLAKE3 Merkle Root:** `%s`\n", bundle.Ledger.RootHash)
		fmt.Fprintf(&b, "- **Ed25519 Signer Public Key:** `%s`\n", bundle.Ledger.SignerPublicKeyHex)
		fmt.Fprintf(&b, "- **Ed25519 STH Signature:** `%s`\n", bundle.Ledger.SignatureHex)
	} else {
		fmt.Fprintf(&b, "- **BLAKE3 Merkle Root:** `%s` (Tree Size: `%d`)\n",
			bundle.Fleet.LedgerSTH.RootHash, bundle.Fleet.LedgerSTH.TreeSize)
	}

	return b.String(), nil
}

// RenderJSON renders a pretty-printed standalone v2.0 JSON Compliance Dossier.
func RenderJSON(bundle *relyingparty.ComplianceBundle) (string, error) {
	if bundle == nil || bundle.Fleet == nil {
		return "", errors.New("compliance bundle with fleet attestation report is required")
	}
	env := JSONEnvelope{
		SchemaVersion: SchemaVersion,
		Author:        authorOrDefault(bundle.Author),
		Platform:      client.PlatformName,
		ControlPlane:  client.ControlPlaneName,
		Version:       client.Version,
		GeneratedAt:   bundle.GeneratedAt,
		Bundle:        bundle,
	}
	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal compliance dossier JSON: %w", err)
	}
	return string(encoded) + "\n", nil
}

// RenderScenarioASCII renders a single scenario / policy-check trace for terminal CLI output.
func RenderScenarioASCII(rep *client.ScenarioAttestationReport) (string, error) {
	if rep == nil {
		return "", errors.New("scenario attestation report is required")
	}
	var b strings.Builder
	hr := strings.Repeat("=", 100)
	b.WriteString(hr + "\n")
	fmt.Fprintf(&b, "  VERIBOOT-TPM v2.0 // SCENARIO & ZERO-TRUST POLICY CHECK — %s\n", rep.ScenarioID)
	fmt.Fprintf(&b, "  Author: %s  |  Policy: %s  |  Decision: %s  |  Score: %d/100\n",
		client.AuthorAttribution, rep.PolicyProfile, rep.Decision, rep.AssuranceScore)
	b.WriteString(hr + "\n")
	fmt.Fprintf(&b, "  TPM Quote: %-18s  EventLog: %-18s  PolicyPCR: %-18s\n",
		rep.TpmQuote.Status, rep.EventLogReplay.Status, rep.PolicySeal.UnsealStatus)
	fmt.Fprintf(&b, "  DICE:      %-18s  PQ-EK:    %-18s  NV Policy: %-18s\n",
		rep.DiceReport.Status, rep.PqEkActivation.Status, rep.NvPolicy.Status)
	fmt.Fprintf(&b, "  DMAR/BG:   %-18s  CVM:      %-18s  SBOM Sig:  %-18s\n",
		passFail(rep.AcpiPcieReport.Passed), passFail(rep.CvmReport.Passed), passFail(rep.SbomSummary.SignatureVerified))
	if len(rep.PolicyEvaluation.Rules) > 0 {
		b.WriteString("\n  Rule-by-Rule Zero-Trust Policy Evaluation Trace:\n")
		for _, rule := range rep.PolicyEvaluation.Rules {
			reqTag := "OPT"
			if rule.Required {
				reqTag = "REQ"
			}
			fmt.Fprintf(&b, "    [%-4s] [%s] %-28s %s\n", passFail(rule.Passed), reqTag, rule.RuleID, rule.Detail)
		}
	}
	b.WriteString(hr + "\n")
	return b.String(), nil
}

type nodeHexDiff struct {
	NodeID string
	Hunk   client.HexDiffHunk
}

func collectHexDiffs(bundle *relyingparty.ComplianceBundle) []nodeHexDiff {
	if bundle == nil || bundle.Fleet == nil {
		return nil
	}
	var out []nodeHexDiff
	for _, n := range bundle.Fleet.Nodes {
		for _, hd := range n.Attestation.HexDiffs {
			out = append(out, nodeHexDiff{NodeID: n.NodeID, Hunk: hd})
		}
	}
	return out
}

func pickReferenceNodeReport(bundle *relyingparty.ComplianceBundle) *client.ScenarioAttestationReport {
	if bundle == nil {
		return nil
	}
	if bundle.LatestScenario != nil {
		return bundle.LatestScenario
	}
	if bundle.Fleet != nil && len(bundle.Fleet.Nodes) > 0 {
		return &bundle.Fleet.Nodes[0].Attestation
	}
	return nil
}

type htmlFindingRow struct {
	NodeID         string
	Severity       string
	SeverityClass  string
	Category       string
	Code           string
	Subject        string
	ScoreDeduction uint8
	Message        string
}

type htmlNodeRow struct {
	NodeID           string
	Zone             string
	ScenarioID       string
	Decision         string
	DecisionClass    string
	AssuranceScore   uint8
	QuoteStatus      string
	EventLogStatus   string
	PolicySealStatus string
	PolicySealClass  string
	DiceStatus       string
	PqEkStatus       string
	CvmStatus        string
	DmarStatus       string
	NvStatus         string
	IsolationStatus  string
	FindingsCount    int
}

type htmlHexDiffRow struct {
	NodeID        string
	ModuleName    string
	OffsetHex     string
	ChangedBytes  int
	ChangedBits   int
	GoldenHex     string
	ObservedHex   string
	XorDeltaHex   string
	FormattedDump string
}

type htmlRemediationNodeRow struct {
	NodeID         string
	Zone           string
	ScenarioID     string
	BeforeDecision string
	AfterDecision  string
	BeforeScore    uint8
	AfterScore     uint8
	ActionsSummary string
}

type htmlTemplateData struct {
	Author           string
	Platform         string
	ControlPlane     string
	Version          string
	PolicyProfile    string
	RunID            string
	Seed             uint64
	GeneratedAt      string
	GoldenSha256     string
	GoldenSha384     string
	Summary          relyingparty.AuditExecutiveSummary
	Zones            []client.ZoneRollup
	Nodes            []htmlNodeRow
	RefReport        *client.ScenarioAttestationReport
	HexDiffs         []htmlHexDiffRow
	Findings         []htmlFindingRow
	Remediation      *client.FleetRemediationReport
	RemediationNodes []htmlRemediationNodeRow
	Stress           *relyingparty.StressReport
	Ledger           *client.LedgerVerificationReport
	LedgerStatus     string
	LedgerClass      string
	AvgScoreDisplay  string
}

var (
	htmlTmplOnce sync.Once
	htmlTmpl     *template.Template
	htmlTmplErr  error
)

func loadHTMLTemplate() (*template.Template, error) {
	htmlTmplOnce.Do(func() {
		htmlTmpl, htmlTmplErr = template.New("veriboot-dossier-v2").Parse(standaloneDarkOpsHTMLTemplate)
	})
	return htmlTmpl, htmlTmplErr
}

// RenderHTML renders a standalone, zero-external-asset, XSS-escaped Dark-Ops HTML v2.0 dossier.
func RenderHTML(bundle *relyingparty.ComplianceBundle) (string, error) {
	if bundle == nil || bundle.Fleet == nil {
		return "", errors.New("compliance bundle with fleet attestation report is required")
	}

	tmpl, err := loadHTMLTemplate()
	if err != nil {
		return "", fmt.Errorf("compile HTML dossier template: %w", err)
	}

	nodes := make([]htmlNodeRow, 0, len(bundle.Fleet.Nodes))
	findings := make([]htmlFindingRow, 0, bundle.Summary.TotalFindings)

	for _, n := range bundle.Fleet.Nodes {
		decClass := "badge-danger"
		if n.Decision == client.AdmissionAdmitted {
			decClass = "badge-ok"
		}
		sealStatus := "SEAL LOCKED"
		sealClass := "badge-danger"
		if n.KeyUnsealed {
			sealStatus = "UNSEALED"
			sealClass = "badge-ok"
		}
		nodes = append(nodes, htmlNodeRow{
			NodeID:           n.NodeID,
			Zone:             n.Zone,
			ScenarioID:       n.ScenarioID,
			Decision:         n.Decision,
			DecisionClass:    decClass,
			AssuranceScore:   n.AssuranceScore,
			QuoteStatus:      passFail(n.QuoteVerified),
			EventLogStatus:   passFail(n.EventLogVerified),
			PolicySealStatus: sealStatus,
			PolicySealClass:  sealClass,
			DiceStatus:       passFail(n.DiceVerified),
			PqEkStatus:       passFail(n.PqEkVerified),
			CvmStatus:        passFail(n.CvmVerified),
			DmarStatus:       passFail(n.AcpiPcieClean),
			NvStatus:         passFail(n.NvAntiRollbackOk),
			IsolationStatus:  passFail(n.IsolationPassed),
			FindingsCount:    n.FindingsCount,
		})
		for _, f := range n.Attestation.Findings {
			sevClass := "badge-info"
			switch strings.ToUpper(f.Severity) {
			case "CRITICAL":
				sevClass = "badge-danger"
			case "HIGH":
				sevClass = "badge-warn"
			case "MEDIUM":
				sevClass = "badge-cyan"
			}
			findings = append(findings, htmlFindingRow{
				NodeID:         n.NodeID,
				Severity:       f.Severity,
				SeverityClass:  sevClass,
				Category:       f.Category,
				Code:           f.Code,
				Subject:        f.Subject,
				ScoreDeduction: f.ScoreDeduction,
				Message:        f.Message,
			})
		}
	}

	rawDiffs := collectHexDiffs(bundle)
	hexRows := make([]htmlHexDiffRow, 0, len(rawDiffs))
	for _, hd := range rawDiffs {
		hexRows = append(hexRows, htmlHexDiffRow{
			NodeID:        hd.NodeID,
			ModuleName:    hd.Hunk.ModuleName,
			OffsetHex:     fmt.Sprintf("0x%04x", hd.Hunk.FirstDiffOffset),
			ChangedBytes:  hd.Hunk.ChangedBytes,
			ChangedBits:   hd.Hunk.ChangedBits,
			GoldenHex:     shortHash(hd.Hunk.GoldenHex, 32),
			ObservedHex:   shortHash(hd.Hunk.ObservedHex, 32),
			XorDeltaHex:   shortHash(hd.Hunk.XorDeltaHex, 32),
			FormattedDump: hd.Hunk.FormattedDump,
		})
	}

	var remRows []htmlRemediationNodeRow
	if bundle.Remediation != nil {
		for _, nr := range bundle.Remediation.NodeResults {
			if !nr.Remediated {
				continue
			}
			codes := make([]string, 0, len(nr.Actions))
			for _, a := range nr.Actions {
				codes = append(codes, a.ActionCode)
			}
			remRows = append(remRows, htmlRemediationNodeRow{
				NodeID:         nr.NodeID,
				Zone:           nr.Zone,
				ScenarioID:     nr.InitialScenarioID,
				BeforeDecision: nr.BeforeDecision,
				AfterDecision:  nr.AfterDecision,
				BeforeScore:    nr.BeforeScore,
				AfterScore:     nr.AfterScore,
				ActionsSummary: strings.Join(codes, " -> "),
			})
		}
	}

	ledgerStatus := "UNVERIFIED"
	ledgerClass := "badge-warn"
	if bundle.Ledger != nil {
		if bundle.Ledger.Valid {
			ledgerStatus = "VERIFIED"
			ledgerClass = "badge-ok"
		} else {
			ledgerStatus = "FAILED"
			ledgerClass = "badge-danger"
		}
	}

	data := htmlTemplateData{
		Author:           authorOrDefault(bundle.Author),
		Platform:         client.PlatformName,
		ControlPlane:     client.ControlPlaneName,
		Version:          client.Version,
		PolicyProfile:    policyOrDefault(bundle.PolicyProfile),
		RunID:            bundle.Fleet.FleetRunID,
		Seed:             bundle.Seed,
		GeneratedAt:      bundle.GeneratedAt,
		GoldenSha256:     bundle.Fleet.GoldenCompositeSha256Hex,
		GoldenSha384:     bundle.Fleet.GoldenCompositeSha384Hex,
		Summary:          bundle.Summary,
		Zones:            bundle.Fleet.Zones,
		Nodes:            nodes,
		RefReport:        pickReferenceNodeReport(bundle),
		HexDiffs:         hexRows,
		Findings:         findings,
		Remediation:      bundle.Remediation,
		RemediationNodes: remRows,
		Stress:           bundle.Stress,
		Ledger:           bundle.Ledger,
		LedgerStatus:     ledgerStatus,
		LedgerClass:      ledgerClass,
		AvgScoreDisplay:  fmt.Sprintf("%.2f", bundle.Summary.FleetAssuranceAvg),
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("execute HTML dossier template: %w", err)
	}
	return buf.String(), nil
}

func authorOrDefault(author string) string {
	if strings.TrimSpace(author) == "" {
		return client.AuthorAttribution
	}
	return author
}

func policyOrDefault(policy string) string {
	if strings.TrimSpace(policy) == "" {
		return client.DefaultPolicyProfile
	}
	return policy
}

func passFail(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}

func truncate(s string, max int) string {
	if max <= 3 || len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func shortHash(h string, max int) string {
	if len(h) <= max || max <= 6 {
		return h
	}
	return h[:max-3] + "..."
}

func mdEscape(s string) string {
	replacer := strings.NewReplacer("|", `\|`, "\n", " ", "\r", "")
	return replacer.Replace(s)
}

const standaloneDarkOpsHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Platform}} v{{.Version}} // Silicon-to-Cloud Hardware Assurance Dossier</title>
<style>
:root {
  --bg: #050810;
  --panel: #0C1322;
  --panel-alt: #111A2E;
  --border: #1E293B;
  --text: #E2E8F0;
  --muted: #94A3B8;
  --ok: #10B981;
  --cyan: #22D3EE;
  --danger: #F43F5E;
  --warn: #F59E0B;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 28px;
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  line-height: 1.5;
}
.container { max-width: 1320px; margin: 0 auto; }
.header {
  background: linear-gradient(135deg, #0C1322 0%, #091828 100%);
  border: 1px solid var(--border);
  border-left: 4px solid var(--cyan);
  border-radius: 10px;
  padding: 22px 26px;
  margin-bottom: 20px;
}
.header h1 { margin: 0 0 6px 0; font-size: 1.45rem; letter-spacing: 0.06em; color: #F8FAFC; }
.meta { color: var(--muted); font-size: 0.88rem; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.author-pill {
  display: inline-block; margin-top: 10px; padding: 4px 10px; border-radius: 999px;
  background: rgba(34, 211, 238, 0.12); border: 1px solid rgba(34, 211, 238, 0.35);
  color: var(--cyan); font-size: 0.8rem; font-weight: 600; letter-spacing: 0.04em;
}
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 22px; }
.kpi { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; }
.kpi-label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
.kpi-value { font-size: 1.4rem; font-weight: 700; margin-top: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.kpi-ok { color: var(--ok); }
.kpi-danger { color: var(--danger); }
.kpi-cyan { color: var(--cyan); }
.kpi-warn { color: var(--warn); }
section { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 18px 22px; margin-bottom: 20px; }
section h2 { margin: 0 0 14px 0; font-size: 1.0rem; letter-spacing: 0.06em; text-transform: uppercase; color: var(--cyan); border-bottom: 1px solid var(--border); padding-bottom: 8px; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
th, td { text-align: left; padding: 8px 9px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; background: var(--panel-alt); }
tbody tr:hover { background: rgba(34, 211, 238, 0.04); }
code, .mono, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; word-break: break-all; }
pre { background: var(--panel-alt); padding: 10px 12px; border-radius: 6px; border: 1px solid var(--border); overflow-x: auto; white-space: pre; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; letter-spacing: 0.04em; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.badge-ok { background: rgba(16, 185, 129, 0.16); color: var(--ok); border: 1px solid rgba(16, 185, 129, 0.4); }
.badge-danger { background: rgba(244, 63, 94, 0.16); color: var(--danger); border: 1px solid rgba(244, 63, 94, 0.4); }
.badge-warn { background: rgba(245, 158, 11, 0.16); color: var(--warn); border: 1px solid rgba(245, 158, 11, 0.4); }
.badge-cyan { background: rgba(34, 211, 238, 0.16); color: var(--cyan); border: 1px solid rgba(34, 211, 238, 0.4); }
.badge-info { background: rgba(148, 163, 184, 0.16); color: var(--muted); border: 1px solid rgba(148, 163, 184, 0.35); }
.seal-grid { display: grid; grid-template-columns: 220px 1fr; gap: 8px 16px; font-size: 0.85rem; }
.seal-key { color: var(--muted); font-weight: 600; }
footer { text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 18px; }
</style>
</head>
<body>
<div class="container">
  <header class="header">
    <h1>{{.Platform}} v{{.Version}} // SILICON-TO-CLOUD HARDWARE ASSURANCE &amp; FLEET DOSSIER</h1>
    <div class="meta">Run ID: {{.RunID}} &middot; Policy: {{.PolicyProfile}} &middot; Seed: {{.Seed}} &middot; Generated: {{.GeneratedAt}} &middot; Relying Party: {{.ControlPlane}} v{{.Version}}</div>
    <div class="author-pill">AUTHOR: {{.Author}}</div>
  </header>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Fleet Admitted</div><div class="kpi-value kpi-ok">{{.Summary.AdmittedCount}} / {{.Summary.TotalNodes}}</div></div>
    <div class="kpi"><div class="kpi-label">Fleet Quarantined</div><div class="kpi-value kpi-danger">{{.Summary.QuarantinedCount}} / {{.Summary.TotalNodes}}</div></div>
    <div class="kpi"><div class="kpi-label">Avg Assurance</div><div class="kpi-value kpi-cyan">{{.AvgScoreDisplay}}</div></div>
    <div class="kpi"><div class="kpi-label">DICE Verified</div><div class="kpi-value kpi-ok">{{.Summary.DiceVerifiedCount}} / {{.Summary.TotalNodes}}</div></div>
    <div class="kpi"><div class="kpi-label">PQ-EK Sessions</div><div class="kpi-value kpi-cyan">{{.Summary.PqSessionsProvisioned}} / {{.Summary.TotalNodes}}</div></div>
    <div class="kpi"><div class="kpi-label">CVM / DMAR Clean</div><div class="kpi-value kpi-ok">{{.Summary.CvmVerifiedCount}} / {{.Summary.AcpiPcieCleanCount}}</div></div>
    <div class="kpi"><div class="kpi-label">Transparency Seal</div><div class="kpi-value"><span class="badge {{.LedgerClass}}">{{.LedgerStatus}}</span></div></div>
  </div>

  {{if .Remediation}}
  <section>
    <h2>0. Closed-Loop Autonomous Firmware Remediation Delta</h2>
    <div class="seal-grid">
      <div class="seal-key">Before Remediation</div><div class="mono">{{.Remediation.BeforeAdmitted}}/{{.Remediation.FleetSize}} ADMITTED &middot; {{.Remediation.BeforeQuarantined}}/{{.Remediation.FleetSize}} QUARANTINED &middot; Avg Score {{.Remediation.BeforeAvgScore}}</div>
      <div class="seal-key">After Remediation</div><div><span class="badge badge-ok">{{.Remediation.AfterAdmitted}}/{{.Remediation.FleetSize}} ADMITTED</span> &middot; <span class="badge badge-ok">{{.Remediation.AfterQuarantined}}/{{.Remediation.FleetSize}} QUARANTINED</span> &middot; Avg Score {{.Remediation.AfterAvgScore}}</div>
      <div class="seal-key">PQ ML-KEM-1024+X25519</div><div class="mono">{{.Remediation.PqSessionsReprovisioned}}/{{.Remediation.FleetSize}} quantum-safe sessions re-provisioned &middot; DICE={{.Remediation.AllDiceVerified}} &middot; PolicyPCR+NV={{.Remediation.AllNvPolicyUnsealed}}</div>
    </div>
    {{if .RemediationNodes}}
    <div class="table-wrap">
      <table>
        <thead><tr><th>Node</th><th>Zone</th><th>Initial Scenario</th><th>Before</th><th>After</th><th>Score</th><th>Verified Actions</th></tr></thead>
        <tbody>
          {{range .RemediationNodes}}
          <tr>
            <td class="mono">{{.NodeID}}</td><td class="mono">{{.Zone}}</td><td class="mono">{{.ScenarioID}}</td>
            <td><span class="badge badge-danger">{{.BeforeDecision}}</span></td>
            <td><span class="badge badge-ok">{{.AfterDecision}}</span></td>
            <td class="mono">{{.BeforeScore}} &rarr; {{.AfterScore}}</td>
            <td class="mono">{{.ActionsSummary}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
    {{end}}
  </section>
  {{end}}

  {{if .Zones}}
  <section>
    <h2>1. Multi-Zone Enclave Assurance Rollups</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Zone</th><th>Nodes</th><th>Admitted</th><th>Quarantined</th><th>Avg Score</th></tr></thead>
        <tbody>
          {{range .Zones}}
          <tr>
            <td class="mono">{{.Zone}}</td><td class="mono">{{.Total}}</td>
            <td class="mono">{{.Admitted}}</td><td class="mono">{{.Quarantined}}</td><td class="mono">{{.AvgScore}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
  </section>
  {{end}}

  <section>
    <h2>2. Classified Bare-Metal Fleet Attestation Matrix ({{.Summary.TotalNodes}} Nodes)</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Node</th><th>Zone</th><th>Scenario</th><th>Decision</th><th>Score</th>
            <th>Quote</th><th>EventLog</th><th>NV</th><th>DICE</th><th>PQ-EK</th><th>CVM</th><th>DMAR</th><th>Isolation</th><th>Findings</th>
          </tr>
        </thead>
        <tbody>
          {{range .Nodes}}
          <tr>
            <td class="mono">{{.NodeID}}</td><td class="mono">{{.Zone}}</td><td class="mono">{{.ScenarioID}}</td>
            <td><span class="badge {{.DecisionClass}}">{{.Decision}}</span></td>
            <td class="mono">{{.AssuranceScore}}/100</td>
            <td class="mono">{{.QuoteStatus}}</td><td class="mono">{{.EventLogStatus}}</td>
            <td class="mono">{{.NvStatus}}</td><td class="mono">{{.DiceStatus}}</td>
            <td class="mono">{{.PqEkStatus}}</td><td class="mono">{{.CvmStatus}}</td>
            <td class="mono">{{.DmarStatus}}</td><td class="mono">{{.IsolationStatus}}</td>
            <td class="mono">{{.FindingsCount}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
  </section>

  {{if .RefReport}}
  <section>
    <h2>3. Silicon-to-Cloud Subsystems (Zero-Trust Policy, DICE, PQ-EK, NV, DMAR/BootGuard, CVM &amp; Signed SBOM)</h2>
    <div class="seal-grid">
      <div class="seal-key">Zero-Trust Policy</div><div class="mono">{{.RefReport.PolicyEvaluation.Profile}} &middot; {{.RefReport.PolicyEvaluation.RulesPassed}}/{{.RefReport.PolicyEvaluation.RulesTotal}} rules passed (min_score={{.RefReport.PolicyEvaluation.MinScore}})</div>
      <div class="seal-key">TCG DICE Chain</div><div class="mono">{{.RefReport.DiceReport.Status}} &middot; {{.RefReport.DiceReport.LayersVerified}} layers &middot; DeviceID {{.RefReport.DiceReport.DeviceIDPubHex}}</div>
      <div class="seal-key">PQ Hybrid EK/AIK</div><div class="mono">{{.RefReport.PqEkActivation.Status}} &middot; {{.RefReport.PqEkActivation.Algorithm}} (ML-KEM {{.RefReport.PqEkActivation.MlKemEkBytes}}B / X25519 {{.RefReport.PqEkActivation.X25519PubBytes}}B)</div>
      <div class="seal-key">Monotonic NV Policy</div><div class="mono">{{.RefReport.NvPolicy.Status}} &middot; boot_epoch={{.RefReport.NvPolicy.BootEpoch}} min_svn={{.RefReport.NvPolicy.MinSvnCounter}} policy_epoch={{.RefReport.NvPolicy.PolicyEpoch}}</div>
      <div class="seal-key">ACPI DMAR / BootGuard</div><div class="mono">DMAR {{.RefReport.AcpiPcieReport.DmarActiveCount}}/{{.RefReport.AcpiPcieReport.DmarUnitsChecked}} active &middot; PCIe {{.RefReport.AcpiPcieReport.PcieDevicesChecked}} devices &middot; BootGuard Profile-{{.RefReport.AcpiPcieReport.BootGuardProfileCode}} (Locked={{.RefReport.AcpiPcieReport.BootGuardLocked}})</div>
      <div class="seal-key">Confidential VM</div><div class="mono">{{.RefReport.CvmReport.Architecture}} &middot; VCEK={{.RefReport.CvmReport.SignatureValid}} DebugDisabled={{.RefReport.CvmReport.DebugDisabled}} TCB(BL={{.RefReport.CvmReport.TcbBootloaderSvn}},TEE={{.RefReport.CvmReport.TcbTeeSvn}},uCode={{.RefReport.CvmReport.TcbMicrocodeSvn}})</div>
      <div class="seal-key">Signed Firmware SBOM</div><div class="mono">{{.RefReport.SbomSummary.Schema}} &middot; {{.RefReport.SbomSummary.VerifiedComponents}}/{{.RefReport.SbomSummary.ComponentCount}} verified &middot; Ed25519Sig={{.RefReport.SbomSummary.SignatureVerified}}</div>
    </div>
  </section>
  {{end}}

  {{if .HexDiffs}}
  <section>
    <h2>4. Forensic Byte-Level Hex-Dump Diffs</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Node</th><th>Module</th><th>Offset</th><th>Bytes</th><th>Bits</th><th>Golden</th><th>Observed</th><th>XOR Delta</th></tr></thead>
        <tbody>
          {{range .HexDiffs}}
          <tr>
            <td class="mono">{{.NodeID}}</td><td class="mono">{{.ModuleName}}</td><td class="mono">{{.OffsetHex}}</td>
            <td class="mono">{{.ChangedBytes}}</td><td class="mono">{{.ChangedBits}}</td>
            <td class="mono">{{.GoldenHex}}</td><td class="mono">{{.ObservedHex}}</td><td class="mono">{{.XorDeltaHex}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
  </section>
  {{end}}

  <section>
    <h2>5. Hardware &amp; Firmware Forensic Findings Register</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Node</th><th>Severity</th><th>Category</th><th>Code</th><th>Subject</th><th>Impact</th><th>Detail</th></tr></thead>
        <tbody>
          {{if .Findings}}
          {{range .Findings}}
          <tr>
            <td class="mono">{{.NodeID}}</td>
            <td><span class="badge {{.SeverityClass}}">{{.Severity}}</span></td>
            <td class="mono">{{.Category}}</td><td class="mono">{{.Code}}</td>
            <td class="mono">{{.Subject}}</td><td class="mono">-{{.ScoreDeduction}}</td><td>{{.Message}}</td>
          </tr>
          {{end}}
          {{else}}
          <tr><td colspan="7">Zero forensic findings detected across the attested fleet.</td></tr>
          {{end}}
        </tbody>
      </table>
    </div>
  </section>

  {{if .Stress}}
  <section>
    <h2>6. Concurrent crypto/rand Anti-Replay Challenge Stress Telemetry</h2>
    <div class="seal-grid">
      <div class="seal-key">Concurrency</div><div class="mono">{{.Stress.Workers}} workers &times; {{.Stress.ChallengesPerWorker}} challenges = {{.Stress.TotalChallenges}} total ({{.Stress.AttackVectorsCovered}} attack vectors)</div>
      <div class="seal-key">Scenario Split</div><div class="mono">{{.Stress.HealthyChallenges}} healthy &middot; {{.Stress.TamperedChallenges}} tampered &middot; {{.Stress.ReplayChallenges}} stale-nonce replay</div>
      <div class="seal-key">Throughput</div><div class="mono">{{.Stress.AttestationsPerSec}} attestations/sec ({{.Stress.DurationMs}} ms total)</div>
      <div class="seal-key">Latency</div><div class="mono">p50={{.Stress.LatencyP50Ms}} ms &middot; p95={{.Stress.LatencyP95Ms}} ms &middot; p99={{.Stress.LatencyP99Ms}} ms &middot; max={{.Stress.MaxLatencyMs}} ms</div>
      <div class="seal-key">Unique 32B Nonces</div><div class="mono">{{.Stress.UniqueNoncesVerified}} / {{.Stress.TotalChallenges}} verified</div>
      <div class="seal-key">False Admissions</div><div class="mono">{{.Stress.FalseAdmissions}} (Zero-False-Admission Gate: {{if .Stress.ZeroFalseAdmissionPassed}}PASS{{else}}FAIL{{end}})</div>
    </div>
  </section>
  {{end}}

  <section>
    <h2>7. RFC 6962 BLAKE3 + Ed25519 Transparency Ledger Seal</h2>
    <div class="seal-grid">
      <div class="seal-key">Golden PCR SHA-256</div><div class="mono">{{.GoldenSha256}}</div>
      <div class="seal-key">Golden PCR SHA-384</div><div class="mono">{{.GoldenSha384}}</div>
      {{if .Ledger}}
      <div class="seal-key">Verification Status</div><div><span class="badge {{.LedgerClass}}">{{.LedgerStatus}}</span> (Tree Size: {{.Ledger.TreeSize}}, Checkpoints: {{.Ledger.SthCheckpointsVerified}})</div>
      <div class="seal-key">BLAKE3 Merkle Root</div><div class="mono">{{.Ledger.RootHash}}</div>
      <div class="seal-key">Ed25519 Signer Key</div><div class="mono">{{.Ledger.SignerPublicKeyHex}}</div>
      <div class="seal-key">Ed25519 STH Signature</div><div class="mono">{{.Ledger.SignatureHex}}</div>
      {{end}}
    </div>
  </section>

  <footer>Generated by {{.Platform}} v{{.Version}} ({{.ControlPlane}}) &middot; {{.Author}} &middot; Standalone Air-Gapped Compliance Artifact</footer>
</div>
</body>
</html>
`
