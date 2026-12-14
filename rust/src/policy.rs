//! Declarative Zero-Trust Hardware Admission Policy Engine supporting three built-in
//! assurance profiles (`CLASSIFIED_TOP_SECRET`, `CONFIDENTIAL_CLOUD`, `STANDARD_ENTERPRISE`)
//! with rule-by-rule cryptographic trace evaluation.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{CoreResult, VeribootError};
use crate::model::AdmissionDecision;

/// Built-in Zero-Trust Hardware Admission Policy profiles enforced across silicon-to-cloud gates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ZeroTrustPolicyProfile {
    /// Strictest profile: requires all 13 silicon, PQ-EK, DICE, NV, Boot Guard, CVM & SBOM gates.
    #[default]
    ClassifiedTopSecret,
    /// Cloud confidential-compute profile: requires TPM, PQ-EK, DICE, IOMMU, DMAR, CVM & SBOM.
    ConfidentialCloud,
    /// Enterprise baseline: requires TPM Quote, EventLog, NV anti-rollback, Secure Boot, SPI, SBOM.
    StandardEnterprise,
}

impl ZeroTrustPolicyProfile {
    /// All three built-in Zero-Trust policy profiles in strictest-first order.
    pub const ALL: [Self; 3] = [
        Self::ClassifiedTopSecret,
        Self::ConfidentialCloud,
        Self::StandardEnterprise,
    ];

    /// Returns the canonical `SCREAMING_SNAKE_CASE` policy identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClassifiedTopSecret => "CLASSIFIED_TOP_SECRET",
            Self::ConfidentialCloud => "CONFIDENTIAL_CLOUD",
            Self::StandardEnterprise => "STANDARD_ENTERPRISE",
        }
    }

    /// Returns the human-readable policy display name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::ClassifiedTopSecret => "Classified Top Secret (Full Silicon-to-Cloud)",
            Self::ConfidentialCloud => "Confidential Cloud (TEE / SEV-SNP & PQ-EK)",
            Self::StandardEnterprise => "Standard Enterprise (Measured & Secure Boot)",
        }
    }

    /// Returns the concise assurance description for this policy profile.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::ClassifiedTopSecret => {
                "Enforces every silicon-to-cloud gate: TPM 2.0 Quote, Event Log replay, PQ \
                 ML-KEM-1024+X25519 EK/AIK activation, TCG DICE CDI chain, monotonic NV \
                 anti-rollback, compound PolicyPCR+PolicyNV unseal, Secure Boot, SMM/IOMMU/EPT, \
                 ACPI DMAR/PCIe ACS, Boot Guard Profile-5, CVM SEV-SNP/TDX, and signed SBOM \
                 with mandatory 100/100 assurance score."
            }
            Self::ConfidentialCloud => {
                "Enforces confidential cloud tenant attestation: TPM 2.0 Quote, Event Log replay, \
                 PQ ML-KEM-1024+X25519 EK/AIK activation, TCG DICE chain, Secure Boot, SMM/IOMMU \
                 isolation, ACPI DMAR/PCIe ACS, CVM SEV-SNP/TDX enclave integrity, and signed \
                 SBOM with minimum 90/100 assurance score."
            }
            Self::StandardEnterprise => {
                "Enforces enterprise bare-metal integrity: TPM 2.0 Quote, Event Log replay, \
                 monotonic NV anti-rollback, UEFI Secure Boot, Golden SPI-flash integrity, and \
                 signed firmware SBOM with minimum 80/100 assurance score."
            }
        }
    }

    /// Returns the minimum required Hardware Assurance Score (`0..=100`).
    #[must_use]
    pub const fn min_score(self) -> u8 {
        match self {
            Self::ClassifiedTopSecret => 100,
            Self::ConfidentialCloud => 90,
            Self::StandardEnterprise => 80,
        }
    }

    /// Returns `true` if `rule_id` is mandatory for admission under this profile.
    #[must_use]
    pub fn requires_rule(self, rule_id: &str) -> bool {
        match self {
            Self::ClassifiedTopSecret => true,
            Self::ConfidentialCloud => matches!(
                rule_id,
                "TPM_QUOTE_VERIFIED"
                    | "EVENT_LOG_REPLAY_MATCHED"
                    | "PQ_EK_CREDENTIAL_ACTIVATED"
                    | "DICE_IDENTITY_VERIFIED"
                    | "SECURE_BOOT_VERIFIED"
                    | "ISOLATION_SMM_EPT_IOMMU"
                    | "ACPI_DMAR_PCIE_ACS_CLEAN"
                    | "CVM_ENCLAVE_ATTESTED"
                    | "SIGNED_SBOM_VERIFIED"
                    | "MIN_ASSURANCE_SCORE"
            ),
            Self::StandardEnterprise => matches!(
                rule_id,
                "TPM_QUOTE_VERIFIED"
                    | "EVENT_LOG_REPLAY_MATCHED"
                    | "NV_ANTI_ROLLBACK_VERIFIED"
                    | "SECURE_BOOT_VERIFIED"
                    | "GOLDEN_SPI_INTEGRITY"
                    | "SIGNED_SBOM_VERIFIED"
                    | "MIN_ASSURANCE_SCORE"
            ),
        }
    }

    /// Returns the ordered list of rule IDs enforced by this profile.
    #[must_use]
    pub fn required_rules(self) -> Vec<String> {
        const ALL_RULES: [&str; 14] = [
            "TPM_QUOTE_VERIFIED",
            "EVENT_LOG_REPLAY_MATCHED",
            "PQ_EK_CREDENTIAL_ACTIVATED",
            "DICE_IDENTITY_VERIFIED",
            "NV_ANTI_ROLLBACK_VERIFIED",
            "POLICY_PCR_NV_UNSEALED",
            "SECURE_BOOT_VERIFIED",
            "GOLDEN_SPI_INTEGRITY",
            "ISOLATION_SMM_EPT_IOMMU",
            "ACPI_DMAR_PCIE_ACS_CLEAN",
            "BOOT_GUARD_PROFILE_5",
            "CVM_ENCLAVE_ATTESTED",
            "SIGNED_SBOM_VERIFIED",
            "MIN_ASSURANCE_SCORE",
        ];
        ALL_RULES
            .iter()
            .filter(|id| self.requires_rule(id))
            .map(|id| (*id).to_owned())
            .collect()
    }
}

impl fmt::Display for ZeroTrustPolicyProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parses a policy profile name (case-insensitive, supporting `-` or `_` separators).
///
/// # Errors
///
/// Returns [`VeribootError::UnknownPolicyProfile`] if `raw` does not match a known profile.
pub fn parse_policy_profile(raw: &str) -> CoreResult<ZeroTrustPolicyProfile> {
    let normalized = raw.trim().to_ascii_uppercase().replace('-', "_");
    match normalized.as_str() {
        "CLASSIFIED_TOP_SECRET" => Ok(ZeroTrustPolicyProfile::ClassifiedTopSecret),
        "CONFIDENTIAL_CLOUD" => Ok(ZeroTrustPolicyProfile::ConfidentialCloud),
        "STANDARD_ENTERPRISE" => Ok(ZeroTrustPolicyProfile::StandardEnterprise),
        _ => Err(VeribootError::UnknownPolicyProfile(raw.to_owned())),
    }
}

/// Public metadata describing one built-in Zero-Trust policy profile (`GET /api/v1/policies`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyProfileDescriptor {
    /// Canonical `SCREAMING_SNAKE_CASE` policy identifier.
    pub id: ZeroTrustPolicyProfile,
    /// Human-readable policy name.
    pub name: String,
    /// Assurance scope summary.
    pub description: String,
    /// Minimum required Hardware Assurance Score (`0..=100`).
    pub min_score: u8,
    /// Ordered rule IDs mandatory under this profile.
    pub required_rules: Vec<String>,
}

/// Response returned by `GET /api/v1/policies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoliciesListResponse {
    /// Ordered list of all three built-in Zero-Trust policy profiles.
    pub profiles: Vec<PolicyProfileDescriptor>,
}

/// Returns descriptors for all three built-in Zero-Trust admission policy profiles.
#[must_use]
pub fn list_policy_profiles() -> PoliciesListResponse {
    let profiles = ZeroTrustPolicyProfile::ALL
        .iter()
        .map(|&id| PolicyProfileDescriptor {
            id,
            name: id.display_name().to_owned(),
            description: id.description().to_owned(),
            min_score: id.min_score(),
            required_rules: id.required_rules(),
        })
        .collect();
    PoliciesListResponse { profiles }
}

/// Evaluation outcome of a single declarative Zero-Trust policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRuleResult {
    /// Stable `SCREAMING_SNAKE_CASE` rule identifier (e.g. `"PQ_EK_CREDENTIAL_ACTIVATED"`).
    pub rule_id: String,
    /// Human-readable control label.
    pub label: String,
    /// Whether this gate satisfied its cryptographic or isolation invariant.
    pub passed: bool,
    /// Whether this rule is mandatory under the active [`ZeroTrustPolicyProfile`].
    pub required: bool,
    /// Forensic severity (`"CRITICAL"`, `"HIGH"`, `"MEDIUM"`, or `"INFO"`).
    pub severity: String,
    /// Concise trace explanation of the observed state.
    pub detail: String,
}

/// Complete rule-by-rule evaluation of a host against a [`ZeroTrustPolicyProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    /// Evaluated Zero-Trust policy profile.
    pub profile: ZeroTrustPolicyProfile,
    /// `true` iff every required rule passed and `observed_score >= min_score`.
    pub passed: bool,
    /// Resulting admission decision (`ADMITTED` iff `passed`, else `QUARANTINED`).
    pub decision: AdmissionDecision,
    /// Minimum Hardware Assurance Score required by `profile`.
    pub min_score: u8,
    /// Observed overall Hardware Assurance Score (`0..=100`).
    pub observed_score: u8,
    /// Total number of rules evaluated.
    pub rules_total: usize,
    /// Number of rules that passed.
    pub rules_passed: usize,
    /// Number of required rules that failed.
    pub rules_failed: usize,
    /// Ordered IDs of required rules that failed (empty iff `passed`).
    pub failed_rule_ids: Vec<String>,
    /// Complete ordered rule-by-rule evaluation trace.
    pub rules: Vec<PolicyRuleResult>,
}

/// Evidence snapshot supplied to [`evaluate_policy`] from all silicon-to-cloud verifiers.
#[derive(Debug, Clone)]
pub struct PolicyEvidence {
    /// Whether strict Ed25519 TPM 2.0 quote and fresh nonce verification succeeded.
    pub tpm_quote_verified: bool,
    /// Diagnostic detail for TPM 2.0 quote verification.
    pub tpm_quote_detail: String,
    /// Whether binary `TCG_PCR_EVENT2` replay matched the signed quote.
    pub event_log_matched: bool,
    /// Diagnostic detail for Event Log replay.
    pub event_log_detail: String,
    /// Whether Post-Quantum `ML-KEM-1024 + X25519` `ActivateCredential` succeeded.
    pub pq_ek_activated: bool,
    /// Diagnostic detail for PQ EK/AIK activation.
    pub pq_ek_detail: String,
    /// Whether TCG DICE `UDS -> CDI_0..2 -> AliasKey` chain verified with zero drift.
    pub dice_verified: bool,
    /// Diagnostic detail for DICE chain verification.
    pub dice_detail: String,
    /// Whether observed hardware monotonic NV epoch satisfied `observed >= expected`.
    pub nv_anti_rollback_ok: bool,
    /// Diagnostic detail for NV monotonic anti-rollback.
    pub nv_anti_rollback_detail: String,
    /// Whether compound `TPM2_PolicyPCR + TPM2_PolicyNV` unsealed the mission key.
    pub policy_pcr_nv_unsealed: bool,
    /// Diagnostic detail for compound PolicyPCR+PolicyNV unsealing.
    pub policy_pcr_nv_detail: String,
    /// Whether UEFI Secure Boot `PK -> KEK -> db / dbx` and `min_svn` passed.
    pub secure_boot_passed: bool,
    /// Diagnostic detail for UEFI Secure Boot.
    pub secure_boot_detail: String,
    /// Whether SPI-flash image matched Golden Manifest with clean flash padding entropy.
    pub golden_spi_clean: bool,
    /// Diagnostic detail for Golden SPI integrity & flash entropy.
    pub golden_spi_detail: String,
    /// Whether Stage-2 EPT / IOMMU DMA / `W^X` / SMM locks passed with zero violations.
    pub isolation_passed: bool,
    /// Diagnostic detail for memory-domain isolation.
    pub isolation_detail: String,
    /// Whether ACPI DMAR, Interrupt Remapping, PCIe ACS, hotplug, and Option-ROMs passed.
    pub acpi_pcie_clean: bool,
    /// Diagnostic detail for ACPI DMAR / PCIe ACS audit.
    pub acpi_pcie_detail: String,
    /// Whether Hardware Boot Guard Profile-5 and OTP fuses are locked.
    pub boot_guard_profile5: bool,
    /// Diagnostic detail for Hardware Boot Guard policy.
    pub boot_guard_detail: String,
    /// Whether Confidential VM (`SEV-SNP` / `Intel TDX`) VCEK/TCB/debug/measurement passed.
    pub cvm_verified: bool,
    /// Diagnostic detail for CVM attestation.
    pub cvm_detail: String,
    /// Whether canonical `veriboot-sbom-v2` Ed25519 signature verified cleanly.
    pub sbom_signed_verified: bool,
    /// Diagnostic detail for signed SBOM verification.
    pub sbom_detail: String,
    /// Overall Hardware Assurance Score (`0..=100`).
    pub observed_score: u8,
}

/// Evaluates `evidence` against `profile`, emitting a deterministic rule-by-rule trace.
#[must_use]
pub fn evaluate_policy(
    profile: ZeroTrustPolicyProfile,
    evidence: &PolicyEvidence,
) -> PolicyEvaluation {
    let min_score = profile.min_score();
    let score_ok = evidence.observed_score >= min_score;
    let score_detail = format!(
        "Hardware Assurance Score {}/100 (minimum required: {min_score}/100)",
        evidence.observed_score
    );

    let specs: [(&str, &str, bool, &str, &str); 14] = [
        (
            "TPM_QUOTE_VERIFIED",
            "TPM 2.0 Hardware-Signed Quote & Fresh Nonce",
            evidence.tpm_quote_verified,
            "CRITICAL",
            &evidence.tpm_quote_detail,
        ),
        (
            "EVENT_LOG_REPLAY_MATCHED",
            "TCG Binary Event Log Replay Consistency",
            evidence.event_log_matched,
            "CRITICAL",
            &evidence.event_log_detail,
        ),
        (
            "PQ_EK_CREDENTIAL_ACTIVATED",
            "Post-Quantum ML-KEM-1024 + X25519 EK/AIK Activation",
            evidence.pq_ek_activated,
            "CRITICAL",
            &evidence.pq_ek_detail,
        ),
        (
            "DICE_IDENTITY_VERIFIED",
            "TCG DICE Layered Hardware Identity (CDI_0..CDI_2)",
            evidence.dice_verified,
            "CRITICAL",
            &evidence.dice_detail,
        ),
        (
            "NV_ANTI_ROLLBACK_VERIFIED",
            "Persistent Monotonic NV-Index Anti-Rollback Epoch",
            evidence.nv_anti_rollback_ok,
            "CRITICAL",
            &evidence.nv_anti_rollback_detail,
        ),
        (
            "POLICY_PCR_NV_UNSEALED",
            "Compound TPM2_PolicyPCR + PolicyNV Key Unseal",
            evidence.policy_pcr_nv_unsealed,
            "CRITICAL",
            &evidence.policy_pcr_nv_detail,
        ),
        (
            "SECURE_BOOT_VERIFIED",
            "UEFI Secure Boot PK->KEK->db/dbx & Anti-Rollback SVN",
            evidence.secure_boot_passed,
            "CRITICAL",
            &evidence.secure_boot_detail,
        ),
        (
            "GOLDEN_SPI_INTEGRITY",
            "Golden SPI-Flash Manifest & Padding Entropy",
            evidence.golden_spi_clean,
            "HIGH",
            &evidence.golden_spi_detail,
        ),
        (
            "ISOLATION_SMM_EPT_IOMMU",
            "SMM Lock-Bits & Stage-2 EPT / IOMMU Isolation",
            evidence.isolation_passed,
            "CRITICAL",
            &evidence.isolation_detail,
        ),
        (
            "ACPI_DMAR_PCIE_ACS_CLEAN",
            "ACPI DMAR Remapping, PCIe ACS & Option-ROM Trust",
            evidence.acpi_pcie_clean,
            "CRITICAL",
            &evidence.acpi_pcie_detail,
        ),
        (
            "BOOT_GUARD_PROFILE_5",
            "Hardware Boot Guard Profile-5 & OTP Fuse Lock",
            evidence.boot_guard_profile5,
            "CRITICAL",
            &evidence.boot_guard_detail,
        ),
        (
            "CVM_ENCLAVE_ATTESTED",
            "Confidential VM (SEV-SNP / Intel TDX) VCEK & TCB",
            evidence.cvm_verified,
            "CRITICAL",
            &evidence.cvm_detail,
        ),
        (
            "SIGNED_SBOM_VERIFIED",
            "Signed Canonical Firmware SBOM (veriboot-sbom-v2)",
            evidence.sbom_signed_verified,
            "HIGH",
            &evidence.sbom_detail,
        ),
        (
            "MIN_ASSURANCE_SCORE",
            "Minimum Hardware Assurance Score Gate",
            score_ok,
            "HIGH",
            &score_detail,
        ),
    ];

    let mut rules = Vec::with_capacity(specs.len());
    let mut rules_passed = 0usize;
    let mut failed_rule_ids = Vec::new();

    for (rule_id, label, passed, severity, detail) in specs {
        let required = profile.requires_rule(rule_id);
        if passed {
            rules_passed += 1;
        } else if required {
            failed_rule_ids.push(rule_id.to_owned());
        }
        rules.push(PolicyRuleResult {
            rule_id: rule_id.to_owned(),
            label: label.to_owned(),
            passed,
            required,
            severity: severity.to_owned(),
            detail: detail.to_owned(),
        });
    }

    let rules_failed = failed_rule_ids.len();
    let passed = rules_failed == 0;
    let decision = if passed {
        AdmissionDecision::Admitted
    } else {
        AdmissionDecision::Quarantined
    };

    PolicyEvaluation {
        profile,
        passed,
        decision,
        min_score,
        observed_score: evidence.observed_score,
        rules_total: rules.len(),
        rules_passed,
        rules_failed,
        failed_rule_ids,
        rules,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_evidence() -> PolicyEvidence {
        PolicyEvidence {
            tpm_quote_verified: true,
            tpm_quote_detail: "ok".to_owned(),
            event_log_matched: true,
            event_log_detail: "ok".to_owned(),
            pq_ek_activated: true,
            pq_ek_detail: "ok".to_owned(),
            dice_verified: true,
            dice_detail: "ok".to_owned(),
            nv_anti_rollback_ok: true,
            nv_anti_rollback_detail: "ok".to_owned(),
            policy_pcr_nv_unsealed: true,
            policy_pcr_nv_detail: "ok".to_owned(),
            secure_boot_passed: true,
            secure_boot_detail: "ok".to_owned(),
            golden_spi_clean: true,
            golden_spi_detail: "ok".to_owned(),
            isolation_passed: true,
            isolation_detail: "ok".to_owned(),
            acpi_pcie_clean: true,
            acpi_pcie_detail: "ok".to_owned(),
            boot_guard_profile5: true,
            boot_guard_detail: "ok".to_owned(),
            cvm_verified: true,
            cvm_detail: "ok".to_owned(),
            sbom_signed_verified: true,
            sbom_detail: "ok".to_owned(),
            observed_score: 100,
        }
    }

    #[test]
    fn parse_policy_profile_handles_case_and_separators() -> CoreResult<()> {
        assert_eq!(
            parse_policy_profile("classified-top-secret")?,
            ZeroTrustPolicyProfile::ClassifiedTopSecret
        );
        assert_eq!(
            parse_policy_profile("confidential_cloud")?,
            ZeroTrustPolicyProfile::ConfidentialCloud
        );
        assert_eq!(
            parse_policy_profile("Standard-Enterprise")?,
            ZeroTrustPolicyProfile::StandardEnterprise
        );
        assert!(parse_policy_profile("bogus").is_err());
        Ok(())
    }

    #[test]
    fn classified_top_secret_rejects_boot_guard_downgrade_while_enterprise_marks_optional() {
        let mut ev = clean_evidence();
        ev.boot_guard_profile5 = false;
        ev.observed_score = 95;

        let ts = evaluate_policy(ZeroTrustPolicyProfile::ClassifiedTopSecret, &ev);
        assert!(!ts.passed);
        assert_eq!(ts.decision, AdmissionDecision::Quarantined);
        let bg_failed = ts
            .failed_rule_ids
            .iter()
            .any(|r| r == "BOOT_GUARD_PROFILE_5");
        assert!(bg_failed);

        let cc = evaluate_policy(ZeroTrustPolicyProfile::ConfidentialCloud, &ev);
        assert!(cc.passed);
        assert_eq!(cc.decision, AdmissionDecision::Admitted);
    }

    #[test]
    fn list_policy_profiles_returns_all_three_built_in_profiles() {
        let resp = list_policy_profiles();
        assert_eq!(resp.profiles.len(), 3);
        let ids: Vec<ZeroTrustPolicyProfile> = resp.profiles.iter().map(|p| p.id).collect();
        assert_eq!(ids, ZeroTrustPolicyProfile::ALL);
    }
}
