// Package client provides a zero-dependency typed HTTP/JSON + SSE client and
// child-process supervisor for the Rust veriboot-core attestation daemon.
//
// Author: LIMITLESS (Barbu Mario-Mihael)
package client

const (
	// AuthorAttribution is embedded across CLI reports, API status, and dossiers.
	AuthorAttribution = "LIMITLESS (Barbu Mario-Mihael)"
	// PlatformName identifies the VeriBoot-TPM platform across control-plane outputs.
	PlatformName = "VERIBOOT-TPM"
	// ControlPlaneName identifies the Go relying-party binary.
	ControlPlaneName = "veriboot-ctl"
	// Version is the semantic version of veriboot-ctl.
	Version = "2.0.0"
	// DefaultSeed matches veriboot-core's canonical deterministic seed.
	DefaultSeed uint64 = 2026
	// DefaultFleetSize is the default v2.0 4-zone classified bare-metal fleet size.
	DefaultFleetSize = 16
	// DefaultPolicyProfile is the default Zero-Trust admission policy profile.
	DefaultPolicyProfile = PolicyClassifiedTopSecret

	// AdmissionDecision canonical values from rust/src/model.rs.
	AdmissionAdmitted    = "ADMITTED"
	AdmissionQuarantined = "QUARANTINED"

	// Zero-Trust Policy Profiles from rust/src/policy.rs.
	PolicyClassifiedTopSecret = "CLASSIFIED_TOP_SECRET"
	PolicyConfidentialCloud   = "CONFIDENTIAL_CLOUD"
	PolicyStandardEnterprise  = "STANDARD_ENTERPRISE"

	// Built-in v1 + v2.0 scenario IDs matching firmware-audit and veriboot-core (12 total).
	ScenarioHealthy            = "healthy-measured-boot"
	ScenarioEvilMaid           = "evil-maid-spi-patch"
	ScenarioRogueDxe           = "rogue-unsigned-dxe"
	ScenarioDbxRollback        = "dbx-rollback-attack"
	ScenarioSmmIommuBreach     = "smm-iommu-dma-breach"
	ScenarioEventLogSpoof      = "eventlog-spoof-desync"
	ScenarioPcieDmaAcsBypass   = "pcie-dma-acs-bypass"
	ScenarioBootGuardDowngrade = "bootguard-profile-downgrade"
	ScenarioCvmDebugLeak       = "cvm-debug-enclave-leak"
	ScenarioDiceIdentityDrift  = "dice-cdi-identity-drift"
	ScenarioFakeAikSpoof       = "fake-aik-mitm-spoof"
	ScenarioSupplyChainMulti   = "supply-chain-multi-fault"

	// Unseal and activation status codes.
	UnsealStatusUnsealed    = "UNSEALED"
	UnsealStatusDeniedMatch = "DENIED_PCR_MISMATCH"
	UnsealStatusDeniedNV    = "DENIED_NV_ROLLBACK"
	PqEkStatusActivated     = "ACTIVATED"
	PqEkStatusRejectedAik   = "REJECTED_FAKE_AIK"
	DiceStatusVerified      = "VERIFIED"
	DiceStatusDrift         = "IDENTITY_DRIFT_DETECTED"
)

// AllScenarioIDs lists all 12 canonical hardware-assurance scenarios in order.
var AllScenarioIDs = []string{
	ScenarioHealthy,
	ScenarioEvilMaid,
	ScenarioRogueDxe,
	ScenarioDbxRollback,
	ScenarioSmmIommuBreach,
	ScenarioEventLogSpoof,
	ScenarioPcieDmaAcsBypass,
	ScenarioBootGuardDowngrade,
	ScenarioCvmDebugLeak,
	ScenarioDiceIdentityDrift,
	ScenarioFakeAikSpoof,
	ScenarioSupplyChainMulti,
}

// HealthResponse mirrors rust/src/model.rs HealthResponse (GET /api/v1/health & /health).
type HealthResponse struct {
	Status                string   `json:"status"`
	Service               string   `json:"service"`
	Version               string   `json:"version"`
	Author                string   `json:"author"`
	TpmFirmwareVersion    string   `json:"tpm_firmware_version"`
	PcrSelectionMask      uint32   `json:"pcr_selection_mask"`
	PcrSelectionIndices   []uint32 `json:"pcr_selection_indices"`
	ScenariosAvailable    int      `json:"scenarios_available"`
	ScenarioCount         int      `json:"scenario_count"`
	FleetNodesConfigured  int      `json:"fleet_nodes_configured"`
	PolicyProfiles        []string `json:"policy_profiles"`
	PqEkAlgorithm         string   `json:"pq_ek_algorithm"`
	LedgerTreeSize        int      `json:"ledger_tree_size"`
	LedgerRootHash        string   `json:"ledger_root_hash"`
	LedgerSignerPublicKey string   `json:"ledger_signer_public_key"`
	UptimeSecs            uint64   `json:"uptime_secs"`
}

// ScenarioDescriptor mirrors rust/src/model.rs ScenarioDescriptor.
type ScenarioDescriptor struct {
	ID               string `json:"id"`
	Title            string `json:"title"`
	Description      string `json:"description"`
	ExpectedDecision string `json:"expected_decision"`
	ExpectedScore    uint8  `json:"expected_score"`
	ThreatVector     string `json:"threat_vector"`
}

// ScenariosListResponse mirrors rust/src/model.rs ScenariosListResponse (GET /api/v1/scenarios).
type ScenariosListResponse struct {
	Count     int                  `json:"count"`
	Scenarios []ScenarioDescriptor `json:"scenarios"`
}

// PolicyProfileDescriptor mirrors rust/src/policy.rs PolicyProfileDescriptor.
type PolicyProfileDescriptor struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	MinScore      uint8    `json:"min_score"`
	RequiredRules []string `json:"required_rules"`
}

// PoliciesListResponse mirrors rust/src/policy.rs PoliciesListResponse (GET /api/v1/policies).
type PoliciesListResponse struct {
	Profiles []PolicyProfileDescriptor `json:"profiles"`
}

// PolicyRuleResult mirrors rust/src/policy.rs PolicyRuleResult.
type PolicyRuleResult struct {
	RuleID   string `json:"rule_id"`
	Label    string `json:"label"`
	Passed   bool   `json:"passed"`
	Required bool   `json:"required"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

// PolicyEvaluation mirrors rust/src/policy.rs PolicyEvaluation.
type PolicyEvaluation struct {
	Profile       string             `json:"profile"`
	Passed        bool               `json:"passed"`
	Decision      string             `json:"decision"`
	MinScore      uint8              `json:"min_score"`
	ObservedScore uint8              `json:"observed_score"`
	RulesTotal    int                `json:"rules_total"`
	RulesPassed   int                `json:"rules_passed"`
	RulesFailed   int                `json:"rules_failed"`
	FailedRuleIDs []string           `json:"failed_rule_ids"`
	Rules         []PolicyRuleResult `json:"rules"`
}

// AttestScenarioRequest mirrors rust/src/model.rs AttestScenarioRequest (POST /api/v1/attest/scenario).
type AttestScenarioRequest struct {
	ScenarioID          string  `json:"scenario_id"`
	Seed                *uint64 `json:"seed,omitempty"`
	NonceHex            string  `json:"nonce_hex,omitempty"`
	SimulateNonceReplay bool    `json:"simulate_nonce_replay,omitempty"`
	PolicyProfile       string  `json:"policy_profile,omitempty"`
}

// AttestFleetRequest mirrors rust/src/model.rs AttestFleetRequest (POST /api/v1/fleet/attest & /api/v1/attest/fleet).
type AttestFleetRequest struct {
	Seed          *uint64 `json:"seed,omitempty"`
	PolicyProfile string  `json:"policy_profile,omitempty"`
	FleetSize     *int    `json:"fleet_size,omitempty"`
}

// RemediateFleetRequest mirrors rust/src/model.rs RemediateFleetRequest (POST /api/v1/remediate/fleet).
type RemediateFleetRequest struct {
	Seed          *uint64 `json:"seed,omitempty"`
	PolicyProfile string  `json:"policy_profile,omitempty"`
	FleetSize     *int    `json:"fleet_size,omitempty"`
}

// RemediateNodeRequest mirrors rust/src/model.rs RemediateNodeRequest (POST /api/v1/remediate/node).
type RemediateNodeRequest struct {
	NodeID        string  `json:"node_id,omitempty"`
	ScenarioID    string  `json:"scenario_id"`
	Seed          *uint64 `json:"seed,omitempty"`
	PolicyProfile string  `json:"policy_profile,omitempty"`
}

// CustomSpiAuditRequest mirrors rust/src/model.rs CustomSpiAuditRequest (POST /api/v1/audit/custom-spi).
type CustomSpiAuditRequest struct {
	SpiImageHex     string  `json:"spi_image_hex"`
	PolicyProfile   string  `json:"policy_profile,omitempty"`
	ExpectedNvEpoch *uint64 `json:"expected_nv_epoch,omitempty"`
	Seed            *uint64 `json:"seed,omitempty"`
}

// TpmQuoteSummary mirrors rust/src/model.rs TpmQuoteSummary.
type TpmQuoteSummary struct {
	Verified                 bool     `json:"verified"`
	Status                   string   `json:"status"`
	MagicHex                 string   `json:"magic_hex"`
	AttestTypeHex            string   `json:"attest_type_hex"`
	EkPublicKeyHex           string   `json:"ek_public_key_hex"`
	AikPublicKeyHex          string   `json:"aik_public_key_hex"`
	QualifiedSignerIDHex     string   `json:"qualified_signer_id_hex"`
	ExpectedNonceHex         string   `json:"expected_nonce_hex"`
	QuoteNonceHex            string   `json:"quote_nonce_hex"`
	NonceReplaySimulated     bool     `json:"nonce_replay_simulated"`
	PcrSelectionMask         uint32   `json:"pcr_selection_mask"`
	PcrSelectionIndices      []uint32 `json:"pcr_selection_indices"`
	CompositeSha256Hex       string   `json:"composite_sha256_hex"`
	CompositeSha384Hex       string   `json:"composite_sha384_hex"`
	GoldenCompositeSha256Hex string   `json:"golden_composite_sha256_hex"`
	GoldenCompositeSha384Hex string   `json:"golden_composite_sha384_hex"`
	ClockMs                  uint64   `json:"clock_ms"`
	ResetCount               uint32   `json:"reset_count"`
	FirmwareVersionHex       string   `json:"firmware_version_hex"`
	QuoteWireBytes           int      `json:"quote_wire_bytes"`
	SignatureHex             string   `json:"signature_hex"`
	Error                    *string  `json:"error"`
}

// PolicySealSummary mirrors rust/src/model.rs PolicySealSummary.
type PolicySealSummary struct {
	Label                     string  `json:"label"`
	PcrSelectionMask          uint32  `json:"pcr_selection_mask"`
	SealedPolicySha256Hex     string  `json:"sealed_policy_sha256_hex"`
	LiveCompositeSha256Hex    string  `json:"live_composite_sha256_hex"`
	KeyUnsealed               bool    `json:"key_unsealed"`
	UnsealStatus              string  `json:"unseal_status"`
	UnsealedKeyFingerprintHex *string `json:"unsealed_key_fingerprint_hex"`
	SealedBlobBytes           int     `json:"sealed_blob_bytes"`
}

// NvCounterSnapshotEntry mirrors rust/src/model.rs NvCounterSnapshotEntry.
type NvCounterSnapshotEntry struct {
	Index    uint32 `json:"index"`
	IndexHex string `json:"index_hex"`
	Label    string `json:"label"`
	Value    uint64 `json:"value"`
}

// NvPolicySummary mirrors rust/src/model.rs NvPolicySummary (v2.0).
type NvPolicySummary struct {
	NvAntiRollbackOk          bool                     `json:"nv_anti_rollback_ok"`
	CompoundPolicyUnsealed    bool                     `json:"compound_policy_unsealed"`
	Status                    string                   `json:"status"`
	NvIndexHex                string                   `json:"nv_index_hex"`
	BootEpoch                 uint64                   `json:"boot_epoch"`
	MinSvnCounter             uint64                   `json:"min_svn_counter"`
	PolicyEpoch               uint64                   `json:"policy_epoch"`
	ExpectedNvEpoch           uint64                   `json:"expected_nv_epoch"`
	ObservedNvEpoch           uint64                   `json:"observed_nv_epoch"`
	Counters                  []NvCounterSnapshotEntry `json:"counters"`
	UnsealedKeyFingerprintHex *string                  `json:"unsealed_key_fingerprint_hex"`
	Error                     *string                  `json:"error"`
}

// DiceLayerSummary mirrors rust/src/model.rs DiceLayerSummary (v2.0).
type DiceLayerSummary struct {
	LayerIndex           int    `json:"layer_index"`
	LayerName            string `json:"layer_name"`
	SVN                  uint32 `json:"svn"`
	FwDigestSha256Hex    string `json:"fw_digest_sha256_hex"`
	CdiFingerprintHex    string `json:"cdi_fingerprint_hex"`
	GoldenCdiFingerprint string `json:"golden_cdi_fingerprint_hex"`
	IssuerPubHex         string `json:"issuer_pub_hex"`
	AliasPubHex          string `json:"alias_pub_hex"`
	GoldenAliasPubHex    string `json:"golden_alias_pub_hex"`
	SignatureHex         string `json:"signature_hex"`
	FwDigestMatches      bool   `json:"fw_digest_matches"`
	CdiMatches           bool   `json:"cdi_matches"`
	AliasKeyMatches      bool   `json:"alias_key_matches"`
}

// DiceIdentityReport mirrors rust/src/model.rs DiceIdentityReport (v2.0).
type DiceIdentityReport struct {
	Verified              bool               `json:"verified"`
	Status                string             `json:"status"`
	DeviceIDPubHex        string             `json:"device_id_pub_hex"`
	LeafAliasPubHex       string             `json:"leaf_alias_pub_hex"`
	LeafCdiFingerprintHex string             `json:"leaf_cdi_fingerprint_hex"`
	LayersVerified        int                `json:"layers_verified"`
	DriftedLayers         []string           `json:"drifted_layers"`
	Layers                []DiceLayerSummary `json:"layers"`
	Error                 *string            `json:"error"`
}

// PqEkActivationReport mirrors rust/src/model.rs PqEkActivationReport (v2.0).
type PqEkActivationReport struct {
	Algorithm                 string  `json:"algorithm"`
	Verified                  bool    `json:"verified"`
	Status                    string  `json:"status"`
	FakeAikSimulated          bool    `json:"fake_aik_simulated"`
	EkFingerprintHex          string  `json:"ek_fingerprint_hex"`
	MlKemEkBytes              int     `json:"ml_kem_ek_bytes"`
	MlKemCiphertextBytes      int     `json:"ml_kem_ciphertext_bytes"`
	X25519PubBytes            int     `json:"x25519_pub_bytes"`
	BoundAikNameHex           string  `json:"bound_aik_name_hex"`
	ChallengeMatched          bool    `json:"challenge_matched"`
	SessionKeyProvisioned     bool    `json:"session_key_provisioned"`
	SessionKeyFingerprintHex  *string `json:"session_key_fingerprint_hex"`
	SessionConfirmationTagHex *string `json:"session_confirmation_tag_hex"`
	Error                     *string `json:"error"`
}

// AcpiDmarUnit mirrors firmware-audit AcpiDmarUnit.
type AcpiDmarUnit struct {
	UnitID             string   `json:"unit_id"`
	DmarEnabled        bool     `json:"dmar_enabled"`
	InterruptRemapping bool     `json:"interrupt_remapping"`
	CoveredBdfDevices  []string `json:"covered_bdf_devices"`
}

// PcieDeviceDescriptor mirrors firmware-audit PcieDeviceDescriptor.
type PcieDeviceDescriptor struct {
	BDF              string `json:"bdf"`
	Name             string `json:"name"`
	VendorID         uint16 `json:"vendor_id"`
	DeviceID         uint16 `json:"device_id"`
	BusMasterEnabled bool   `json:"bus_master_enabled"`
	AcsEnabled       bool   `json:"acs_enabled"`
	HotplugExposed   bool   `json:"hotplug_exposed"`
	OptionRomPresent bool   `json:"option_rom_present"`
	OptionRomSigned  bool   `json:"option_rom_signed"`
	IommuMapped      bool   `json:"iommu_mapped"`
}

// BootGuardPolicy mirrors firmware-audit BootGuardPolicy.
type BootGuardPolicy struct {
	VerifiedBootEnabled bool   `json:"verified_boot_enabled"`
	MeasuredBootEnabled bool   `json:"measured_boot_enabled"`
	EnforcementProfile  string `json:"enforcement_profile"`
	FusedLocked         bool   `json:"fused_locked"`
	MinNvEpoch          uint64 `json:"min_nv_epoch"`
	ObservedNvEpoch     uint64 `json:"observed_nv_epoch"`
}

// PlatformHardwareViolation mirrors firmware-audit PlatformHardwareViolation.
type PlatformHardwareViolation struct {
	Kind        string `json:"kind"`
	Code        string `json:"code"`
	Subject     string `json:"subject"`
	Description string `json:"description"`
}

// AcpiPcieDetails mirrors rust/src/model.rs AcpiPcieDetails (v2.0).
type AcpiPcieDetails struct {
	Passed               bool                        `json:"passed"`
	DmarUnitsChecked     int                         `json:"dmar_units_checked"`
	DmarActiveCount      int                         `json:"dmar_active_count"`
	PcieDevicesChecked   int                         `json:"pcie_devices_checked"`
	BootGuardProfile     string                      `json:"boot_guard_profile"`
	BootGuardProfileCode uint8                       `json:"boot_guard_profile_code"`
	BootGuardLocked      bool                        `json:"boot_guard_locked"`
	NvEpochOk            bool                        `json:"nv_epoch_ok"`
	BootGuard            BootGuardPolicy             `json:"boot_guard"`
	DmarUnits            []AcpiDmarUnit              `json:"dmar_units"`
	PcieDevices          []PcieDeviceDescriptor      `json:"pcie_devices"`
	Violations           []PlatformHardwareViolation `json:"violations"`
}

// CvmViolation mirrors firmware-audit CvmViolation.
type CvmViolation struct {
	Kind        string `json:"kind"`
	Code        string `json:"code"`
	Description string `json:"description"`
}

// CvmDetails mirrors rust/src/model.rs CvmDetails (v2.0).
type CvmDetails struct {
	Passed                 bool           `json:"passed"`
	Architecture           string         `json:"architecture"`
	ChipIDHex              string         `json:"chip_id_hex"`
	SignatureValid         bool           `json:"signature_valid"`
	NonceMatched           bool           `json:"nonce_matched"`
	MeasurementMatched     bool           `json:"measurement_matched"`
	TcbCompliant           bool           `json:"tcb_compliant"`
	DebugDisabled          bool           `json:"debug_disabled"`
	PolicyDebugAllowed     bool           `json:"policy_debug_allowed"`
	PolicyMigrateMA        bool           `json:"policy_migrate_ma"`
	PolicySmtAllowed       bool           `json:"policy_smt_allowed"`
	TcbBootloaderSvn       uint16         `json:"tcb_bootloader_svn"`
	TcbTeeSvn              uint16         `json:"tcb_tee_svn"`
	TcbMicrocodeSvn        uint16         `json:"tcb_microcode_svn"`
	LaunchMeasurementHex   string         `json:"launch_measurement_hex"`
	ExpectedMeasurementHex string         `json:"expected_measurement_hex"`
	ReportDataNonceHex     string         `json:"report_data_nonce_hex"`
	VcekPubKeyHex          string         `json:"vcek_pub_key_hex"`
	Violations             []CvmViolation `json:"violations"`
}

// SbomSummary mirrors rust/src/model.rs SbomSummary (v2.0).
type SbomSummary struct {
	Schema             string `json:"schema"`
	Author             string `json:"author"`
	PlatformID         string `json:"platform_id"`
	ComponentCount     int    `json:"component_count"`
	VerifiedComponents int    `json:"verified_components"`
	FailedComponents   int    `json:"failed_components"`
	ImageSha256Hex     string `json:"image_sha256_hex"`
	ImageBlake3Hex     string `json:"image_blake3_hex"`
	SignerKeyID        string `json:"signer_key_id"`
	SignatureVerified  bool   `json:"signature_verified"`
}

// SbomComponent mirrors firmware-audit SbomComponent.
type SbomComponent struct {
	GuidHex         string  `json:"guid_hex"`
	Name            string  `json:"name"`
	Stage           string  `json:"stage"`
	PcrTarget       uint32  `json:"pcr_target"`
	SecurityVersion uint32  `json:"security_version"`
	SizeBytes       int     `json:"size_bytes"`
	Sha256Hex       string  `json:"sha256_hex"`
	Sha384Hex       string  `json:"sha384_hex"`
	Blake3Hex       string  `json:"blake3_hex"`
	ShannonEntropy  float64 `json:"shannon_entropy"`
	SignerKeyID     string  `json:"signer_key_id"`
	Verdict         string  `json:"verdict"`
}

// FirmwareSbom mirrors firmware-audit FirmwareSbom.
type FirmwareSbom struct {
	Schema             string          `json:"schema"`
	Author             string          `json:"author"`
	PlatformID         string          `json:"platform_id"`
	MinSecurityVersion uint32          `json:"min_security_version"`
	ImageSizeBytes     int             `json:"image_size_bytes"`
	ImageSha256Hex     string          `json:"image_sha256_hex"`
	ImageBlake3Hex     string          `json:"image_blake3_hex"`
	SecureBootPassed   bool            `json:"secure_boot_passed"`
	Components         []SbomComponent `json:"components"`
	SignerKeyID        string          `json:"signer_key_id"`
	SignerPubKey       string          `json:"signer_pub_key"`
	Signature          *string         `json:"signature"`
}

// HexDiffHunk mirrors firmware-audit HexDiffHunk.
type HexDiffHunk struct {
	ModuleName      string `json:"module_name"`
	StartOffset     int    `json:"start_offset"`
	FirstDiffOffset int    `json:"first_diff_offset"`
	GoldenHex       string `json:"golden_hex"`
	ObservedHex     string `json:"observed_hex"`
	XorDeltaHex     string `json:"xor_delta_hex"`
	ChangedBytes    int    `json:"changed_bytes"`
	ChangedBits     int    `json:"changed_bits"`
	FormattedDump   string `json:"formatted_dump"`
}

// SbomEndpointResponse mirrors rust/src/model.rs SbomEndpointResponse (GET /api/v1/sbom/{scenario_id}).
type SbomEndpointResponse struct {
	ScenarioID        string        `json:"scenario_id"`
	Seed              uint64        `json:"seed"`
	SBOM              FirmwareSbom  `json:"sbom"`
	SignatureVerified bool          `json:"signature_verified"`
	HexDiffs          []HexDiffHunk `json:"hex_diffs"`
	Author            string        `json:"author"`
}

// CustomSpiAuditResponse mirrors rust/src/model.rs CustomSpiAuditResponse (POST /api/v1/audit/custom-spi).
type CustomSpiAuditResponse struct {
	Verdict           string         `json:"verdict"`
	Decision          string         `json:"decision"`
	AssuranceScore    uint8          `json:"assurance_score"`
	BytesInspected    int            `json:"bytes_inspected"`
	GoldenBytes       int            `json:"golden_bytes"`
	ValidFvh1Header   bool           `json:"valid_fvh1_header"`
	DiffHunkCount     int            `json:"diff_hunk_count"`
	TotalChangedBytes int            `json:"total_changed_bytes"`
	TotalChangedBits  int            `json:"total_changed_bits"`
	MaxPaddingEntropy float64        `json:"max_padding_entropy"`
	Findings          []AuditFinding `json:"findings"`
	HexDiffs          []HexDiffHunk  `json:"hex_diffs"`
	PolicyProfile     string         `json:"policy_profile"`
	Author            string         `json:"author"`
}

// EventLogReplaySummary mirrors rust/src/model.rs EventLogReplaySummary.
type EventLogReplaySummary struct {
	Verified                   bool     `json:"verified"`
	Status                     string   `json:"status"`
	EventsReplayed             int      `json:"events_replayed"`
	Sha256Matched              bool     `json:"sha256_matched"`
	Sha384Matched              bool     `json:"sha384_matched"`
	SpoofedLogSupplied         bool     `json:"spoofed_log_supplied"`
	MismatchedPcrs             []uint32 `json:"mismatched_pcrs"`
	ReplayedCompositeSha256Hex string   `json:"replayed_composite_sha256_hex"`
	QuoteCompositeSha256Hex    string   `json:"quote_composite_sha256_hex"`
	Detail                     string   `json:"detail"`
}

// PcrComparisonEntry mirrors rust/src/model.rs PcrComparisonEntry.
type PcrComparisonEntry struct {
	PcrIndex        uint32 `json:"pcr_index"`
	Role            string `json:"role"`
	GoldenSha256Hex string `json:"golden_sha256_hex"`
	LiveSha256Hex   string `json:"live_sha256_hex"`
	GoldenSha384Hex string `json:"golden_sha384_hex"`
	LiveSha384Hex   string `json:"live_sha384_hex"`
	Sha256Matches   bool   `json:"sha256_matches"`
	Sha384Matches   bool   `json:"sha384_matches"`
	MatchesGolden   bool   `json:"matches_golden"`
}

// KeystoreChainStatus mirrors firmware-audit KeystoreChainStatus.
type KeystoreChainStatus struct {
	Valid       bool     `json:"valid"`
	PkValid     bool     `json:"pk_valid"`
	ValidKekIDs []string `json:"valid_kek_ids"`
	ValidDbIDs  []string `json:"valid_db_ids"`
	Errors      []string `json:"errors"`
}

// ModuleVerificationResult mirrors firmware-audit ModuleVerificationResult.
type ModuleVerificationResult struct {
	ModuleName        string   `json:"module_name"`
	GuidHex           string   `json:"guid_hex"`
	Stage             string   `json:"stage"`
	PcrTarget         uint32   `json:"pcr_target"`
	SecurityVersion   uint32   `json:"security_version"`
	EffectiveMinSvn   uint32   `json:"effective_min_svn"`
	SignerKeyID       string   `json:"signer_key_id"`
	Verdict           string   `json:"verdict"`
	Failures          []string `json:"failures"`
	DbxMatchReason    *string  `json:"dbx_match_reason"`
	ActualSha256Hex   string   `json:"actual_sha256_hex"`
	DeclaredSha256Hex string   `json:"declared_sha256_hex"`
	Detail            string   `json:"detail"`
}

// SecureBootReport mirrors firmware-audit SecureBootReport.
type SecureBootReport struct {
	Passed           bool                       `json:"passed"`
	ChainStatus      KeystoreChainStatus        `json:"chain_status"`
	PkKeyID          string                     `json:"pk_key_id"`
	KekCount         int                        `json:"kek_count"`
	DbCount          int                        `json:"db_count"`
	DbxCount         int                        `json:"dbx_count"`
	EffectiveMinSvn  uint32                     `json:"effective_min_svn"`
	PolicyPcr7Sha256 string                     `json:"policy_pcr7_sha256"`
	PolicyPcr7Sha384 string                     `json:"policy_pcr7_sha384"`
	StageResults     []ModuleVerificationResult `json:"stage_results"`
}

// SmmLockState mirrors firmware-audit SmmLockState.
type SmmLockState struct {
	SmmDLck       bool `json:"smm_d_lck"`
	SmmTsegLocked bool `json:"smm_tseg_locked"`
	SmmRwxPresent bool `json:"smm_rwx_present"`
}

// IsolationViolation mirrors firmware-audit IsolationViolation.
type IsolationViolation struct {
	Kind            string  `json:"kind"`
	PrimaryDomain   string  `json:"primary_domain"`
	SecondaryDomain *string `json:"secondary_domain"`
	PrimaryRegion   string  `json:"primary_region"`
	SecondaryRegion *string `json:"secondary_region"`
	OverlapBase     *uint64 `json:"overlap_base"`
	OverlapSize     *uint64 `json:"overlap_size"`
	Description     string  `json:"description"`
}

// DomainMapEntry mirrors firmware-audit DomainMapEntry.
type DomainMapEntry struct {
	Label         string `json:"label"`
	Domain        string `json:"domain"`
	Base          uint64 `json:"base"`
	End           uint64 `json:"end"`
	Size          uint64 `json:"size"`
	BaseHex       string `json:"base_hex"`
	EndHex        string `json:"end_hex"`
	PermsStr      string `json:"perms_str"`
	DmaAccessible bool   `json:"dma_accessible"`
	HasViolation  bool   `json:"has_violation"`
}

// IsolationAuditReport mirrors firmware-audit IsolationAuditReport.
type IsolationAuditReport struct {
	Passed         bool                 `json:"passed"`
	DomainsChecked int                  `json:"domains_checked"`
	RegionsChecked int                  `json:"regions_checked"`
	SmmLocks       SmmLockState         `json:"smm_locks"`
	Violations     []IsolationViolation `json:"violations"`
	DomainMap      []DomainMapEntry     `json:"domain_map"`
}

// PaddingEntropyReport mirrors firmware-audit PaddingEntropyReport.
type PaddingEntropyReport struct {
	PaddingBytes   int     `json:"padding_bytes"`
	NonErasedBytes int     `json:"non_erased_bytes"`
	ShannonEntropy float64 `json:"shannon_entropy"`
	Threshold      float64 `json:"threshold"`
	Suspicious     bool    `json:"suspicious"`
	Blake3Hex      string  `json:"blake3_hex"`
}

// ModuleByteDiff mirrors firmware-audit ModuleByteDiff.
type ModuleByteDiff struct {
	ModuleName      string  `json:"module_name"`
	GuidHex         string  `json:"guid_hex"`
	Stage           string  `json:"stage"`
	Kind            string  `json:"kind"`
	FirstDiffOffset *int    `json:"first_diff_offset"`
	ChangedBytes    int     `json:"changed_bytes"`
	ChangedBits     int     `json:"changed_bits"`
	ExpectedByte    *uint8  `json:"expected_byte"`
	ActualByte      *uint8  `json:"actual_byte"`
	ExpectedSha256  *string `json:"expected_sha256"`
	ActualSha256    *string `json:"actual_sha256"`
}

// GoldenDiffReport mirrors firmware-audit GoldenDiffReport.
type GoldenDiffReport struct {
	MatchesGolden    bool             `json:"matches_golden"`
	ImageBlake3Match bool             `json:"image_blake3_match"`
	Diffs            []ModuleByteDiff `json:"diffs"`
}

// AuditFinding mirrors firmware-audit AuditFinding.
type AuditFinding struct {
	Code           string `json:"code"`
	Category       string `json:"category"`
	Severity       string `json:"severity"`
	Subject        string `json:"subject"`
	Message        string `json:"message"`
	ScoreDeduction uint8  `json:"score_deduction"`
}

// FirmwareImageMeta mirrors rust/src/model.rs FirmwareImageMeta.
type FirmwareImageMeta struct {
	PlatformID      string `json:"platform_id"`
	ImageSizeBytes  int    `json:"image_size_bytes"`
	HeaderCrc32Hex  string `json:"header_crc32_hex"`
	ImageBlake3Hex  string `json:"image_blake3_hex"`
	ImageSha3256Hex string `json:"image_sha3_256_hex"`
}

// SignedTreeHead mirrors rust/src/model.rs SignedTreeHead.
type SignedTreeHead struct {
	TreeSize           int    `json:"tree_size"`
	RootHash           string `json:"root_hash"`
	TimestampMs        int64  `json:"timestamp_ms"`
	Timestamp          string `json:"timestamp"`
	SignerPublicKeyHex string `json:"signer_public_key_hex"`
	SignatureHex       string `json:"signature_hex"`
}

// MerkleInclusionProof mirrors rust/src/model.rs MerkleInclusionProof.
type MerkleInclusionProof struct {
	LeafIndex int      `json:"leaf_index"`
	TreeSize  int      `json:"tree_size"`
	LeafHash  string   `json:"leaf_hash"`
	AuditPath []string `json:"audit_path"`
}

// LedgerSealReceipt mirrors rust/src/model.rs LedgerSealReceipt.
type LedgerSealReceipt struct {
	LeafIndex      int                  `json:"leaf_index"`
	LeafHash       string               `json:"leaf_hash"`
	TreeSize       int                  `json:"tree_size"`
	RootHash       string               `json:"root_hash"`
	InclusionProof MerkleInclusionProof `json:"inclusion_proof"`
	STH            SignedTreeHead       `json:"sth"`
}

// LedgerEntrySummary mirrors rust/src/model.rs LedgerEntrySummary.
type LedgerEntrySummary struct {
	LeafIndex               int    `json:"leaf_index"`
	LeafHash                string `json:"leaf_hash"`
	Timestamp               string `json:"timestamp"`
	RecordType              string `json:"record_type"`
	NodeID                  string `json:"node_id"`
	Zone                    string `json:"zone"`
	ScenarioID              string `json:"scenario_id"`
	Decision                string `json:"decision"`
	AssuranceScore          uint8  `json:"assurance_score"`
	QuoteCompositeSha256Hex string `json:"quote_composite_sha256_hex"`
}

// LedgerVerificationReport mirrors rust/src/model.rs LedgerVerificationReport (GET /api/v1/ledger/verify).
type LedgerVerificationReport struct {
	Valid                   bool                 `json:"valid"`
	TreeSize                int                  `json:"tree_size"`
	RootHash                string               `json:"root_hash"`
	SignerPublicKeyHex      string               `json:"signer_public_key_hex"`
	SignatureHex            string               `json:"signature_hex"`
	SignatureValid          bool                 `json:"signature_valid"`
	MerkleRootValid         bool                 `json:"merkle_root_valid"`
	AllInclusionProofsValid bool                 `json:"all_inclusion_proofs_valid"`
	ConsistencyValid        bool                 `json:"consistency_valid"`
	VerifiedEntries         int                  `json:"verified_entries"`
	SthCheckpointsVerified  int                  `json:"sth_checkpoints_verified"`
	LatestEntries           []LedgerEntrySummary `json:"latest_entries"`
	Timestamp               string               `json:"timestamp"`
	Error                   *string              `json:"error"`
}

// ScenarioAttestationReport mirrors rust/src/model.rs ScenarioAttestationReport (POST /api/v1/attest/scenario).
type ScenarioAttestationReport struct {
	AttestationID          string                `json:"attestation_id"`
	Timestamp              string                `json:"timestamp"`
	NodeID                 string                `json:"node_id"`
	Zone                   string                `json:"zone"`
	ScenarioID             string                `json:"scenario_id"`
	ScenarioTitle          string                `json:"scenario_title"`
	ScenarioDescription    string                `json:"scenario_description"`
	Seed                   uint64                `json:"seed"`
	Decision               string                `json:"decision"`
	AssuranceScore         uint8                 `json:"assurance_score"`
	FirmwareAssuranceScore uint8                 `json:"firmware_assurance_score"`
	FirmwareVerdict        string                `json:"firmware_verdict"`
	DenialReasons          []string              `json:"denial_reasons"`
	PolicyProfile          string                `json:"policy_profile"`
	PolicyEvaluation       PolicyEvaluation      `json:"policy_evaluation"`
	TpmQuote               TpmQuoteSummary       `json:"tpm_quote"`
	PolicySeal             PolicySealSummary     `json:"policy_seal"`
	NvPolicy               NvPolicySummary       `json:"nv_policy"`
	DiceReport             DiceIdentityReport    `json:"dice_report"`
	PqEkActivation         PqEkActivationReport  `json:"pq_ek_activation"`
	EventLogReplay         EventLogReplaySummary `json:"event_log_replay"`
	PcrComparison          []PcrComparisonEntry  `json:"pcr_comparison"`
	DivergedPcrs           []uint32              `json:"diverged_pcrs"`
	SecureBoot             SecureBootReport      `json:"secure_boot"`
	Isolation              IsolationAuditReport  `json:"isolation"`
	AcpiPcieReport         AcpiPcieDetails       `json:"acpi_pcie_report"`
	CvmReport              CvmDetails            `json:"cvm_report"`
	SbomSummary            SbomSummary           `json:"sbom_summary"`
	HexDiffs               []HexDiffHunk         `json:"hex_diffs"`
	PaddingEntropy         PaddingEntropyReport  `json:"padding_entropy"`
	GoldenDiff             *GoldenDiffReport     `json:"golden_diff"`
	Findings               []AuditFinding        `json:"findings"`
	ImageMeta              FirmwareImageMeta     `json:"image_meta"`
	LedgerReceipt          LedgerSealReceipt     `json:"ledger_receipt"`
}

// ZoneRollup mirrors rust/src/model.rs ZoneRollup (v2.0).
type ZoneRollup struct {
	Zone        string  `json:"zone"`
	Total       int     `json:"total"`
	Admitted    int     `json:"admitted"`
	Quarantined int     `json:"quarantined"`
	AvgScore    float64 `json:"avg_score"`
}

// FleetNodeAttestation mirrors rust/src/model.rs FleetNodeAttestation (v1 + v2.0).
type FleetNodeAttestation struct {
	NodeID               string                    `json:"node_id"`
	Zone                 string                    `json:"zone"`
	ScenarioID           string                    `json:"scenario_id"`
	Decision             string                    `json:"decision"`
	AssuranceScore       uint8                     `json:"assurance_score"`
	PolicyProfile        string                    `json:"policy_profile"`
	PolicyPassed         bool                      `json:"policy_passed"`
	QuoteVerified        bool                      `json:"quote_verified"`
	EventLogVerified     bool                      `json:"event_log_verified"`
	KeyUnsealed          bool                      `json:"key_unsealed"`
	UnsealStatus         string                    `json:"unseal_status"`
	SecureBootPassed     bool                      `json:"secure_boot_passed"`
	IsolationPassed      bool                      `json:"isolation_passed"`
	DiceVerified         bool                      `json:"dice_verified"`
	PqEkVerified         bool                      `json:"pq_ek_verified"`
	PqSessionProvisioned bool                      `json:"pq_session_provisioned"`
	CvmVerified          bool                      `json:"cvm_verified"`
	AcpiPcieClean        bool                      `json:"acpi_pcie_clean"`
	NvAntiRollbackOk     bool                      `json:"nv_anti_rollback_ok"`
	FindingsCount        int                       `json:"findings_count"`
	DivergedPcrs         []uint32                  `json:"diverged_pcrs"`
	RemediationPlan      []string                  `json:"remediation_plan"`
	Attestation          ScenarioAttestationReport `json:"attestation"`
}

// FleetAttestationReport mirrors rust/src/model.rs FleetAttestationReport (POST /api/v1/fleet/attest).
type FleetAttestationReport struct {
	FleetRunID               string                 `json:"fleet_run_id"`
	Seed                     uint64                 `json:"seed"`
	PolicyProfile            string                 `json:"policy_profile"`
	FleetSize                int                    `json:"fleet_size"`
	GeneratedAt              string                 `json:"generated_at"`
	TotalNodes               int                    `json:"total_nodes"`
	AdmittedCount            int                    `json:"admitted_count"`
	QuarantinedCount         int                    `json:"quarantined_count"`
	FleetAssuranceAvg        float64                `json:"fleet_assurance_avg"`
	GoldenCompositeSha256Hex string                 `json:"golden_composite_sha256_hex"`
	GoldenCompositeSha384Hex string                 `json:"golden_composite_sha384_hex"`
	Zones                    []ZoneRollup           `json:"zones"`
	Nodes                    []FleetNodeAttestation `json:"nodes"`
	LedgerSTH                SignedTreeHead         `json:"ledger_sth"`
}

// RemediationAction mirrors rust/src/model.rs RemediationAction (v2.0).
type RemediationAction struct {
	Step        int    `json:"step"`
	ActionCode  string `json:"action_code"`
	Target      string `json:"target"`
	Description string `json:"description"`
	Verified    bool   `json:"verified"`
}

// NodeRemediationReport mirrors rust/src/model.rs NodeRemediationReport (POST /api/v1/remediate/node).
type NodeRemediationReport struct {
	NodeID                  string                    `json:"node_id"`
	Zone                    string                    `json:"zone"`
	InitialScenarioID       string                    `json:"initial_scenario_id"`
	PolicyProfile           string                    `json:"policy_profile"`
	Remediated              bool                      `json:"remediated"`
	BeforeDecision          string                    `json:"before_decision"`
	AfterDecision           string                    `json:"after_decision"`
	BeforeScore             uint8                     `json:"before_score"`
	AfterScore              uint8                     `json:"after_score"`
	PqSessionProvisioned    bool                      `json:"pq_session_provisioned"`
	PqSessionFingerprintHex *string                   `json:"pq_session_fingerprint_hex"`
	DiceVerifiedAfter       bool                      `json:"dice_verified_after"`
	NvPolicyUnsealedAfter   bool                      `json:"nv_policy_unsealed_after"`
	Actions                 []RemediationAction       `json:"actions"`
	BeforeAttestation       ScenarioAttestationReport `json:"before_attestation"`
	AfterAttestation        ScenarioAttestationReport `json:"after_attestation"`
}

// FleetRemediationReport mirrors rust/src/model.rs FleetRemediationReport (POST /api/v1/remediate/fleet).
type FleetRemediationReport struct {
	RemediationRunID        string                  `json:"remediation_run_id"`
	Seed                    uint64                  `json:"seed"`
	PolicyProfile           string                  `json:"policy_profile"`
	FleetSize               int                     `json:"fleet_size"`
	GeneratedAt             string                  `json:"generated_at"`
	BeforeAdmitted          int                     `json:"before_admitted"`
	BeforeQuarantined       int                     `json:"before_quarantined"`
	BeforeAvgScore          float64                 `json:"before_avg_score"`
	AfterAdmitted           int                     `json:"after_admitted"`
	AfterQuarantined        int                     `json:"after_quarantined"`
	AfterAvgScore           float64                 `json:"after_avg_score"`
	RemediatedNodes         int                     `json:"remediated_nodes"`
	PqSessionsReprovisioned int                     `json:"pq_sessions_reprovisioned"`
	AllDiceVerified         bool                    `json:"all_dice_verified"`
	AllNvPolicyUnsealed     bool                    `json:"all_nv_policy_unsealed"`
	ZonesBefore             []ZoneRollup            `json:"zones_before"`
	ZonesAfter              []ZoneRollup            `json:"zones_after"`
	NodeResults             []NodeRemediationReport `json:"node_results"`
	BeforeFleet             FleetAttestationReport  `json:"before_fleet"`
	AfterFleet              FleetAttestationReport  `json:"after_fleet"`
	LedgerSTH               SignedTreeHead          `json:"ledger_sth"`
}

// ResetResponse mirrors rust/src/model.rs ResetResponse (POST /api/v1/reset).
type ResetResponse struct {
	Reset          bool   `json:"reset"`
	Message        string `json:"message"`
	LedgerTreeSize int    `json:"ledger_tree_size"`
	LedgerRootHash string `json:"ledger_root_hash"`
	Timestamp      string `json:"timestamp"`
}

// SseEventPayload mirrors rust/src/model.rs SseEventPayload (GET /api/v1/stream).
type SseEventPayload struct {
	Seq            uint64  `json:"seq"`
	EventType      string  `json:"event_type"`
	Timestamp      string  `json:"timestamp"`
	NodeID         *string `json:"node_id"`
	Zone           *string `json:"zone"`
	ScenarioID     *string `json:"scenario_id"`
	Decision       *string `json:"decision"`
	AssuranceScore *uint8  `json:"assurance_score"`
	Summary        string  `json:"summary"`
	LedgerTreeSize int     `json:"ledger_tree_size"`
	LedgerRootHash string  `json:"ledger_root_hash"`
}

// StreamEvent wraps one parsed Server-Sent Event frame from GET /api/v1/stream.
type StreamEvent struct {
	ID      string           `json:"id,omitempty"`
	Event   string           `json:"event"`
	RawData string           `json:"raw_data"`
	Payload *SseEventPayload `json:"payload,omitempty"`
}
