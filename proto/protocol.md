# VERIBOOT-TPM v2.0 — Rust ↔ Go IPC & Silicon-to-Cloud Web Console Wire Protocol

**Author:** LIMITLESS (Barbu Mario-Mihael)  
**Components:** `veriboot-core` v2.0.0 (Rust `#![forbid(unsafe_code)]` 3-crate workspace: strict `#![no_std]` `tpm2-core` TPM 2.0 Quote / TCG DICE / Post-Quantum `ML-KEM-1024 + X25519` EK `MakeCredential` & `ActivateCredential` / Persistent Monotonic NV & Compound `PolicyPCR + PolicyNV` / TCG Event-Log Engine; `firmware-audit` `FVH1` SPI-Flash / Secure Boot `PK/KEK/db/dbx` / EPT-IOMMU-SMM Isolation / ACPI DMAR & PCIe ACS & Boot Guard Profile-5 / Confidential VM `SEV-SNP` & `Intel TDX` / Signed Canonical SBOM `veriboot-sbom-v2` & Forensic Hex-Diff Engine; Declarative Zero-Trust Policy Engine, Closed-Loop Autonomous Fleet Remediation & RFC 6962 BLAKE3/Ed25519 Transparency Ledger) ↔ `veriboot-ctl` (Pure-Go `go 1.24` zero-dependency Distributed Fleet Relying Party, Rust IPC Supervisor, Concurrent `crypto/rand` Challenge-Nonce Stress Verifier, Compliance Dossier Generator & Embedded 5-Tab Web Console Server)  
**Transport:** Loopback HTTP/1.1 (`application/json`, `text/html`, `text/markdown`) + Server-Sent Events (`text/event-stream`)  
**Serialization:** Canonical `snake_case` JSON across all Rust, Go, and Web Console endpoints (100% backwards-compatible with v1 clients).  
**Ethical Scope:** 100% defensive hardware/firmware assurance, cryptographic measured-boot attestation, post-quantum credential binding, confidential computing verification, and closed-loop firmware remediation over deterministic synthetic fixtures — zero offensive bootkits, zero rootkits, zero exploits.

---

## 1. Process Startup & Supervision Handshake (`veriboot-ctl` → `veriboot-core`)

When `veriboot-ctl` launches `veriboot-core` in managed mode (`fleet-demo`, `remediate-demo`, or `serve` without `--engine-url`), it supervises the compiled Rust binary as an isolated child process:

1. **Spawn Command:**
   ```sh
   veriboot-core serve --bind 127.0.0.1:0
   ```
   Port `0` allocates an ephemeral loopback TCP port from the OS kernel with zero port collisions.
2. **Discovery Line (`stderr`):**
   Immediately after binding its listener and before accepting connections, `veriboot-core` writes and flushes a single canonical handshake line to `stderr`:
   ```text
   VERIBOOT_LISTEN=127.0.0.1:<port>
   ```
   Likewise, when `veriboot-ctl serve` binds its Web Console listener (default `127.0.0.1:8666`), it emits:
   ```text
   VERIBOOT_CTL_LISTEN=http://<addr>
   ```
3. **Readiness Gate:**
   `veriboot-ctl` parses `VERIBOOT_LISTEN=<addr>` from `stderr`, constructs `http://<addr>`, and verifies liveness via `GET /api/v1/health` (or `GET /health`, `HTTP 200`, `status == "ok"`).
4. **Binary Auto-Discovery Order (`DiscoverEngineBinary`):**
   1. Explicit `--engine-bin <path>` CLI flag
   2. `VERIBOOT_CORE_BIN` environment variable
   3. Repository-relative release/debug paths (`./rust/target/release/veriboot-core`, `../rust/target/release/veriboot-core`, and matching `debug` paths)
   4. `veriboot-core` resolved from `PATH`
5. **Graceful Teardown (Zero Zombies):**
   On shutdown (`Close()`, `SIGINT`, `SIGTERM`), `veriboot-ctl` sends `SIGTERM` to `veriboot-core`, waits for clean exit, escalates to `SIGKILL` on timeout, and always reaps the child process.

---

## 2. Canonical Endpoint Index (15 API Routes + Embedded 5-Tab Web Console)

| # | Method | Path | Owner | Content-Type | Purpose |
|---|---|---|---|---|---|
| 1 | `GET` | `/health` & `/api/v1/health` | Rust `veriboot-core` | `application/json` | Engine liveness (`v2.0.0`), author, TPM FW, PCR mask, `scenario_count: 12`, `fleet_nodes_configured: 16`, `policy_profiles`, `pq_ek_algorithm`, ledger root & uptime |
| 2 | `GET` | `/api/v1/scenarios` | Rust `veriboot-core` | `application/json` | Catalog of all **12** built-in silicon-to-cloud hardware-assurance scenarios |
| 3 | `GET` | `/api/v1/policies` | Rust `veriboot-core` | `application/json` | Catalog of all **3** declarative Zero-Trust Hardware Admission Policy profiles (`CLASSIFIED_TOP_SECRET`, `CONFIDENTIAL_CLOUD`, `STANDARD_ENTERPRISE`) |
| 4 | `POST` | `/api/v1/attest/scenario` | Rust `veriboot-core` | `application/json` | Full Silicon-to-Cloud attestation (TPM Quote, EventLog replay, Compound `PolicyPCR+PolicyNV`, TCG DICE, PQ `ML-KEM-1024+X25519` EK/AIK activation & session key, Secure Boot, EPT/IOMMU/SMM, ACPI DMAR/PCIe ACS/Boot Guard, CVM SEV-SNP/TDX, Signed SBOM, Forensic Hex Diffs, Policy trace) + ledger seal |
| 5 | `POST` | `/api/v1/fleet/attest` & `/api/v1/attest/fleet` | Rust `veriboot-core` | `application/json` | Multi-zone classified bare-metal fleet attestation (`fleet_size=16` default across 4 zones: `5/16 ADMITTED`, `11/16 QUARANTINED`; `fleet_size=8` supported for v1 compat) + zone rollups + Ed25519 STH |
| 6 | `POST` | `/api/v1/remediate/fleet` | Rust `veriboot-core` | `application/json` | Closed-loop 3-phase autonomous fleet remediation (baseline audit → authenticated per-node remediation actions → fresh-nonce re-attestation & PQ session re-provisioning proving `5/16 → 16/16 ADMITTED`, `11/16 → 0/16 QUARANTINED`, `16/16` PQ sessions) |
| 7 | `POST` | `/api/v1/remediate/node` | Rust `veriboot-core` | `application/json` | Closed-loop single-node autonomous remediation & fresh-nonce re-attestation with ordered `RemediationAction` timeline |
| 8 | `GET` | `/api/v1/sbom/{scenario_id}` | Rust `veriboot-core` | `application/json` | Signed canonical hardware/firmware SBOM (`veriboot-sbom-v2`) with Ed25519 verification result & byte-level forensic `hex_diffs` |
| 9 | `POST` | `/api/v1/audit/custom-spi` | Rust `veriboot-core` | `application/json` | Bounded (`<= 256 KiB`) custom hex SPI-flash audit against golden baseline with `FVH1` decode, `forensic_hex_diff`, Shannon entropy scan & policy verdict |
| 10 | `GET` | `/api/v1/ledger/verify` | Rust `veriboot-core` | `application/json` | Full RFC 6962 BLAKE3 Merkle inclusion/consistency + strict Ed25519 STH verification |
| 11 | `POST` | `/api/v1/reset` | Rust `veriboot-core` | `application/json` | Resets engine session & transparency ledger cleanly to empty state |
| 12 | `GET` | `/api/v1/stream` | Rust `veriboot-core` (unbuffered Go proxy) | `text/event-stream` | Real-time SSE telemetry stream (`attest`, `fleet`, `quarantine`, `remediate`, `ledger`) |
| 13 | `GET` | `/api/v1/control/status` | Go `veriboot-ctl` | `application/json` | Combined Go relying-party + Rust core health, Go runtime version & cached fleet summary |
| 14 | `GET` | `/api/v1/control/dossier` | Go `veriboot-ctl` | `text/html` / `text/markdown` / `application/json` | Downloadable Executive Compliance Dossier (`?format=html\|md\|json[&refresh=1][&download=1][&seed=2026]`) |

### Embedded 5-Tab Web Console Security Headers & Strict CSP Contract

`veriboot-ctl serve` embeds `go/internal/webui/static/{index.html,app.css,app.js}` via `//go:embed static/*` and serves `/`, `/app.css`, and `/app.js` with strict air-gapped defense-in-depth headers:

- `Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'self'`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`

Standalone HTML compliance dossiers served by `/api/v1/control/dossier?format=html` emit `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` so exported single-file reports render cleanly offline with zero script execution.

Static asset invariants enforced by `make check-web` and CI (`web-console` job):
- All 5 accessible WAI-ARIA tabs present (`BOOT CHAIN & TPM 2.0`, `CLASSIFIED FLEET (16 NODES) & REMEDIATION`, `EPT / IOMMU & PCIe DMAR`, `DICE IDENTITY & CVM ENCLAVE`, `SBOM & HEX FORENSICS`).
- Zero external CDNs, zero Google Fonts, zero external `https?://` URLs (only the W3C SVG DOM namespace URI `http://www.w3.org/2000/svg` in `app.js`).
- Zero XSS sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `new Function`).
- Zero inline `style=` or `on*=` attributes in `index.html` and zero `.style.` DOM mutations in `app.js`.
- Every `byId(...)` reference in `app.js`, every `aria-labelledby`, every `aria-controls`, and every `<label for="...">` resolves to a unique ID in `index.html`.

---

## 3. Cryptographic Primitives, 12-Scenario Matrix & 16-Node Fleet Topology

### 3.1 Silicon-to-Cloud Cryptographic Formats (`tpm2-core` `#![no_std]` & `firmware-audit`)

| Primitive / Format | Crate | Specification & Properties |
|---|---|---|
| `TPMS_ATTEST` / `TpmQuote` | `tpm2-core` (`#![no_std]`) | `174 B` body + `64 B` Ed25519 sig = `238 B`; magic `0xFF544347`, type `0x8018`; constant-time 32B verifier nonce; dual-bank SHA-256 + SHA-384 PCR composites |
| TCG DICE Identity Chain | `tpm2-core` (`#![no_std]`) | Pure `#![no_std]` RFC 5869 HKDF-SHA256 deriving silicon `DeviceIdKey` from `UDS` (`ZeroizeOnDrop`) + cascading `CDI_0 -> CDI_1 -> CDI_2` (`L0-SRTM-PEI`, `L1-DXE-OPROM-BOOT`, `L2-KERNEL-INITRAMFS`) + chained Ed25519 `AliasKey` certs; 1-bit tamper causes deterministic `DiceIdentityDrift` |
| Post-Quantum Hybrid EK (`MakeCredential` / `ActivateCredential`) | `tpm2-core` (`#![no_std]`) | NIST FIPS 203 `ML-KEM-1024` (`1568 B` EK / `1568 B` CT) + `X25519` (`32 B`) Dual-PRF (`SHA-256 + BLAKE3`) + `ChaCha20-Poly1305` with `aik_name = SHA-256("TPM2-AIK-NAME" \|\| aik_pub)` AAD; blocks spoofed/MitM AIKs (`CredentialActivationFailed`) and provisions post-attestation quantum-safe 256-bit session keys |
| Persistent Monotonic NV & Compound `PolicyPCR + PolicyNV` | `tpm2-core` (`#![no_std]`) | Persistent NV counters (`NV_IDX_BOOT_EPOCH=0x01400001`, `NV_IDX_MIN_SVN=0x01400002`, `NV_IDX_POLICY_EPOCH=0x01400003`) surviving `reset_reboot`, rejecting decrement (`NvRollbackRejected`), bound into compound `NvSealedBlob` enforcing both PCR equality and `live_nv >= min_required_nv` |
| `TCG_PCR_EVENT2` Binary Log | `tpm2-core` (`#![no_std]`) | Bounds-checked little-endian binary codec replayed from zero-initialized PCR banks and matched in constant time against hardware-signed `TpmQuote` |
| `FVH1` SPI-Flash, Secure Boot & Isolation | `firmware-audit` | Magic `"FVH1"`, IEEE CRC-32 header, Ed25519 `PK -> KEK -> db` chain + `dbx` revocations + `min_svn` + Golden byte diff + trailing padding Shannon entropy ($H > 7.2$ b/B) + 5-domain Stage-2 EPT/IOMMU/SMM isolation proof |
| ACPI DMAR, PCIe ACS & Boot Guard | `firmware-audit` | Audits ACPI DMAR units & interrupt remapping, PCIe Bus-Master/ACS/IOMMU/hotplug/Option-ROM signatures, and Boot Guard `Profile-0..5` fuses + NV monotonic epoch |
| Confidential VM (`SEV-SNP` / `Intel TDX`) | `firmware-audit` | Strict Ed25519 VCEK verification + constant-time 64B `REPORT_DATA` nonce + SHA-384 launch measurement + TCB (`bootloader`/`tee`/`microcode`) SVN floors + `DEBUG_ALLOWED` rejection |
| Signed Firmware SBOM & Forensic Hex Diff | `firmware-audit` | Canonical `veriboot-sbom-v2` manifest signed with endorsed Ed25519 `db` key + side-by-side `HexDiffHunk` (`OFFSET \| GOLDEN \| OBSERVED \| XOR`) pinpointing exact byte/bit mutations |
| Transparency Ledger | `veriboot-core` | RFC 6962 BLAKE3 Merkle Tree (`0x00 \|\| leaf`, `0x01 \|\| L \|\| R`) + Ed25519 Signed Tree Head (STH) + inclusion & append-only consistency proofs |

### 3.2 Zero-Trust Admission Policy Profiles (`3`)

| Profile ID | Min Score | Mandatory Gates |
|---|---|---|
| `CLASSIFIED_TOP_SECRET` | `100` | All 14 gates: TPM Quote, EventLog Replay, PQ EK Activation, DICE Identity, NV Anti-Rollback, Compound `PolicyPCR+PolicyNV` Unseal, Secure Boot, Golden SPI, EPT/IOMMU/SMM Isolation, ACPI DMAR/PCIe ACS, Boot Guard Profile-5, CVM SEV-SNP/TDX, Signed SBOM, Min Score |
| `CONFIDENTIAL_CLOUD` | `90` | 10 gates: TPM Quote, EventLog Replay, PQ EK Activation, DICE Identity, Secure Boot, EPT/IOMMU/SMM Isolation, ACPI DMAR/PCIe ACS, CVM SEV-SNP/TDX, Signed SBOM, Min Score |
| `STANDARD_ENTERPRISE` | `80` | 7 gates: TPM Quote, EventLog Replay, NV Anti-Rollback, Secure Boot, Golden SPI, Signed SBOM, Min Score |

### 3.3 Built-In Hardware-Assurance Scenarios (`12`)

| # | Scenario Slug | Score | Verdict (`CLASSIFIED_TOP_SECRET`) | Primary Detection Vector |
|---|---|---|---|---|
| 1 | `healthy-measured-boot` | `100` | `ADMITTED` | All 14 silicon-to-cloud gates verified; PQ session key provisioned |
| 2 | `evil-maid-spi-patch` | `45` | `QUARANTINED` | 1-bit SPI patch in `vmlinuz-veriboot` (`PCR[8]` diff, `HexDiffHunk`, DICE `L2` drift, PolicyPCR denied) |
| 3 | `rogue-unsigned-dxe` | `45` | `QUARANTINED` | Injected unsigned `evil_dxe_hook.efi` (`SB_UNSIGNED_MODULE`, `PCR[0]` diff, DICE `L1..L2` drift) |
| 4 | `dbx-rollback-attack` | `10` | `QUARANTINED` | Signed bootloader revoked in `dbx` + `SVN < min_svn` (`SB_REVOKED_DBX`, `SB_SVN_ROLLBACK`, `PCR[4]` diff) |
| 5 | `smm-iommu-dma-breach` | `0` | `QUARANTINED` | Unlocked SMM `D_LCK`/`TSEG`, RWX SMRAM, 2x DMA IOMMU overlaps, high-entropy (`>7.2 b/B`) flash padding |
| 6 | `eventlog-spoof-desync` | `10` | `QUARANTINED` | Forged clean OS event log vs tampered `DxeCore.efi` hardware PCR (`SPOOF_DESYNC_DETECTED` on `PCR[0]`) |
| 7 | `pcie-dma-acs-bypass` | `0` | `QUARANTINED` | Disabled ACPI DMAR/IR, unmapped PCIe bus-master, ACS disabled, hotplug DMA exposed, unsigned Option-ROM |
| 8 | `bootguard-profile-downgrade` | `30` | `QUARANTINED` | Boot Guard downgraded to `Profile-0`, unlocked OTP fuses, hardware NV monotonic rollback (`2 < 5`, `DENIED_NV_ROLLBACK`) |
| 9 | `cvm-debug-enclave-leak` | `0` | `QUARANTINED` | Confidential VM `DEBUG_ALLOWED=true`, stale TCB microcode SVN, SHA-384 launch measurement mismatch |
| 10 | `dice-cdi-identity-drift` | `45` | `QUARANTINED` | 1-bit patch in `PeiCore.efi` cascading across TCG DICE `CDI_0 -> CDI_1 -> CDI_2` & `AliasKey_0..2` |
| 11 | `fake-aik-mitm-spoof` | `65` | `QUARANTINED` | Software MitM presenting forged AIK caught by PQ `ML-KEM-1024 + X25519` `ActivateCredential` (`REJECTED_FAKE_AIK`) |
| 12 | `supply-chain-multi-fault` | `0` | `QUARANTINED` | Compound multi-vector breach: unsigned Option-ROM, high-entropy flash blob, IOMMU overlap, stale CVM TCB |

### 3.4 16-Node Multi-Zone Classified Bare-Metal Fleet (`POST /api/v1/fleet/attest`)

Default `fleet_size = 16` across 4 security zones (`5/16 ADMITTED`, `11/16 QUARANTINED`; `fleet_size = 8` also supported for v1 backwards compatibility):
- **`DC-EAST`** (`enclave-01..04`): `healthy-measured-boot` (x2), `evil-maid-spi-patch`, `rogue-unsigned-dxe`
- **`DC-WEST`** (`enclave-05..08`): `healthy-measured-boot`, `dbx-rollback-attack`, `smm-iommu-dma-breach`, `eventlog-spoof-desync`
- **`AIRGAP-EU`** (`enclave-09..12`): `healthy-measured-boot`, `pcie-dma-acs-bypass`, `bootguard-profile-downgrade`, `cvm-debug-enclave-leak`
- **`SAT-OT-EDGE`** (`enclave-13..16`): `healthy-measured-boot`, `dice-cdi-identity-drift`, `fake-aik-mitm-spoof`, `supply-chain-multi-fault`

---

## 4. Detailed Endpoint Payloads (`snake_case` JSON)

### 4.1 `GET /health` & `GET /api/v1/health`

Response (`200 OK`, `HealthResponse`):
```json
{
  "status": "ok",
  "service": "veriboot-core",
  "version": "2.0.0",
  "author": "LIMITLESS (Barbu Mario-Mihael)",
  "tpm_firmware_version": "0x0002000000010038",
  "pcr_selection_mask": 919,
  "pcr_selection_indices": [0, 1, 2, 4, 7, 8, 9],
  "scenarios_available": 12,
  "scenario_count": 12,
  "fleet_nodes_configured": 16,
  "policy_profiles": ["CLASSIFIED_TOP_SECRET", "CONFIDENTIAL_CLOUD", "STANDARD_ENTERPRISE"],
  "pq_ek_algorithm": "ML-KEM-1024+X25519+ChaCha20Poly1305",
  "ledger_tree_size": 16,
  "ledger_root_hash": "<64-hex BLAKE3 RFC 6962 Merkle root>",
  "ledger_signer_public_key": "<64-hex Ed25519 verifying key>",
  "uptime_secs": 12
}
```

### 4.2 `GET /api/v1/scenarios`

Response (`200 OK`, `ScenariosListResponse`):
```json
{
  "count": 12,
  "scenarios": [
    {
      "id": "healthy-measured-boot",
      "title": "Healthy Measured Boot Baseline",
      "description": "...",
      "expected_decision": "ADMITTED",
      "expected_score": 100,
      "threat_vector": "NONE_BASELINE"
    }
  ]
}
```

### 4.3 `GET /api/v1/policies`

Response (`200 OK`):
```json
{
  "profiles": [
    {
      "id": "CLASSIFIED_TOP_SECRET",
      "name": "Classified Top Secret (Full Silicon-to-Cloud)",
      "description": "...",
      "min_score": 100,
      "required_rules": [
        "TPM_QUOTE_VERIFIED", "EVENT_LOG_REPLAY_MATCHED", "PQ_EK_CREDENTIAL_ACTIVATED",
        "DICE_IDENTITY_VERIFIED", "NV_ANTI_ROLLBACK_VERIFIED", "POLICY_PCR_NV_UNSEALED",
        "SECURE_BOOT_VERIFIED", "GOLDEN_SPI_INTEGRITY", "ISOLATION_SMM_EPT_IOMMU",
        "ACPI_DMAR_PCIE_ACS_CLEAN", "BOOT_GUARD_PROFILE_5", "CVM_ENCLAVE_ATTESTED",
        "SIGNED_SBOM_VERIFIED", "MIN_ASSURANCE_SCORE"
      ]
    }
  ]
}
```

### 4.4 `POST /api/v1/attest/scenario`

Request (`AttestScenarioRequest`):
```json
{
  "scenario_id": "dice-cdi-identity-drift",
  "seed": 2026,
  "nonce_hex": "<optional 64-char hex (32-byte verifier nonce)>",
  "simulate_nonce_replay": false,
  "policy_profile": "CLASSIFIED_TOP_SECRET"
}
```

Response (`200 OK`, `ScenarioAttestationReport` — preserves every v1 field + v2 Silicon-to-Cloud fields):
```json
{
  "attestation_id": "att-000001",
  "timestamp": "2026-12-14T05:20:00Z",
  "node_id": "lab-dice-cdi-identity-drift",
  "zone": "LAB-EVAL",
  "scenario_id": "dice-cdi-identity-drift",
  "scenario_title": "...",
  "scenario_description": "...",
  "seed": 2026,
  "decision": "QUARANTINED",
  "assurance_score": 45,
  "firmware_assurance_score": 45,
  "firmware_verdict": "COMPROMISED",
  "denial_reasons": ["..."],
  "policy_profile": "CLASSIFIED_TOP_SECRET",
  "policy_evaluation": {
    "profile": "CLASSIFIED_TOP_SECRET",
    "passed": false,
    "decision": "QUARANTINED",
    "min_score": 100,
    "observed_score": 45,
    "rules_total": 14,
    "rules_passed": 9,
    "rules_failed": 5,
    "failed_rule_ids": ["DICE_IDENTITY_VERIFIED", "POLICY_PCR_NV_UNSEALED", "SECURE_BOOT_VERIFIED", "GOLDEN_SPI_INTEGRITY", "MIN_ASSURANCE_SCORE"],
    "rules": [
      { "rule_id": "DICE_IDENTITY_VERIFIED", "label": "TCG DICE Layered Identity", "passed": false, "required": true, "severity": "CRITICAL", "detail": "..." }
    ]
  },
  "tpm_quote": { "...": "v1 TpmQuoteSummary preserved verbatim" },
  "policy_seal": { "...": "v1 PolicySealSummary preserved verbatim" },
  "nv_policy": {
    "nv_anti_rollback_ok": true,
    "compound_policy_unsealed": false,
    "status": "DENIED_PCR_MISMATCH",
    "nv_index_hex": "0x01400003",
    "boot_epoch": 1,
    "min_svn_counter": 3,
    "policy_epoch": 5,
    "expected_nv_epoch": 5,
    "observed_nv_epoch": 5,
    "counters": [{ "index": 20971521, "index_hex": "0x01400001", "label": "boot-epoch", "value": 1 }],
    "unsealed_key_fingerprint_hex": null,
    "error": "..."
  },
  "dice_report": {
    "verified": false,
    "status": "IDENTITY_DRIFT_DETECTED",
    "device_id_pub_hex": "<64-hex>",
    "leaf_alias_pub_hex": "<64-hex>",
    "leaf_cdi_fingerprint_hex": "<64-hex>",
    "layers_verified": 3,
    "drifted_layers": ["L0-SRTM-PEI", "L1-DXE-OPROM-BOOT", "L2-KERNEL-INITRAMFS"],
    "layers": [
      {
        "layer_index": 0, "layer_name": "L0-SRTM-PEI", "svn": 3,
        "fw_digest_sha256_hex": "<64-hex>", "cdi_fingerprint_hex": "<64-hex>", "golden_cdi_fingerprint_hex": "<64-hex>",
        "issuer_pub_hex": "<64-hex>", "alias_pub_hex": "<64-hex>", "golden_alias_pub_hex": "<64-hex>",
        "signature_hex": "<128-hex>", "fw_digest_matches": false, "cdi_matches": false, "alias_key_matches": false
      }
    ],
    "error": "..."
  },
  "pq_ek_activation": {
    "algorithm": "ML-KEM-1024+X25519+ChaCha20Poly1305",
    "verified": true,
    "status": "ACTIVATED",
    "fake_aik_simulated": false,
    "ek_fingerprint_hex": "<64-hex>",
    "ml_kem_ek_bytes": 1568,
    "ml_kem_ciphertext_bytes": 1568,
    "x25519_pub_bytes": 32,
    "bound_aik_name_hex": "<64-hex>",
    "challenge_matched": true,
    "session_key_provisioned": false,
    "session_key_fingerprint_hex": null,
    "session_confirmation_tag_hex": null,
    "error": null
  },
  "event_log_replay": { "...": "v1 EventLogReplaySummary preserved verbatim" },
  "pcr_comparison": [ "...": "v1 PCR[0,1,2,4,7,8,9] golden-vs-live rows" ],
  "diverged_pcrs": [0],
  "secure_boot": { "...": "v1 SecureBootReport preserved verbatim" },
  "isolation": { "...": "v1 IsolationAuditReport preserved verbatim" },
  "acpi_pcie_report": {
    "passed": true, "dmar_units_checked": 2, "dmar_active_count": 2, "pcie_devices_checked": 3,
    "boot_guard_profile": "VERIFIED_AND_MEASURED", "boot_guard_profile_code": 5,
    "boot_guard_locked": true, "nv_epoch_ok": true,
    "boot_guard": { "verified_boot_enabled": true, "measured_boot_enabled": true, "enforcement_profile": "VERIFIED_AND_MEASURED", "fused_locked": true, "min_nv_epoch": 5, "observed_nv_epoch": 5 },
    "dmar_units": [{ "unit_id": "DMAR0-ROOT", "dmar_enabled": true, "interrupt_remapping": true, "covered_bdf_devices": ["01:00.0"] }],
    "pcie_devices": [{ "bdf": "01:00.0", "name": "NVMe-Boot", "vendor_id": 5197, "device_id": 43016, "bus_master_enabled": true, "acs_enabled": true, "hotplug_exposed": false, "option_rom_present": true, "option_rom_signed": true, "iommu_mapped": true }],
    "violations": []
  },
  "cvm_report": {
    "passed": true, "architecture": "SEV_SNP", "chip_id_hex": "<hex>",
    "signature_valid": true, "nonce_matched": true, "measurement_matched": true, "tcb_compliant": true, "debug_disabled": true,
    "policy_debug_allowed": false, "policy_migrate_ma": false, "policy_smt_allowed": false,
    "tcb_bootloader_svn": 4, "tcb_tee_svn": 6, "tcb_microcode_svn": 18,
    "launch_measurement_hex": "<96-hex>", "expected_measurement_hex": "<96-hex>",
    "report_data_nonce_hex": "<128-hex>", "vcek_pub_key_hex": "<64-hex>", "violations": []
  },
  "sbom_summary": {
    "schema": "veriboot-sbom-v2", "author": "LIMITLESS (Barbu Mario-Mihael)", "platform_id": "...",
    "component_count": 7, "verified_components": 6, "failed_components": 1,
    "image_sha256_hex": "<64-hex>", "image_blake3_hex": "<64-hex>",
    "signer_key_id": "veriboot-db-prod-2026", "signature_verified": true
  },
  "hex_diffs": [
    {
      "module_name": "PeiCore.efi", "start_offset": 16, "first_diff_offset": 36,
      "golden_hex": "...", "observed_hex": "...", "xor_delta_hex": "...",
      "changed_bytes": 1, "changed_bits": 1, "formatted_dump": "OFFSET | GOLDEN | OBSERVED | XOR ..."
    }
  ],
  "padding_entropy": { "...": "v1 PaddingEntropyReport" },
  "golden_diff": { "...": "v1 GoldenDiffReport" },
  "findings": [ "...": "AuditFinding list" ],
  "image_meta": { "...": "FirmwareImageMeta" },
  "ledger_receipt": { "...": "LedgerSealReceipt" }
}
```

### 4.5 `POST /api/v1/fleet/attest` & `POST /api/v1/attest/fleet`

Request (`AttestFleetRequest`, all fields optional):
```json
{
  "seed": 2026,
  "policy_profile": "CLASSIFIED_TOP_SECRET",
  "fleet_size": 16
}
```

Response (`200 OK`, `FleetAttestationReport`):
Includes all v1 fields (`fleet_run_id`, `seed`, `generated_at`, `total_nodes`, `admitted_count`, `quarantined_count`, `fleet_assurance_avg`, `golden_composite_sha256_hex`, `golden_composite_sha384_hex`, `nodes`, `ledger_sth`) plus v2 fields: `policy_profile`, `fleet_size`, `zones: [{zone, total, admitted, quarantined, avg_score}]`, and per-node v2 flags (`policy_profile`, `policy_passed`, `dice_verified`, `pq_ek_verified`, `pq_session_provisioned`, `cvm_verified`, `acpi_pcie_clean`, `nv_anti_rollback_ok`, `remediation_plan`).

### 4.6 `POST /api/v1/remediate/fleet` & `POST /api/v1/remediate/node`

- **`POST /api/v1/remediate/fleet`** request: `{seed?, policy_profile?, fleet_size?}` → `FleetRemediationReport`:
  `{remediation_run_id, seed, policy_profile, fleet_size, generated_at, before_admitted, before_quarantined, before_avg_score, after_admitted, after_quarantined, after_avg_score, remediated_nodes, pq_sessions_reprovisioned, all_dice_verified, all_nv_policy_unsealed, zones_before, zones_after, node_results: [NodeRemediationReport], before_fleet, after_fleet, ledger_sth}`.
- **`POST /api/v1/remediate/node`** request: `{node_id?, scenario_id, seed?, policy_profile?}` → `NodeRemediationReport`:
  `{node_id, zone, initial_scenario_id, policy_profile, remediated, before_decision, after_decision, before_score, after_score, pq_session_provisioned, pq_session_fingerprint_hex, dice_verified_after, nv_policy_unsealed_after, actions: [{step, action_code, target, description, verified}], before_attestation, after_attestation}`.

### 4.7 `GET /api/v1/sbom/{scenario_id}[?seed=2026]`

Response (`200 OK`, `SbomEndpointResponse`):
```json
{
  "scenario_id": "evil-maid-spi-patch",
  "seed": 2026,
  "sbom": {
    "schema": "veriboot-sbom-v2",
    "author": "LIMITLESS (Barbu Mario-Mihael)",
    "platform_id": "VERIBOOT-X86_64-Q35-TPM2",
    "min_security_version": 3,
    "image_size_bytes": 6240,
    "image_sha256_hex": "<64-hex>",
    "image_blake3_hex": "<64-hex>",
    "secure_boot_passed": false,
    "components": [
      {
        "guid_hex": "<32-hex>", "name": "vmlinuz-veriboot", "stage": "OsKernel",
        "pcr_target": 8, "security_version": 3, "size_bytes": 512,
        "sha256_hex": "<64-hex>", "sha384_hex": "<96-hex>", "blake3_hex": "<64-hex>",
        "shannon_entropy": 4.215, "signer_key_id": "veriboot-db-prod-2026", "verdict": "INVALID_SIGNATURE"
      }
    ],
    "signer_key_id": "veriboot-db-prod-2026",
    "signer_pub_key": "<64-hex>",
    "signature": "<128-hex>"
  },
  "signature_verified": true,
  "hex_diffs": [ "...": "HexDiffHunk[]" ],
  "author": "LIMITLESS (Barbu Mario-Mihael)"
}
```

### 4.8 `POST /api/v1/audit/custom-spi`

Request (`CustomSpiAuditRequest`, max `256 KiB` decoded bytes):
```json
{
  "spi_image_hex": "46564831...",
  "policy_profile": "CLASSIFIED_TOP_SECRET",
  "expected_nv_epoch": 5,
  "seed": 2026
}
```

Response (`200 OK`, `CustomSpiAuditResponse`):
```json
{
  "verdict": "COMPROMISED",
  "decision": "QUARANTINED",
  "assurance_score": 25,
  "bytes_inspected": 134,
  "golden_bytes": 6240,
  "valid_fvh1_header": false,
  "diff_hunk_count": 1,
  "total_changed_bytes": 6235,
  "total_changed_bits": 24120,
  "max_padding_entropy": 6.412,
  "findings": [ "...": "AuditFinding[]" ],
  "hex_diffs": [ "...": "HexDiffHunk[]" ],
  "policy_profile": "CLASSIFIED_TOP_SECRET",
  "author": "LIMITLESS (Barbu Mario-Mihael)"
}
```

### 4.9 `GET /api/v1/ledger/verify`, `POST /api/v1/reset`, `GET /api/v1/stream`, `/api/v1/control/*`

- **`GET /api/v1/ledger/verify`**: `{valid, tree_size, root_hash, signer_public_key_hex, signature_hex, signature_valid, merkle_root_valid, all_inclusion_proofs_valid, consistency_valid, verified_entries, sth_checkpoints_verified, latest_entries, timestamp, error}`.
- **`POST /api/v1/reset`**: `{reset, message, ledger_tree_size, ledger_root_hash, timestamp}`.
- **`GET /api/v1/stream`** (SSE events: `attest`, `fleet`, `quarantine`, `remediate`, `ledger`): `{seq, event_type, timestamp, node_id, zone, scenario_id, decision, assurance_score, summary, ledger_tree_size, ledger_root_hash}`.
- **`GET /api/v1/control/status`** (Go `veriboot-ctl`): `{status, author, platform, control_plane, version, go_version, engine_url, engine_healthy, engine?, cached_fleet?}`.
- **`GET /api/v1/control/dossier?format=html|md|json[&refresh=1][&download=1][&seed=2026]`** (Go `veriboot-ctl`).

---

## 5. Error Envelopes

- **Rust `veriboot-core` (`400 Bad Request` / `500 Internal Server Error`):**
  `{"code": "UNKNOWN_SCENARIO | UNKNOWN_POLICY_PROFILE | INVALID_FLEET_SIZE | INVALID_NONCE_HEX | INVALID_SPI_HEX", "error": "<detail>"}`
- **Go `veriboot-ctl` (`400` / `502` / `503`):**
  `{"error": "<code>", "message": "<detail>"}`
