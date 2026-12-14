![VeriBoot-TPM Emblem](assets/emblem.jpg)

# VERIBOOT-TPM (v2.0.0)

**Author:** LIMITLESS (Barbu Mario-Mihael)

**Polyglot Rust `#![no_std]` + Go Silicon-to-Cloud Hardware Assurance, Confidential Computing & Fleet Remote-Attestation Platform — uniting TCG DICE Silicon Identity, NIST FIPS 203 Post-Quantum Hybrid EK (`ML-KEM-1024 + X25519`), Persistent Monotonic NV & Compound `PolicyPCR + PolicyNV` Sealing, UEFI Secure Boot (`PK/KEK/db/dbx`), ACPI DMAR / PCIe ACS / Boot Guard Profile-5, Confidential VM (`AMD SEV-SNP` / `Intel TDX`), Signed Firmware SBOM (`veriboot-sbom-v2`), Forensic Hex-Diffing, Closed-Loop Autonomous Fleet Remediation, RFC 6962 BLAKE3/Ed25519 Transparency Ledger & 5-Tab Dark-Ops Web Console.**

> **100% Defensive Hardware, Firmware & Confidential-Computing Scope:** `veriboot-tpm` is built exclusively for defensive hardware root-of-trust verification, TPM 2.0 measured boot, UEFI Secure Boot & anti-rollback enforcement, SMM/EPT/IOMMU/PCIe-DMAR isolation auditing, Confidential VM attestation, and closed-loop bare-metal fleet remediation over **deterministic synthetic `FVH1` firmware volumes, synthetic page tables/PCIe topologies, and an emulated `#![no_std]` TPM 2.0** — **zero offensive bootkits, zero rootkits, zero exploits, and zero live host/firmware mutation**.

---

## v2.0.0 Silicon-to-Cloud Architecture

`veriboot-tpm` v2.0.0 pairs a 3-crate `#![forbid(unsafe_code)]` Rust workspace (**`veriboot-core`** = strict `#![no_std]` `tpm2-core` + `firmware-audit` + Zero-Trust Policy Engine + Closed-Loop Autonomous Remediation + RFC 6962 BLAKE3/Ed25519 Transparency Ledger + 15-route Axum HTTP/SSE daemon) with a zero-dependency, zero-CGo pure-Go Distributed Fleet Relying Party (**`veriboot-ctl`** = Rust process supervisor + 12-scenario concurrent `crypto/rand` challenge-nonce stress verifier + compliance dossier generator + embedded 5-Tab WAI-ARIA Dark-Ops Web Console) across a typed loopback HTTP/JSON + unbuffered SSE IPC contract (full spec in [`proto/protocol.md`](proto/protocol.md)):

```text
  Security Architect Browser (http://127.0.0.1:8666) / Relying-Party CLI (`veriboot-ctl` v2.0.0)
                                             │
                                             ▼
  +----------------------------------------------------------------------------------------------+
  |  Go Fleet Relying Party :: `veriboot-ctl`  (go/ — go 1.24, 0 external deps, CGO_ENABLED=0)   |
  |                                                                                              |
  |  +---------------------------------------+  +---------------------------------------------+  |
  |  | Embedded 5-Tab Dark-Ops Web Console   |  | Fleet Relying Party & Nonce Stress Gate     |  |
  |  | (//go:embed static/*, zero-CDN,       |  | - Managed Rust EngineProcess supervisor     |  |
  |  |  zero-innerHTML XSS-free DOM,         |  |   (stderr VERIBOOT_LISTEN=<addr> sync)      |  |
  |  |  strict CSP / nosniff / DENY):        |  | - 16-Node 4-Zone Fleet + Closed-Loop        |  |
  |  |  1. Boot Chain & TPM 2.0 PCR Diff SVG |  |   Remediation (`5/16 -> 16/16 ADMITTED`)    |  |
  |  |  2. 16-Node Fleet & Remediation       |  | - 12-Scenario + Replay crypto/rand 32B      |  |
  |  |  3. EPT/IOMMU & PCIe DMAR SVG Map     |  |   nonce stress (0 false admissions)         |  |
  |  |  4. TCG DICE & CVM Enclave (SEV/TDX)  |  | - Custom SPI-Flash Hex Audit + Signed SBOM  |  |
  |  |  5. Signed SBOM & Forensic Hex Diffs  |  +----------------------+----------------------+  |
  |  +-------------------+-------------------+                         |                         |
  |                      +----------------------+----------------------+                         |
  |  +------------------------------------------v---------------------------------------------+  |
  |  | Compliance Dossier Generator (ASCII | GFM Markdown | JSON | Standalone Dark-Ops HTML)  |  |
  |  | Control API: /api/v1/control/status, /api/v1/control/dossier, Unbuffered SSE Flusher   |  |
  |  +------------------------------------------+---------------------------------------------+  |
  +---------------------------------------------|------------------------------------------------+
                                                |
                        Loopback HTTP/1.1 JSON + Unbuffered SSE (15 endpoints)
                                                |
  +---------------------------------------------v------------------------------------------------+
  |  Rust 3-Crate Workspace :: `veriboot-core` v2.0.0  (rust/ — #![forbid(unsafe_code)])         |
  |                                                                                              |
  |  +-----------------------------------------+  +-------------------------------------------+  |
  |  | `crates/tpm2-core` (#![no_std], 59)     |  | `crates/firmware-audit` (68 tests)        |  |
  |  | - TCG DICE: UDS->DeviceID->CDI_0..2->   |  | - `FVH1` SPI-Flash + IEEE CRC-32 codec    |  |
  |  |   AliasKey (HKDF-SHA256 + Ed25519)      |  | - UEFI Secure Boot PK->KEK->db + dbx +    |  |
  |  | - Post-Quantum Hybrid EK (FIPS 203      |  |   monotonic anti-rollback `min_svn`       |  |
  |  |   ML-KEM-1024 + X25519 + ChaCha20)      |  | - SMM D_LCK/TSEG + 5-Domain EPT/IOMMU W^X |  |
  |  |   MakeCredential / ActivateCredential   |  | - ACPI DMAR, PCIe ACS, Option-ROM DMA &   |  |
  |  |   + PQ 256-bit Session Provisioning     |  |   Boot Guard (`Profile-0..5`) verifier    |  |
  |  | - Persistent Monotonic NV Counters &    |  | - Confidential VM (`AMD SEV-SNP` / `Intel |  |
  |  |   Compound `PolicyPCR + PolicyNV` Seal  |  |   TDX`) VCEK Ed25519, SHA-384 & TCB check |  |
  |  | - PCR[0..23] SHA-256/384, `TPMS_ATTEST` |  | - Signed Canonical SBOM (`veriboot-sbom-  |  |
  |  |   Ed25519 Quotes & `TCG_PCR_EVENT2`     |  |   v2`) & Forensic `HexDiffHunk` engine    |  |
  |  +--------------------+--------------------+  +---------------------+---------------------+  |
  |                       |                                             |                        |
  |  +--------------------v---------------------------------------------v---------------------+  |
  |  | `veriboot-core` Root Orchestrator & Ledger (`rust/src/`, 45 tests)                     |  |
  |  | - Declarative Zero-Trust Admission Policy Engine (3 profiles: 14 / 10 / 7 gates)       |  |
  |  | - 16-Node 4-Zone Classified Fleet (`DC-EAST`, `DC-WEST`, `AIRGAP-EU`, `SAT-OT-EDGE`)   |  |
  |  | - Closed-Loop Autonomous Golden Re-Flash Remediation & Fresh-Nonce PQ Re-Provisioning  |  |
  |  | - Bounded (<=256 KiB) Custom SPI Hex Audit + RFC 6962 BLAKE3/Ed25519 Ledger + Axum API |  |
  |  +----------------------------------------------------------------------------------------+  |
  +----------------------------------------------------------------------------------------------+
```

---

## Crate & Layer Breakdown (220/220 Verified Tests)

| Layer / Crate | Safety & Runtime | Key Capabilities | Verified Tests |
| :--- | :--- | :--- | :---: |
| **`crates/tpm2-core`** | Strict `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `ZeroizeOnDrop` | TCG DICE (`UDS -> DeviceID -> CDI_0..2 -> AliasKey`), Post-Quantum Hybrid EK (`ML-KEM-1024 + X25519 + ChaCha20-Poly1305`) `MakeCredential`/`ActivateCredential` & session provisioning, persistent monotonic NV counters & compound `PolicyPCR + PolicyNV` sealing, dual-bank `PCR[0..23]` SHA-256/384, `TPMS_ATTEST` Ed25519 Quotes, `TCG_PCR_EVENT2` replay | **59** (6 unit, 52 integration, 1 doc) |
| **`crates/firmware-audit`** | Pure Rust, `#![forbid(unsafe_code)]`, zero-unwrap | `FVH1` SPI-Flash binary codec + IEEE CRC-32, UEFI Secure Boot `PK->KEK->db` + `dbx` revocations + `min_svn`, SMM `D_LCK`/TSEG & 5-domain Stage-2 EPT/IOMMU `W^X` verifier, ACPI DMAR / PCIe ACS / Option-ROM DMA & Boot Guard `Profile-0..5`, Confidential VM (`AMD SEV-SNP` / `Intel TDX`) VCEK Ed25519 attestation, Signed Canonical Firmware SBOM (`veriboot-sbom-v2`), byte-level `HexDiffHunk` forensic diff & trailing flash Shannon entropy ($>7.2$ b/B) | **68** (9 unit, 58 integration, 1 doc) |
| **`veriboot-core` (v2.0.0)** | Pure Rust, `#![forbid(unsafe_code)]`, Axum 0.8 + Tokio | Declarative Zero-Trust Hardware Admission Policy Engine (3 profiles), 16-node 4-zone Classified Fleet, Closed-Loop Autonomous Golden Re-Flash Remediation (`5/16 -> 16/16 ADMITTED`, `16/16` PQ sessions), bounded (`<=256 KiB`) Custom SPI Hex Audit, RFC 6962 BLAKE3 + Ed25519 Transparency Ledger, 15 HTTP/SSE endpoints | **45** (4 unit, 40 integration, 1 doc) |
| **`veriboot-ctl` (v2.0.0)** | Pure Go `1.24`, **0 external deps**, `CGO_ENABLED=0`, 0 `-race` findings | Supervised Rust IPC lifecycle, 16-node fleet & closed-loop remediation orchestration, 12-scenario + replay `crypto/rand` challenge stress (0 false admissions), ASCII/Markdown/JSON/HTML compliance dossiers, embedded 5-Tab WAI-ARIA Dark-Ops Web Console (0 CDN, 0 XSS sinks, strict CSP) | **48** (`-race`, incl. 12 live Rust↔Go E2E) |

---

## 12-Scenario Silicon-to-Cloud Threat Matrix & Zero-Trust Policy Profiles

### Built-In Hardware-Assurance Scenarios (12)

| # | Scenario ID | Score | Verdict (`CLASSIFIED_TOP_SECRET`) | Primary Detection Vector & Hardware Controls Triggered |
| :---: | :--- | :---: | :---: | :--- |
| 1 | `healthy-measured-boot` | `100` | `ADMITTED` | All 14 Silicon-to-Cloud gates verified; Compound `PolicyPCR+PolicyNV` unsealed; PQ `ML-KEM-1024+X25519` session provisioned |
| 2 | `evil-maid-spi-patch` | `45` | `QUARANTINED` | 1-bit SPI patch in `vmlinuz-veriboot` (`0xec -> 0xed` @ `0x40`); `SB_INVALID_SIGNATURE`, `HexDiffHunk`, `PCR[8]` drift, DICE `L2` drift, `PolicyPCR` locked |
| 3 | `rogue-unsigned-dxe` | `45` | `QUARANTINED` | Injected unsigned `evil_dxe_hook.efi` (320 B); `SB_UNSIGNED_MODULE`, `GOLDEN_UNEXPECTED_MODULE`, `PCR[0]` & DICE `L1..L2` drift |
| 4 | `dbx-rollback-attack` | `10` | `QUARANTINED` | BlackLotus/CVE-2022-21894 class signed legacy bootloader (`SVN=1 < min_svn=3`); `SB_REVOKED_DBX`, `SB_SVN_ROLLBACK`, `PCR[4]` drift |
| 5 | `smm-iommu-dma-breach` | `0` | `QUARANTINED` | Unlocked `SMRAMC.D_LCK` & `TSEGMB.LOCK`, RWX SMRAM, 2x DMA IOMMU overlaps (`OsKernel` & `SecureEnclave`), `7.957 b/B` flash padding blob |
| 6 | `eventlog-spoof-desync` | `10` | `QUARANTINED` | Forged clean OS event log vs tampered `DxeCore.efi` hardware PCR (`0x00 -> 0x80` @ `0x30`); `EVENTLOG_REPLAY_DESYNC` pinpointing `PCR[0]` |
| 7 | `pcie-dma-acs-bypass` | `0` | `QUARANTINED` | Disabled ACPI DMAR & Interrupt Remapping, unmapped PCIe bus-master, ACS disabled, hot-plug Thunderbolt4 DMA exposed, unsigned Option-ROM |
| 8 | `bootguard-profile-downgrade` | `30` | `QUARANTINED` | Boot Guard degraded to `Profile-0` (unlocked OTP fuses) + hardware NV monotonic counter rollback (`2 < 5`, `DENIED_NV_ROLLBACK`) |
| 9 | `cvm-debug-enclave-leak` | `0` | `QUARANTINED` | Confidential VM `SEV-SNP` `DEBUG_ALLOWED=true`, stale TCB microcode (`SVN 12 < 18`), SHA-384 launch measurement mismatch |
| 10 | `dice-cdi-identity-drift` | `45` | `QUARANTINED` | 1-bit patch in `PeiCore.efi` (`0x7e -> 0x7f` @ `0x24`) cascading across TCG DICE `CDI_0 -> CDI_1 -> CDI_2` & `AliasKey_0..2` |
| 11 | `fake-aik-mitm-spoof` | `65` | `QUARANTINED` | Software MitM presenting forged AIK rejected by Post-Quantum `ML-KEM-1024 + X25519` `ActivateCredential` (`HARDWARE_AIK_SPOOF_DETECTED`) |
| 12 | `supply-chain-multi-fault` | `0` | `QUARANTINED` | Compound breach: unsigned `NvmeOpRom.efi`, `7.952 b/B` SPI flash blob, IOMMU DMA overlap, stale SEV-SNP microcode (`SVN 10 < 18`) |

### Declarative Zero-Trust Admission Policy Profiles (3)

| Policy Profile | Min Score | Enforced Gates |
| :--- | :---: | :--- |
| **`CLASSIFIED_TOP_SECRET`** | `100` | All **14** gates: TPM Quote, EventLog Replay, PQ EK Activation, DICE Identity, NV Anti-Rollback, Compound `PolicyPCR+PolicyNV` Unseal, Secure Boot, Golden SPI, EPT/IOMMU/SMM Isolation, ACPI DMAR/PCIe ACS, Boot Guard Profile-5, CVM SEV-SNP/TDX, Signed SBOM, Min Score |
| **`CONFIDENTIAL_CLOUD`** | `90` | **10** gates: TPM Quote, EventLog Replay, PQ EK Activation, DICE Identity, Secure Boot, EPT/IOMMU/SMM Isolation, ACPI DMAR/PCIe ACS, CVM SEV-SNP/TDX, Signed SBOM, Min Score |
| **`STANDARD_ENTERPRISE`** | `80` | **7** gates: TPM Quote, EventLog Replay, NV Anti-Rollback, Secure Boot, Golden SPI, Signed SBOM, Min Score |

---

## Live Captured Output

### 1. 16-Node Multi-Zone Fleet Attestation & 12-Scenario Nonce Stress (`fleet-demo --stress --seed 2026`)

Captured verbatim from `./go/bin/veriboot-ctl fleet-demo --stress --seed 2026`:

```text
====================================================================================================================================
  VERIBOOT-TPM v2.0 // SILICON-TO-CLOUD HARDWARE ASSURANCE, PQ-EK, DICE & FLEET ATTESTATION DOSSIER
  Author: LIMITLESS (Barbu Mario-Mihael)                Platform: VERIBOOT-TPM (veriboot-ctl v2.0.0)
  Run ID: fleet-000001        Policy: CLASSIFIED_TOP_SECRET   Seed: 2026      Generated: 2026-12-14T10:32:27Z
  Golden PCR[0,1,2,4,7,8,9] SHA-256: ad3731ef86f220d91982eacbc6493b83676667a2b6ccae1447303b64f95e3e14
====================================================================================================================================

  FLEET VERDICT: 5/16 ADMITTED | 11/16 QUARANTINED | AVG SCORE: 46.88/100 | DICE: 10/16 | PQ-EK: 15/16 | PQ-SESS: 5/16 | CVM: 14/16 | DMAR: 13/16 | NV: 15/16

  [1] MULTI-ZONE ENCLAVE ASSURANCE ROLLUPS
  ------------------------------------------------------------------------------------------------------------------------------------
  ZONE            NODES  ADMITTED  QUARANTINED   AVG SCORE
  ------------------------------------------------------------------------------------------------------------------------------------
  DC-EAST             4         2            2    72.50/100
  DC-WEST             4         1            3    30.00/100
  AIRGAP-EU           4         1            3    32.50/100
  SAT-OT-EDGE         4         1            3    52.50/100

  [2] CLASSIFIED BARE-METAL FLEET ATTESTATION MATRIX (16 NODES)
  ------------------------------------------------------------------------------------------------------------------------------------
  NODE       ZONE        SCENARIO                   DECISION    SCORE   QUOTE LOG   NV    DICE  PQ-EK CVM   DMAR  ISO   FIND
  ------------------------------------------------------------------------------------------------------------------------------------
  enclave-01 DC-EAST     healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-02 DC-EAST     healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-03 DC-EAST     evil-maid-spi-patch        QUARANTINED  45/100 PASS  PASS  PASS  FAIL  PASS  PASS  PASS  PASS     2
  enclave-04 DC-EAST     rogue-unsigned-dxe         QUARANTINED  45/100 PASS  PASS  PASS  FAIL  PASS  PASS  PASS  PASS     2
  enclave-05 DC-WEST     healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-06 DC-WEST     dbx-rollback-attack        QUARANTINED  10/100 PASS  PASS  PASS  FAIL  PASS  PASS  PASS  PASS     3
  enclave-07 DC-WEST     smm-iommu-dma-breach       QUARANTINED   0/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  FAIL     7
  enclave-08 DC-WEST     eventlog-spoof-desync      QUARANTINED  10/100 PASS  FAIL  PASS  FAIL  PASS  PASS  PASS  PASS     3
  enclave-09 AIRGAP-EU   healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-10 AIRGAP-EU   pcie-dma-acs-bypass        QUARANTINED   0/100 PASS  PASS  PASS  PASS  PASS  PASS  FAIL  PASS     8
  enclave-11 AIRGAP-EU   bootguard-profile-downg... QUARANTINED  30/100 PASS  PASS  FAIL  PASS  PASS  PASS  FAIL  PASS     2
  enclave-12 AIRGAP-EU   cvm-debug-enclave-leak     QUARANTINED   0/100 PASS  PASS  PASS  PASS  PASS  FAIL  PASS  PASS     3
  enclave-13 SAT-OT-EDGE healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-14 SAT-OT-EDGE dice-cdi-identity-drift    QUARANTINED  45/100 PASS  PASS  PASS  FAIL  PASS  PASS  PASS  PASS     2
  enclave-15 SAT-OT-EDGE fake-aik-mitm-spoof        QUARANTINED  65/100 PASS  PASS  PASS  PASS  FAIL  PASS  PASS  PASS     1
  enclave-16 SAT-OT-EDGE supply-chain-multi-fault   QUARANTINED   0/100 PASS  PASS  PASS  FAIL  PASS  FAIL  FAIL  FAIL     6
  ------------------------------------------------------------------------------------------------------------------------------------

  [3] SILICON-TO-CLOUD CRYPTOGRAPHIC SUBSYSTEMS (DICE / PQ-EK / NV / DMAR / CVM / SBOM / HEX DIFFS)
  ------------------------------------------------------------------------------------------------------------------------------------
  Zero-Trust Policy:   CLASSIFIED_TOP_SECRET   Rules: 14/14 passed (min_score=100)
  TCG DICE Identity:   VERIFIED                Layers: 3  DeviceID: 0c2aed8127467361ae2b65b1bf815...
  PQ Hybrid EK/AIK:    ACTIVATED               Suite: ML-KEM-1024+X25519+ChaCha20Poly1305 (ML-KEM=1568B, X25519=32B)
  Monotonic NV Policy: UNSEALED                boot_epoch=5 min_svn=3 policy_epoch=5 (obs=5/exp=5)
  ACPI DMAR/BootGuard: PASS                    DMAR Active: 2/2  PCIe Devices: 3  BootGuard: Profile-5 (Locked=true)
  Confidential VM:     PASS                    Arch: SEV_SNP  VCEK=true  DebugDisabled=true  TCB(BL=5,TEE=7,uCode=20)
  Signed SBOM:         PASS                    Schema: veriboot-sbom-v2  Components: 7/7 verified  Ed25519Sig=true
  Forensic Hex Diffs:  5 hunk(s) pinpointed across tampered SPI modules:
    * enclave-03 module=vmlinuz-veriboot     offset=0x0040 changed=1B/1bits golden=6096e370bdc47497ec910... observed=6096e370bdc47497ed910... xor=000000000000000001000...
    * enclave-06 module=VeriBootLoader.efi   offset=0x0009 changed=564B/2467bits golden=455249424f4f542d53594... observed=455249424f4f542d4c454... xor=00000000000000001f1c0...
    * enclave-08 module=DxeCore.efi          offset=0x0030 changed=1B/1bits golden=d241b99a23dac72a006d2... observed=d241b99a23dac72a806d2... xor=000000000000000080000...
    * enclave-14 module=PeiCore.efi          offset=0x0024 changed=1B/1bits golden=5634403eb93a861f7e43e... observed=5634403eb93a861f7f43e... xor=000000000000000001000...
    * enclave-16 module=NvmeOpRom.efi        offset=0x0009 changed=373B/1447bits golden=455249424f4f542d53594... observed=455249424f4f542d554e5... xor=000000000000000006171...

  [4] CRITICAL & HIGH HARDWARE-ASSURANCE FINDINGS
  ------------------------------------------------------------------------------------------------------------------------------------
  [CRITICAL] enclave-03 SB_INVALID_SIGNATURE       (-35 pts) vmlinuz-veriboot :: module `vmlinuz-veriboot` failed strict Ed25519 signature verification against `veriboot-db-prod-2026`
  [HIGH    ] enclave-03 GOLDEN_PAYLOAD_PATCH       (-20 pts) vmlinuz-veriboot :: module `vmlinuz-veriboot` (OsKernel) diverged from Golden Manifest at payload offset 0x40 (expected 0xec, got 0xed; 1 byte(s), 1 bit(s) modified)
  [CRITICAL] enclave-04 SB_UNSIGNED_MODULE         (-35 pts) evil_dxe_hook.efi :: unsigned DxeDriver module `evil_dxe_hook.efi` has no valid Ed25519 Secure Boot signature
  [HIGH    ] enclave-04 GOLDEN_UNEXPECTED_MODULE   (-20 pts) evil_dxe_hook.efi :: unexpected DxeDriver module `evil_dxe_hook.efi` (320 bytes) absent from Golden Manifest
  [CRITICAL] enclave-06 SB_REVOKED_DBX             (-35 pts) VeriBootLoader.efi :: module `VeriBootLoader.efi` matched revocation database dbx (CVE-2022-21894 / BlackLotus-class revoked signed legacy bootloader (SVN=1))
  [CRITICAL] enclave-06 SB_SVN_ROLLBACK            (-35 pts) VeriBootLoader.efi :: module `VeriBootLoader.efi` security_version 1 violates hardware min_svn 3
  [HIGH    ] enclave-06 GOLDEN_PAYLOAD_PATCH       (-20 pts) VeriBootLoader.efi :: module `VeriBootLoader.efi` (Bootloader) diverged from Golden Manifest at payload offset 0x9 (expected 0x53, got 0x4c; 564 byte(s), 2467 bit(s) modified)
  [HIGH    ] enclave-07 FLASH_PADDING_HIGH_ENTROPY (-20 pts) trailing_padding :: unreferenced SPI flash padding (4096 bytes) has high Shannon entropy 7.957 bits/byte (> 7.2), indicating a hidden encrypted or compressed blob
  [CRITICAL] enclave-07 ISO_SMM_UNLOCKED           (-35 pts) SMRAMC.D_LCK :: SMM D_LCK lock bit is clear; Ring-0 code can modify SMRAM
  [HIGH    ] enclave-07 ISO_SMM_TSEG_UNLOCKED      (-20 pts) TSEGMB.LOCK :: SMM TSEG boundary lock bit is clear; TSEG window can be relocated
  [CRITICAL] enclave-07 ISO_SMM_RWX_PRESENT        (-35 pts) SMRAM_PT_RWX :: SMM page tables report writable+executable (RWX) SMRAM frames
  [CRITICAL] enclave-07 ISO_WX_VIOLATION           (-35 pts) TSEG_SMRAM_CODE :: strict W^X violation in SmmSmram region `TSEG_SMRAM_CODE` at 0x7f000000..0x7f400000 (RWX)
  [CRITICAL] enclave-07 ISO_DOMAIN_OVERLAP         (-35 pts) KERNEL_DATA :: cross-domain physical overlap between OsKernel (`KERNEL_DATA`) and DmaDevice (`ROGUE_DMA_KERNEL_WINDOW`) at 0x11000000..0x11100000 (1048576 bytes)
  [CRITICAL] enclave-07 ISO_DOMAIN_OVERLAP         (-35 pts) ENCLAVE_TEE_VAULT :: cross-domain physical overlap between SecureEnclave (`ENCLAVE_TEE_VAULT`) and DmaDevice (`ROGUE_DMA_ENCLAVE_WINDOW`) at 0x90400000..0x90500000 (1048576 bytes)
  [CRITICAL] enclave-08 SB_INVALID_SIGNATURE       (-35 pts) DxeCore.efi :: module `DxeCore.efi` failed strict Ed25519 signature verification against `veriboot-db-prod-2026`
  [HIGH    ] enclave-08 GOLDEN_PAYLOAD_PATCH       (-20 pts) DxeCore.efi :: module `DxeCore.efi` (DxeDriver) diverged from Golden Manifest at payload offset 0x30 (expected 0x00, got 0x80; 1 byte(s), 1 bit(s) modified)
  [CRITICAL] enclave-08 EVENTLOG_REPLAY_DESYNC     (-35 pts) tcg_event_log :: claimed TCG Event Log failed PCR replay verification (1 mismatch(es); diverged registers: PCR[0])
  [CRITICAL] enclave-10 ACPI_DMAR_DISABLED         (-35 pts) DMAR1-EXTERNAL-TB4 :: ACPI DMAR unit `DMAR1-EXTERNAL-TB4` has DMA remapping disabled
  [HIGH    ] enclave-10 ACPI_INTR_REMAP_DISABLED   (-20 pts) DMAR1-EXTERNAL-TB4 :: ACPI DMAR unit `DMAR1-EXTERNAL-TB4` has Interrupt Remapping disabled
  [CRITICAL] enclave-10 PCIE_DMA_UNMAPPED          (-35 pts) 03:00.0 :: bus-mastering PCIe device 03:00.0 (Thunderbolt4 External Root Port) lacks active DMAR/IOMMU DMA remapping (iommu_mapped=true, dmar_covered=false)
  [CRITICAL] enclave-10 PCIE_HOTPLUG_DMA_EXPOSED   (-35 pts) 03:00.0 :: external hot-plug PCIe device 03:00.0 (Thunderbolt4 External Root Port) is exposed to untrusted DMA without full DMAR + IOMMU + ACS isolation
  [CRITICAL] enclave-10 PCIE_DMA_UNMAPPED          (-35 pts) 04:00.0 :: bus-mastering PCIe device 04:00.0 (Unisolated External PCIe Capture Card) lacks active DMAR/IOMMU DMA remapping (iommu_mapped=false, dmar_covered=false)
  [CRITICAL] enclave-10 PCIE_ACS_DISABLED          (-35 pts) 04:00.0 :: bus-mastering PCIe device 04:00.0 (Unisolated External PCIe Capture Card) has ACS disabled, allowing peer-to-peer DMA bypass around IOMMU isolation
  [CRITICAL] enclave-10 PCIE_HOTPLUG_DMA_EXPOSED   (-35 pts) 04:00.0 :: external hot-plug PCIe device 04:00.0 (Unisolated External PCIe Capture Card) is exposed to untrusted DMA without full DMAR + IOMMU + ACS isolation
  [CRITICAL] enclave-10 PCIE_UNSIGNED_OPROM        (-35 pts) 04:00.0 :: PCIe device 04:00.0 (Unisolated External PCIe Capture Card) (VID=0x10ee, DID=0x9038) exposes an unsigned Option-ROM
  [CRITICAL] enclave-11 BOOTGUARD_POLICY_DOWNGRADE (-35 pts) BootGuard :: hardware Boot Guard policy degraded: profile=Profile-0 (Disabled), verified=false, measured=false, fused_locked=false
  [CRITICAL] enclave-11 BOOTGUARD_NV_ROLLBACK      (-35 pts) BootGuard.NV :: hardware NV monotonic epoch rollback detected: observed 2 < required 5
  [CRITICAL] enclave-12 CVM_LAUNCH_MEASUREMENT_... (-35 pts) 8c0ad6f4b4ece8894fa... :: SEV-SNP SHA-384 launch measurement diverged from expected golden enclave digest
  [CRITICAL] enclave-12 CVM_DEBUG_ENABLED          (-35 pts) 8c0ad6f4b4ece8894fa... :: SEV-SNP guest launched with DEBUG_ALLOWED=true; hypervisor can inspect enclave RAM
  [CRITICAL] enclave-12 CVM_STALE_TCB_MICROCODE    (-35 pts) 8c0ad6f4b4ece8894fa... :: SEV-SNP silicon TCB below minimum security floor: microcode SVN 12 < 18
  [CRITICAL] enclave-14 SB_INVALID_SIGNATURE       (-35 pts) PeiCore.efi :: module `PeiCore.efi` failed strict Ed25519 signature verification against `veriboot-db-prod-2026`
  [HIGH    ] enclave-14 GOLDEN_PAYLOAD_PATCH       (-20 pts) PeiCore.efi :: module `PeiCore.efi` (PeiCore) diverged from Golden Manifest at payload offset 0x24 (expected 0x7e, got 0x7f; 1 byte(s), 1 bit(s) modified)
  [CRITICAL] enclave-15 HARDWARE_AIK_SPOOF_DETE... (-35 pts) tpm2_aik :: software MitM spoofed AIK rejected by hardware PQ MakeCredential/ActivateCredential endorsement verification
  [CRITICAL] enclave-16 SB_UNSIGNED_MODULE         (-35 pts) NvmeOpRom.efi :: unsigned OptionRom module `NvmeOpRom.efi` has no valid Ed25519 Secure Boot signature
  [HIGH    ] enclave-16 GOLDEN_PAYLOAD_PATCH       (-20 pts) NvmeOpRom.efi :: module `NvmeOpRom.efi` (OptionRom) diverged from Golden Manifest at payload offset 0x9 (expected 0x53, got 0x55; 373 byte(s), 1447 bit(s) modified)
  [HIGH    ] enclave-16 FLASH_PADDING_HIGH_ENTROPY (-20 pts) trailing_padding :: unreferenced SPI flash padding (4096 bytes) has high Shannon entropy 7.952 bits/byte (> 7.2), indicating a hidden encrypted or compressed blob
  [CRITICAL] enclave-16 ISO_DOMAIN_OVERLAP         (-35 pts) KERNEL_DATA :: cross-domain physical overlap between OsKernel (`KERNEL_DATA`) and DmaDevice (`SUPPLY_CHAIN_DMA_OVERLAP`) at 0x11200000..0x11300000 (1048576 bytes)
  [CRITICAL] enclave-16 PCIE_UNSIGNED_OPROM        (-35 pts) 01:00.0 :: PCIe device 01:00.0 (NVMe Gen4 Storage Controller) (VID=0x144d, DID=0xa80a) exposes an unsigned Option-ROM
  [CRITICAL] enclave-16 CVM_STALE_TCB_MICROCODE    (-35 pts) 8c0ad6f4b4ece8894fa... :: SEV-SNP silicon TCB below minimum security floor: microcode SVN 10 < 18

  [5] CONCURRENT CRYPTO/RAND CHALLENGE-NONCE STRESS VERIFIER (ALL 12 SCENARIOS + REPLAY)
  ------------------------------------------------------------------------------------------------------------------------------------
  Workers: 4     Challenges: 52    (Healthy: 4 | Tampered: 44 | Stale-Nonce Replay: 4 | Attack Vectors: 12)
  Throughput: 345.88 attestations/sec  |  Latency p50=10.73ms  p95=13.38ms  p99=13.61ms  max=13.64ms
  Unique 32-Byte Nonces Verified: 52/52  |  Anti-Tamper Gate: PASS (0 FALSE ADMISSIONS)

  [6] RFC 6962 BLAKE3 + ED25519 TRANSPARENCY LEDGER SEAL
  ------------------------------------------------------------------------------------------------------------------------------------
  Seal Status: VERIFIED    Tree Size: 68     Verified Leaves: 68     STH Checkpoints: 69
  Checks:      Ed25519_STH=PASS  Merkle_Root=PASS  Inclusion_Proofs=PASS  Consistency=PASS
  Merkle Root: 4b901f7be6d702665c2192892bcd30dbf0cc0ef61df367b1da8a34f0b0df58d7
  Signer Key:  0dd161ca33d563e15ff4c950f30e1bbd4ea5f19c402d93fa8956643656a38ad3
  Ed25519 Sig: 88a4c2eead75671ce5ae8f864a6081e6bcd8928c479f4ced583e3bed6330e...
====================================================================================================================================
```

### 2. Closed-Loop Autonomous Fleet Remediation (`remediate-demo --seed 2026`)

Captured verbatim from `./go/bin/veriboot-ctl remediate-demo --seed 2026` (`5/16 -> 16/16 ADMITTED`, `11/16 -> 0/16 QUARANTINED`, `100.00/100`, `16/16` PQ `ML-KEM-1024+X25519` sessions re-provisioned):

```text
====================================================================================================================================
  VERIBOOT-TPM v2.0 // SILICON-TO-CLOUD HARDWARE ASSURANCE, PQ-EK, DICE & FLEET ATTESTATION DOSSIER
  Author: LIMITLESS (Barbu Mario-Mihael)                Platform: VERIBOOT-TPM (veriboot-ctl v2.0.0)
  Run ID: fleet-000002        Policy: CLASSIFIED_TOP_SECRET   Seed: 2026      Generated: 2026-12-14T10:32:28Z
  Golden PCR[0,1,2,4,7,8,9] SHA-256: ad3731ef86f220d91982eacbc6493b83676667a2b6ccae1447303b64f95e3e14
====================================================================================================================================

  FLEET VERDICT: 16/16 ADMITTED | 0/16 QUARANTINED | AVG SCORE: 100.00/100 | DICE: 16/16 | PQ-EK: 16/16 | PQ-SESS: 16/16 | CVM: 16/16 | DMAR: 16/16 | NV: 16/16

  [0] CLOSED-LOOP AUTONOMOUS FIRMWARE REMEDIATION DELTA
  ------------------------------------------------------------------------------------------------------------------------------------
  Run ID: rem-000001        Policy: CLASSIFIED_TOP_SECRET   Remediated Nodes: 11/16
  BEFORE:  5/16 ADMITTED  |  11/16 QUARANTINED  |  AVG SCORE:  46.88/100
  AFTER:  16/16 ADMITTED  |   0/16 QUARANTINED  |  AVG SCORE: 100.00/100
  PQ ML-KEM-1024+X25519 Sessions Re-Provisioned: 16/16  |  All DICE Verified: true  |  All PolicyPCR+NV Unsealed: true
    * enclave-03 [DC-EAST    ] QUARANTINED -> ADMITTED ( 45->100) Actions: SPI_GOLDEN_REFLASH, DICE_CDI_REDERIVE, FRESH_REATTEST_PQ_SESSION
    * enclave-04 [DC-EAST    ] QUARANTINED -> ADMITTED ( 45->100) Actions: SPI_GOLDEN_REFLASH, DICE_CDI_REDERIVE, FRESH_REATTEST_PQ_SESSION
    * enclave-06 [DC-WEST    ] QUARANTINED -> ADMITTED ( 10->100) Actions: SPI_GOLDEN_REFLASH, DBX_REVOCATION_SYNC, DICE_CDI_REDERIVE, FRESH_REATTEST_PQ_SESSION
    * enclave-07 [DC-WEST    ] QUARANTINED -> ADMITTED (  0->100) Actions: SPI_GOLDEN_REFLASH, SMM_EPT_IOMMU_LOCK, FRESH_REATTEST_PQ_SESSION
    * enclave-08 [DC-WEST    ] QUARANTINED -> ADMITTED ( 10->100) Actions: SPI_GOLDEN_REFLASH, EVENTLOG_RESYNC, DICE_CDI_REDERIVE, FRESH_REATTEST_PQ_SESSION
    * enclave-10 [AIRGAP-EU  ] QUARANTINED -> ADMITTED (  0->100) Actions: ACPI_DMAR_PCIE_ACS_ENFORCE, FRESH_REATTEST_PQ_SESSION
    * enclave-11 [AIRGAP-EU  ] QUARANTINED -> ADMITTED ( 30->100) Actions: BOOTGUARD_PROFILE5_LOCK, NV_EPOCH_BUMP, FRESH_REATTEST_PQ_SESSION
    * enclave-12 [AIRGAP-EU  ] QUARANTINED -> ADMITTED (  0->100) Actions: CVM_DEBUG_DISABLE_TCB_PATCH, FRESH_REATTEST_PQ_SESSION
    * enclave-14 [SAT-OT-EDGE] QUARANTINED -> ADMITTED ( 45->100) Actions: SPI_GOLDEN_REFLASH, DICE_CDI_REDERIVE, FRESH_REATTEST_PQ_SESSION
    * enclave-15 [SAT-OT-EDGE] QUARANTINED -> ADMITTED ( 65->100) Actions: PQ_EK_AIK_REBIND, FRESH_REATTEST_PQ_SESSION
    * enclave-16 [SAT-OT-EDGE] QUARANTINED -> ADMITTED (  0->100) Actions: SPI_GOLDEN_REFLASH, SMM_EPT_IOMMU_LOCK, ACPI_DMAR_PCIE_ACS_ENFORCE, CVM_DEBUG_DISABLE_TCB_PATCH, DICE_CDI_REDERIVE, FRESH_REATTEST_PQ_SESSION

  [1] MULTI-ZONE ENCLAVE ASSURANCE ROLLUPS
  ------------------------------------------------------------------------------------------------------------------------------------
  ZONE            NODES  ADMITTED  QUARANTINED   AVG SCORE
  ------------------------------------------------------------------------------------------------------------------------------------
  DC-EAST             4         4            0   100.00/100
  DC-WEST             4         4            0   100.00/100
  AIRGAP-EU           4         4            0   100.00/100
  SAT-OT-EDGE         4         4            0   100.00/100

  [2] CLASSIFIED BARE-METAL FLEET ATTESTATION MATRIX (16 NODES)
  ------------------------------------------------------------------------------------------------------------------------------------
  NODE       ZONE        SCENARIO                   DECISION    SCORE   QUOTE LOG   NV    DICE  PQ-EK CVM   DMAR  ISO   FIND
  ------------------------------------------------------------------------------------------------------------------------------------
  enclave-01 DC-EAST     healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-02 DC-EAST     healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-03 DC-EAST     healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-04 DC-EAST     healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-05 DC-WEST     healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-06 DC-WEST     healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-07 DC-WEST     healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-08 DC-WEST     healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-09 AIRGAP-EU   healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-10 AIRGAP-EU   healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-11 AIRGAP-EU   healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-12 AIRGAP-EU   healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-13 SAT-OT-EDGE healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-14 SAT-OT-EDGE healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-15 SAT-OT-EDGE healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  enclave-16 SAT-OT-EDGE healthy-measured-boot      ADMITTED    100/100 PASS  PASS  PASS  PASS  PASS  PASS  PASS  PASS     0
  ------------------------------------------------------------------------------------------------------------------------------------

  [3] SILICON-TO-CLOUD CRYPTOGRAPHIC SUBSYSTEMS (DICE / PQ-EK / NV / DMAR / CVM / SBOM / HEX DIFFS)
  ------------------------------------------------------------------------------------------------------------------------------------
  Zero-Trust Policy:   CLASSIFIED_TOP_SECRET   Rules: 14/14 passed (min_score=100)
  TCG DICE Identity:   VERIFIED                Layers: 3  DeviceID: 0c2aed8127467361ae2b65b1bf815...
  PQ Hybrid EK/AIK:    ACTIVATED               Suite: ML-KEM-1024+X25519+ChaCha20Poly1305 (ML-KEM=1568B, X25519=32B)
  Monotonic NV Policy: UNSEALED                boot_epoch=6 min_svn=3 policy_epoch=6 (obs=6/exp=5)
  ACPI DMAR/BootGuard: PASS                    DMAR Active: 2/2  PCIe Devices: 3  BootGuard: Profile-5 (Locked=true)
  Confidential VM:     PASS                    Arch: SEV_SNP  VCEK=true  DebugDisabled=true  TCB(BL=5,TEE=7,uCode=20)
  Signed SBOM:         PASS                    Schema: veriboot-sbom-v2  Components: 7/7 verified  Ed25519Sig=true

  [4] CRITICAL & HIGH HARDWARE-ASSURANCE FINDINGS
  ------------------------------------------------------------------------------------------------------------------------------------
  (none - all fleet silicon-to-cloud hardware-assurance invariants passed cleanly)

  [6] RFC 6962 BLAKE3 + ED25519 TRANSPARENCY LEDGER SEAL
  ------------------------------------------------------------------------------------------------------------------------------------
  Seal Status: VERIFIED    Tree Size: 32     Verified Leaves: 32     STH Checkpoints: 33
  Checks:      Ed25519_STH=PASS  Merkle_Root=PASS  Inclusion_Proofs=PASS  Consistency=PASS
  Merkle Root: 068c31eae56ce8b463872fee8f8295c7efd3b582f601cebdd2a0ed1a7016f3e2
  Signer Key:  0dd161ca33d563e15ff4c950f30e1bbd4ea5f19c402d93fa8956643656a38ad3
  Ed25519 Sig: 3ffae4e85de3338197b56ef6cbf7d7bf4f7124ebb0334d04f5c863ee484a0...
====================================================================================================================================
```

---

## Quick Start

All build, `#![no_std]` checks, verification, fleet, remediation, SBOM, policy, web-security, and console workflows are defined in the root [`Makefile`](Makefile):

```bash
# Build Rust 3-crate workspace (veriboot-core) and static pure-Go CLI (veriboot-ctl)
make build

# Run full verification suite (#![no_std] + 172 Rust tests + doc check + web gate + 48 Go -race tests incl. 12 live E2E)
make test

# Run the 16-node 4-zone fleet attestation + 12-scenario concurrent crypto/rand nonce stress verifier
make fleet-demo

# Run closed-loop autonomous fleet remediation (5/16 -> 16/16 ADMITTED + 16/16 PQ sessions)
make remediate-demo

# Export & verify Signed Canonical Firmware SBOM (veriboot-sbom-v2) and rule-by-rule Zero-Trust Policy check
make sbom SCENARIO=healthy-measured-boot
make policy-check SCENARIO=fake-aik-mitm-spoof POLICY=CLASSIFIED_TOP_SECRET

# Run the air-gapped 5-tab Web Console DOM & strict CSP security gate
make check-web

# Launch the interactive 5-Tab Dark-Ops Hardware-Assurance Web Console (auto-spawns managed Rust engine)
make serve
# Open http://127.0.0.1:8666 in a browser
```

### Direct CLI Invocations

```bash
# Go Fleet Relying Party (`veriboot-ctl` v2.0.0)
./go/bin/veriboot-ctl fleet-demo --stress --seed 2026
./go/bin/veriboot-ctl remediate-demo --seed 2026
./go/bin/veriboot-ctl sbom --scenario evil-maid-spi-patch
./go/bin/veriboot-ctl policy-check --scenario fake-aik-mitm-spoof --policy CLASSIFIED_TOP_SECRET
./go/bin/veriboot-ctl audit-spi --hex <custom-fvh1-hex>
./go/bin/veriboot-ctl serve --bind 127.0.0.1:8666 --engine-bin ./rust/target/release/veriboot-core

# Rust Root-of-Trust Engine (`veriboot-core` v2.0.0)
./rust/target/release/veriboot-core scenarios
./rust/target/release/veriboot-core attest --scenario cvm-debug-enclave-leak
./rust/target/release/veriboot-core verify-ledger
```

---

## Security & Assurance Guarantees

- **Strict `#![no_std]` Post-Quantum Root-of-Trust Core:** `tpm2-core` builds and passes **59/59 tests** cleanly under `--no-default-features` (`#![no_std]` + `alloc`), including NIST FIPS 203 `ML-KEM-1024 + X25519` hybrid endorsement key activation, TCG DICE, and persistent NV compound sealing.
- **Rust Memory, Secret Hygiene & Doc Safety:** `#![forbid(unsafe_code)]` and `missing_docs = "warn"` enforced across all 3 workspace crates (`tpm2-core`, `firmware-audit`, `veriboot-core`) with `[lints.clippy]` denying `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented`, `ZeroizeOnDrop` + `[REDACTED]` `Debug` on all 6 secret types, and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` passing with **0 warnings**.
- **Zero-Dependency, Zero-CGo Go Relying Party:** `go/go.mod` targets `go 1.24` with **zero `require` statements**, **zero `panic()`** in production packages, `html/template` auto-escaping, clean `gofmt -s` / `go vet`, and static `CGO_ENABLED=0` executables.
- **Race-Free Concurrency & Live E2E Verification:** **220/220 automated tests** pass cleanly (`172` Rust: `59` `tpm2-core` + `68` `firmware-audit` + `45` `veriboot-core` with `-D warnings`; `48` Go under `-race` with 0 data races across 5 packages, including 12 live cross-language Rust↔Go E2E tests).
- **Air-Gapped, XSS-Immune 5-Tab Web Console:** Embedded via `//go:embed static/*` with **5 WAI-ARIA tabs** (228 unique HTML IDs, 205 JS refs verified), **zero external CDNs**, **zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` / `eval` / inline styles / JS `.style.` mutations** (enforced by `make check-web`), and strict response headers (`Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`).
- **Cryptographic Transparency Ledger & Dual-Language CI:** Every attestation, quarantine, and remediation verdict is sealed in an RFC 6962 BLAKE3 Merkle Tree with Ed25519 STH checkpoints and continuously checked by [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## Repository Layout

```text
veriboot-tpm/
├── README.md                              # v2.0.0 architecture, 12-scenario matrix, verbatim dossiers & quick-start
├── LICENSE                                # Proprietary Source-Available Security License (All Rights Reserved)
├── Makefile                               # Unified build, test-nostd, test, check-web, fleet-demo, remediate-demo & serve
├── .gitignore                             # Preserves assets/ & *.jpg while ignoring build artifacts
├── .github/workflows/ci.yml               # 3-job Rust (#![no_std] + workspace) + 5-Tab Web Gate + Go/E2E CI
├── assets/
│   └── emblem.jpg                         # VERIBOOT-TPM hero emblem
├── proto/
│   └── protocol.md                        # Full 15-route Rust <-> Go HTTP/SSE IPC & v2.0 binary format spec
├── rust/                                  # 3-crate `#![forbid(unsafe_code)]` Rust workspace (`veriboot-core` v2.0.0)
│   ├── Cargo.toml                         # Workspace root (veriboot-core + tpm2-core + firmware-audit)
│   ├── src/                               # Policy engine, 16-node fleet, closed-loop remediation, ledger, Axum API & CLI
│   ├── tests/{api_e2e,v2_e2e}.rs          # 40 root API/v2 E2E tests (+ 4 unit + 1 doctest = 45)
│   └── crates/
│       ├── tpm2-core/                     # Strict `#![no_std]` TPM 2.0, DICE, PQ ML-KEM-1024+X25519 EK & NV (59)
│       └── firmware-audit/                # FVH1, Secure Boot, EPT/IOMMU/SMM, DMAR/PCIe, SEV-SNP/TDX, SBOM & HexDiff (68)
└── go/                                    # `veriboot-ctl` v2.0.0 (zero-dep Go 1.24 Fleet Relying Party)
    ├── go.mod                             # Zero external dependencies
    ├── cmd/veriboot-ctl/                  # CLI (`fleet-demo`, `remediate-demo`, `sbom`, `policy-check`, `audit-spi`, `serve`) + 12 live E2E
    └── internal/
        ├── client/                        # HTTP/JSON + SSE client & managed Rust EngineProcess supervisor
        ├── relyingparty/                  # 16-node fleet, remediation & 12-scenario crypto/rand nonce stress gate
        ├── dossier/                       # ASCII, Markdown, JSON & standalone dark-ops HTML compliance dossiers
        └── webui/                         # Embedded 5-Tab WAI-ARIA SVG Hardware-Assurance Console & SSE proxy
```

---

## License

**Proprietary Source-Available License — Strict Security & Evaluation Only (All Rights Reserved).** Copyright (c) 2026 **LIMITLESS (Barbu Mario-Mihael)**. Strictly for authorized technical/security evaluation; modification, redistribution, commercial use, or resale without prior explicit written consent of the author is prohibited. See [LICENSE](LICENSE).