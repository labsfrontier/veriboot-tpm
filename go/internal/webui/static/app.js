(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const STAGE_ORDER = [
    { key: "SecRom", label: "SecRom", pcr: 0 },
    { key: "PeiCore", label: "PeiCore", pcr: 0 },
    { key: "DxeDriver", label: "DxeDriver", pcr: 0 },
    { key: "OptionRom", label: "OptionRom", pcr: 2 },
    { key: "Bootloader", label: "Bootloader", pcr: 4 },
    { key: "OsKernel", label: "OsKernel", pcr: 8 },
    { key: "Initramfs", label: "Initramfs", pcr: 9 },
  ];

  const DOMAIN_LANES = [
    { key: "SmmSmram", title: "SMM SMRAM", ring: "Ring -2 (TSEG)", cls: "svg-region-smm" },
    { key: "Hypervisor", title: "HYPERVISOR", ring: "Ring -1 (EPT)", cls: "svg-region-hyp" },
    { key: "SecureEnclave", title: "SECURE ENCLAVE", ring: "TEE / Isolated", cls: "svg-region-enc" },
    { key: "OsKernel", title: "OS KERNEL", ring: "Ring 0", cls: "svg-region-kern" },
    { key: "DmaDevice", title: "DMA DEVICE", ring: "PCIe IOMMU", cls: "svg-region-dma" },
  ];

  const MAX_SSE_ITEMS = 140;

  const state = {
    scenarios: [],
    policies: [],
    fleetReport: null,
    remediationReport: null,
    activeReport: null,
    activeNodeId: null,
    selectedStageKey: null,
    selectedDiceLayer: 0,
    sbomCache: null,
    ledgerReport: null,
    fleetFilter: "ALL",
    sseFilter: "ALL",
    sseEvents: [],
    eventSource: null,
    busy: false,
    toastTimer: null,
  };

  const dom = {};

  function byId(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function svgEl(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      const keys = Object.keys(attrs);
      for (let i = 0; i < keys.length; i += 1) {
        const k = keys[i];
        if (attrs[k] !== undefined && attrs[k] !== null) {
          node.setAttribute(k, String(attrs[k]));
        }
      }
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function shortHex(hex, headLen, tailLen) {
    if (!hex || typeof hex !== "string") {
      return "--";
    }
    const h = headLen || 12;
    const t = tailLen || 8;
    if (hex.length <= h + t + 3) {
      return hex;
    }
    return hex.slice(0, h) + "..." + hex.slice(-t);
  }

  function truncText(str, maxLen) {
    if (!str) {
      return "";
    }
    const text = String(str);
    if (text.length <= maxLen) {
      return text;
    }
    return text.slice(0, Math.max(1, maxLen - 1)) + "\u2026";
  }

  function formatBytes(bytes) {
    const n = Number(bytes);
    if (!Number.isFinite(n) || n < 0) {
      return "--";
    }
    if (n >= 1024 * 1024 * 1024) {
      return (n / (1024 * 1024 * 1024)).toFixed(2) + " GiB";
    }
    if (n >= 1024 * 1024) {
      return (n / (1024 * 1024)).toFixed(1) + " MiB";
    }
    if (n >= 1024) {
      return (n / 1024).toFixed(1) + " KiB";
    }
    return n + " B";
  }

  function formatTime(iso) {
    if (!iso || typeof iso !== "string") {
      return "--:--:--";
    }
    const tIdx = iso.indexOf("T");
    if (tIdx !== -1 && iso.length >= tIdx + 9) {
      return iso.slice(tIdx + 1, tIdx + 9) + "Z";
    }
    return iso;
  }

  function formatHex16(num) {
    const n = Number(num);
    if (!Number.isFinite(n)) {
      return "0000";
    }
    return n.toString(16).padStart(4, "0");
  }

  function getSeedValue() {
    const raw = parseInt(dom.inputSeed.value, 10);
    if (!Number.isFinite(raw) || raw < 1) {
      return 2026;
    }
    return raw;
  }

  function getSelectedPolicy() {
    return (dom.selectPolicy && dom.selectPolicy.value) || "CLASSIFIED_TOP_SECRET";
  }

  function updateDossierLink() {
    const seed = getSeedValue();
    dom.btnExportDossier.setAttribute(
      "href",
      "/api/v1/control/dossier?format=html&seed=" + encodeURIComponent(String(seed))
    );
  }

  function showToast(message, variant) {
    if (!dom.toast) {
      return;
    }
    if (state.toastTimer !== null) {
      window.clearTimeout(state.toastTimer);
    }
    dom.toast.className = "console-toast" + (variant ? " toast-" + variant : "");
    dom.toast.textContent = message;
    dom.toast.hidden = false;
    state.toastTimer = window.setTimeout(() => {
      dom.toast.hidden = true;
      state.toastTimer = null;
    }, 4600);
  }

  function setBusy(busy) {
    state.busy = busy;
    const buttons = [
      dom.btnAttestFleet,
      dom.btnRemediateHeader,
      dom.btnRemediateFleet,
      dom.btnAttestScenario,
      dom.btnVerifyLedger,
      dom.btnReset,
      dom.ledgerPill,
      dom.btnRefreshSbom,
      dom.btnDownloadSbom,
      dom.btnAuditCustomSpi,
    ];
    for (let i = 0; i < buttons.length; i += 1) {
      if (buttons[i]) {
        buttons[i].disabled = busy;
      }
    }
  }

  async function apiFetch(url, options) {
    const res = await fetch(url, options);
    const text = await res.text();
    let payload = null;
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch (_err) {
        payload = { error: text };
      }
    }
    if (!res.ok) {
      const msg =
        (payload && (payload.message || payload.error)) ||
        "HTTP " + res.status + " from " + url;
      throw new Error(msg);
    }
    return payload;
  }

  /* ------------------------------------------------------------------------
   * WAI-ARIA 5-Tab Workbench (selection follows focus + hidden="until-found")
   * --------------------------------------------------------------------- */

  function getTabPairs() {
    return [
      { tab: dom.tabBoot, panel: dom.panelBoot, key: "boot" },
      { tab: dom.tabFleet, panel: dom.panelFleet, key: "fleet" },
      { tab: dom.tabIsolation, panel: dom.panelIsolation, key: "isolation" },
      { tab: dom.tabDiceCvm, panel: dom.panelDiceCvm, key: "dice-cvm" },
      { tab: dom.tabSbom, panel: dom.panelSbom, key: "sbom" },
    ];
  }

  function activateTab(key, moveFocus) {
    const pairs = getTabPairs();
    for (let i = 0; i < pairs.length; i += 1) {
      const pair = pairs[i];
      const active = pair.key === key;
      pair.tab.setAttribute("aria-selected", active ? "true" : "false");
      pair.tab.setAttribute("tabindex", active ? "0" : "-1");
      if (active) {
        pair.panel.removeAttribute("hidden");
        pair.panel.setAttribute("tabindex", "0");
        if (moveFocus) {
          pair.tab.focus();
        }
        if (typeof pair.tab.scrollIntoView === "function") {
          pair.tab.scrollIntoView({ block: "nearest", inline: "nearest" });
        }
      } else {
        pair.panel.setAttribute("hidden", "until-found");
        pair.panel.removeAttribute("tabindex");
      }
    }

    if (key === "sbom" && state.activeReport) {
      const wantScenario = state.activeReport.scenario_id;
      if (!state.sbomCache || state.sbomCache.scenario_id !== wantScenario) {
        fetchSbomForScenario(wantScenario, false);
      }
    }
  }

  function initTabs() {
    const pairs = getTabPairs();
    for (let i = 0; i < pairs.length; i += 1) {
      const idx = i;
      const pair = pairs[i];
      pair.tab.addEventListener("click", () => {
        activateTab(pair.key, false);
      });
      pair.tab.addEventListener("keydown", (ev) => {
        let nextIdx = -1;
        if (ev.key === "ArrowRight") {
          nextIdx = (idx + 1) % pairs.length;
        } else if (ev.key === "ArrowLeft") {
          nextIdx = (idx - 1 + pairs.length) % pairs.length;
        } else if (ev.key === "Home") {
          nextIdx = 0;
        } else if (ev.key === "End") {
          nextIdx = pairs.length - 1;
        }
        if (nextIdx !== -1) {
          ev.preventDefault();
          activateTab(pairs[nextIdx].key, true);
        }
      });
      pair.panel.addEventListener("beforematch", () => {
        activateTab(pair.key, false);
      });
    }
  }

  /* ------------------------------------------------------------------------
   * Header Status, 12 Scenarios & 3 Zero-Trust Policy Profiles
   * --------------------------------------------------------------------- */

  function renderControlStatus(statusData) {
    if (!statusData) {
      return;
    }
    const healthy = Boolean(statusData.engine_healthy);
    const goVer = statusData.go_version ? " \u2022 " + statusData.go_version : "";
    const engVer =
      statusData.engine && statusData.engine.version
        ? " v" + statusData.engine.version
        : "";
    const svc =
      statusData.engine && statusData.engine.service
        ? statusData.engine.service
        : "veriboot-core";

    dom.healthPill.className = "status-pill " + (healthy ? "status-ok" : "status-error");
    dom.healthText.textContent = healthy
      ? "RUST " + svc.toUpperCase() + engVer + " + GO ONLINE" + goVer
      : "RUST ENGINE OFFLINE";

    if (statusData.engine && statusData.engine.ledger_root_hash) {
      const treeSize = statusData.engine.ledger_tree_size || 0;
      dom.kpiLedgerRoot.textContent = shortHex(statusData.engine.ledger_root_hash, 10, 6);
      dom.kpiLedgerSub.textContent = treeSize + " sealed leaves \u2022 Ed25519 STH";
    }
  }

  function renderScenarioOptions(listPayload) {
    const scenarios = (listPayload && listPayload.scenarios) || [];
    if (!scenarios.length) {
      return;
    }
    state.scenarios = scenarios;
    const prevValue = dom.selectScenario.value;
    clearNode(dom.selectScenario);
    for (let i = 0; i < scenarios.length; i += 1) {
      const sc = scenarios[i];
      const opt = document.createElement("option");
      opt.value = sc.id;
      opt.textContent =
        sc.id + " (" + sc.expected_decision + " " + sc.expected_score + "/100)";
      dom.selectScenario.appendChild(opt);
    }
    if (prevValue && scenarios.some((s) => s.id === prevValue)) {
      dom.selectScenario.value = prevValue;
    }
  }

  function renderPolicyOptions(policyPayload) {
    const profiles = (policyPayload && policyPayload.profiles) || [];
    if (!profiles.length) {
      return;
    }
    state.policies = profiles;
    const prevValue = dom.selectPolicy.value;
    clearNode(dom.selectPolicy);
    for (let i = 0; i < profiles.length; i += 1) {
      const p = profiles[i];
      const opt = document.createElement("option");
      opt.value = p.id;
      opt.textContent = p.id + " (>=" + p.min_score + ")";
      dom.selectPolicy.appendChild(opt);
    }
    if (prevValue && profiles.some((p) => p.id === prevValue)) {
      dom.selectPolicy.value = prevValue;
    }
  }

  /* ------------------------------------------------------------------------
   * KPI Executive Strip & Active Context Ribbon
   * --------------------------------------------------------------------- */

  function setCardTone(cardEl, tone) {
    if (!cardEl) {
      return;
    }
    cardEl.className = "kpi-card kpi-" + tone;
  }

  function renderFleetKpis(fleet) {
    if (!fleet) {
      dom.kpiAdmitted.textContent = "--";
      dom.kpiAdmittedSub.textContent = "16-node multi-zone fleet";
      dom.kpiQuarantined.textContent = "--";
      dom.kpiQuarantinedSub.textContent = "Zero false admissions";
      return;
    }
    const total = fleet.total_nodes || 0;
    const admitted = fleet.admitted_count || 0;
    const quarantined = fleet.quarantined_count || 0;
    dom.kpiAdmitted.textContent = admitted + "/" + total;
    dom.kpiAdmittedSub.textContent =
      "Mean score " + Number(fleet.fleet_assurance_avg || 0).toFixed(1) + "/100";
    dom.kpiQuarantined.textContent = quarantined + "/" + total;
    dom.kpiQuarantinedSub.textContent =
      quarantined === 0 ? "All enclaves remediated" : "Zero false admissions enforced";

    if (fleet.ledger_sth && fleet.ledger_sth.root_hash) {
      dom.kpiLedgerRoot.textContent = shortHex(fleet.ledger_sth.root_hash, 10, 6);
      dom.kpiLedgerSub.textContent =
        (fleet.ledger_sth.tree_size || 0) + " leaves \u2022 Ed25519 STH";
    }
  }

  function renderActiveReportKpis(report) {
    if (!report) {
      dom.kpiScore.textContent = "--";
      dom.kpiScoreSub.textContent = "Awaiting attestation";
      setCardTone(dom.kpiScoreCard, "cyan");

      dom.kpiQuote.textContent = "--";
      dom.kpiQuoteSub.textContent = "ML-KEM-1024 + X25519";
      setCardTone(dom.kpiQuoteCard, "cyan");

      dom.kpiUnseal.textContent = "--";
      dom.kpiUnsealSub.textContent = "Compound PolicyPCR+NV";
      setCardTone(dom.kpiUnsealCard, "emerald");

      dom.kpiDice.textContent = "--";
      dom.kpiDiceSub.textContent = "UDS \u2192 CDI_0..2 \u2192 Alias";
      setCardTone(dom.kpiDiceCard, "cyan");

      dom.kpiIsolation.textContent = "--";
      dom.kpiIsolationSub.textContent = "Isolation, PCIe & TEE";
      setCardTone(dom.kpiIsolationCard, "emerald");
      return;
    }

    const admitted = report.decision === "ADMITTED";
    dom.kpiScore.textContent = report.assurance_score + "/100";
    dom.kpiScoreSub.textContent =
      report.decision + " \u2022 " + (report.policy_profile || report.firmware_verdict);
    setCardTone(dom.kpiScoreCard, admitted ? "emerald" : "crimson");

    const q = report.tpm_quote || {};
    const pq = report.pq_ek_activation || null;
    const quoteAndPqOk = Boolean(q.verified) && (!pq || Boolean(pq.verified));
    dom.kpiQuote.textContent = !q.verified
      ? (q.status || "QUOTE REJECTED")
      : pq && !pq.verified
        ? (pq.status || "FAKE AIK")
        : pq
          ? "VERIFIED + PQ"
          : "VERIFIED";
    dom.kpiQuoteSub.textContent = pq
      ? pq.session_key_provisioned
        ? "ML-KEM-1024+X25519 Session OK"
        : (pq.status || "ML-KEM-1024+X25519")
      : (q.quote_wire_bytes || 238) + "B Ed25519 Quote";
    setCardTone(dom.kpiQuoteCard, quoteAndPqOk ? "emerald" : "crimson");

    const seal = report.policy_seal || {};
    const nv = report.nv_policy || null;
    const unsealedOk = nv ? Boolean(nv.compound_policy_unsealed) : Boolean(seal.key_unsealed);
    dom.kpiUnseal.textContent = unsealedOk ? "UNSEALED" : "SEAL LOCKED";
    dom.kpiUnsealSub.textContent = nv
      ? nv.status + " (NV " + nv.observed_nv_epoch + "/" + nv.expected_nv_epoch + ")"
      : (seal.unseal_status || "DENIED_PCR_MISMATCH");
    setCardTone(dom.kpiUnsealCard, unsealedOk ? "emerald" : "crimson");

    const dice = report.dice_report || null;
    if (dice) {
      dom.kpiDice.textContent = dice.verified
        ? "VERIFIED (" + dice.layers_verified + "/3)"
        : "DRIFT (" + (dice.drifted_layers || []).length + ")";
      dom.kpiDiceSub.textContent = dice.verified
        ? "CDI_2 " + shortHex(dice.leaf_cdi_fingerprint_hex, 10, 4)
        : (dice.status || "IDENTITY_DRIFT_DETECTED");
      setCardTone(dom.kpiDiceCard, dice.verified ? "emerald" : "crimson");
    } else {
      dom.kpiDice.textContent = "--";
      dom.kpiDiceSub.textContent = "DICE telemetry unavailable";
      setCardTone(dom.kpiDiceCard, "cyan");
    }

    const iso = report.isolation || {};
    const acpi = report.acpi_pcie_report || null;
    const cvm = report.cvm_report || null;
    const isoOk = Boolean(iso.passed);
    const acpiOk = !acpi || Boolean(acpi.passed);
    const cvmOk = !cvm || Boolean(cvm.passed);
    const allHwOk = isoOk && acpiOk && cvmOk;
    const totalViol =
      (iso.violations || []).length +
      (acpi && acpi.violations ? acpi.violations.length : 0) +
      (cvm && cvm.violations ? cvm.violations.length : 0);
    dom.kpiIsolation.textContent = allHwOk
      ? "ALL CLEAN"
      : totalViol + " BREACH" + (totalViol === 1 ? "" : "ES");
    dom.kpiIsolationSub.textContent =
      "EPT:" + (isoOk ? "OK" : "X") +
      " DMAR:" + (acpiOk ? "OK" : "X") +
      " CVM:" + (cvmOk ? "OK" : "X");
    setCardTone(dom.kpiIsolationCard, allHwOk ? "emerald" : "crimson");

    if (report.ledger_receipt && report.ledger_receipt.root_hash) {
      dom.kpiLedgerRoot.textContent = shortHex(report.ledger_receipt.root_hash, 10, 6);
      dom.kpiLedgerSub.textContent =
        "Leaf #" + report.ledger_receipt.leaf_index + " / " + report.ledger_receipt.tree_size;
    }
  }

  function renderContextRibbon(report) {
    if (!report) {
      dom.contextNode.textContent = "--";
      dom.contextZone.textContent = "--";
      dom.contextScenario.textContent = "--";
      dom.contextPolicy.textContent = getSelectedPolicy();
      dom.contextVerdict.className = "verdict-badge verdict-pending";
      dom.contextVerdict.textContent = "STANDBY";
      dom.contextAttestId.textContent = "att-000000";
      dom.denialBanner.hidden = true;
      clearNode(dom.denialReasonsList);
      return;
    }

    dom.contextNode.textContent = report.node_id || "--";
    dom.contextZone.textContent = report.zone || "--";
    dom.contextScenario.textContent = report.scenario_id || "--";
    dom.contextPolicy.textContent = report.policy_profile || getSelectedPolicy();
    dom.contextAttestId.textContent = report.attestation_id || "--";

    const admitted = report.decision === "ADMITTED";
    dom.contextVerdict.className =
      "verdict-badge " + (admitted ? "verdict-admitted" : "verdict-quarantined");
    dom.contextVerdict.textContent =
      (admitted ? "\u2713 " : "\u2715 ") + report.decision + " (" + report.assurance_score + "/100)";

    const reasons = report.denial_reasons || [];
    clearNode(dom.denialReasonsList);
    if (!admitted && reasons.length > 0) {
      for (let i = 0; i < reasons.length; i += 1) {
        dom.denialReasonsList.appendChild(el("li", "", reasons[i]));
      }
      dom.denialBanner.hidden = false;
    } else {
      dom.denialBanner.hidden = true;
    }
  }

  /* ------------------------------------------------------------------------
   * TAB 1: Boot Chain SVG, Compound PolicyPCR+NV, PQ-EK, Policy Trace, PCRs
   * --------------------------------------------------------------------- */

  function groupStageResults(report) {
    const map = {};
    for (let i = 0; i < STAGE_ORDER.length; i += 1) {
      map[STAGE_ORDER[i].key] = [];
    }
    const results =
      report && report.secure_boot && report.secure_boot.stage_results
        ? report.secure_boot.stage_results
        : [];
    for (let i = 0; i < results.length; i += 1) {
      const r = results[i];
      if (!map[r.stage]) {
        map[r.stage] = [];
      }
      map[r.stage].push(r);
    }
    return map;
  }

  function renderStageDetail(stageKey, stageModules) {
    state.selectedStageKey = stageKey;
    if (!stageModules || stageModules.length === 0) {
      dom.stageSelectedSummary.textContent = stageKey + " (no modules)";
      dom.stageDetailBox.className = "stage-detail-box";
      dom.stageDetailBox.textContent = "No firmware modules recorded for stage " + stageKey + ".";
      return;
    }

    const failed = stageModules.filter((m) => m.verdict !== "VERIFIED");
    const primary = failed.length > 0 ? failed[0] : stageModules[0];
    const allOk = failed.length === 0;

    dom.stageSelectedSummary.textContent =
      stageKey + " \u2022 " + primary.module_name + " (" + primary.verdict + ")";
    dom.stageDetailBox.className = "stage-detail-box " + (allOk ? "detail-ok" : "detail-bad");

    clearNode(dom.stageDetailBox);
    for (let i = 0; i < stageModules.length; i += 1) {
      const m = stageModules[i];
      const line = el("div", "");
      const parts = [
        "[" + m.verdict + "]",
        m.module_name,
        "PCR" + m.pcr_target,
        "SVN " + m.security_version + "/" + m.effective_min_svn,
        "Signer: " + (m.signer_key_id || "NONE"),
        "SHA-256: " + shortHex(m.actual_sha256_hex, 12, 8),
      ];
      if (m.dbx_match_reason) {
        parts.push("dbx: " + m.dbx_match_reason);
      }
      if (m.detail) {
        parts.push("\u2014 " + m.detail);
      }
      line.textContent = parts.join(" | ");
      dom.stageDetailBox.appendChild(line);
    }
  }

  function renderBootChainSvg(report) {
    const svg = dom.svgBootChain;
    clearNode(svg);
    svg.appendChild(
      svgEl("title", null, "Measured Boot Chain, TPM 2.0 Quote, and PolicyPCR + PolicyNV Verification Diagram")
    );

    const defs = svgEl("defs");
    const mkArrow = (id, fill) => {
      const marker = svgEl("marker", {
        id: id,
        viewBox: "0 0 10 10",
        refX: "8",
        refY: "5",
        markerWidth: "6",
        markerHeight: "6",
        orient: "auto-start-reverse",
      });
      marker.appendChild(svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: fill }));
      return marker;
    };
    defs.appendChild(mkArrow("arrow-cyan", "#22D3EE"));
    defs.appendChild(mkArrow("arrow-emerald", "#10B981"));
    defs.appendChild(mkArrow("arrow-crimson", "#F43F5E"));
    svg.appendChild(defs);

    for (let gx = 50; gx < 1000; gx += 50) {
      svg.appendChild(svgEl("line", { x1: gx, y1: 0, x2: gx, y2: 420, class: "svg-grid-line" }));
    }
    for (let gy = 42; gy < 420; gy += 42) {
      svg.appendChild(svgEl("line", { x1: 0, y1: gy, x2: 1000, y2: gy, class: "svg-grid-line" }));
    }

    if (!report) {
      svg.appendChild(
        svgEl("text", { x: 500, y: 215, "text-anchor": "middle", class: "svg-block-sub" },
          "Awaiting measured-boot attestation telemetry...")
      );
      return;
    }

    const meta = report.image_meta || {};
    const sb = report.secure_boot || {};
    const ent = report.padding_entropy || {};
    const quote = report.tpm_quote || {};
    const seal = report.policy_seal || {};
    const nv = report.nv_policy || null;
    const evlog = report.event_log_replay || {};
    const divergedSet = new Set(report.diverged_pcrs || []);
    const stageMap = groupStageResults(report);

    svg.appendChild(svgEl("rect", { x: 16, y: 12, width: 968, height: 34, rx: 6, class: "svg-header-bar" }));
    svg.appendChild(svgEl("text", { x: 28, y: 33, class: "svg-header-title" }, "PLATFORM:"));
    svg.appendChild(svgEl("text", { x: 98, y: 33, class: "svg-header-val" }, truncText(meta.platform_id || "VERIBOOT-TPM", 26)));

    svg.appendChild(svgEl("text", { x: 315, y: 33, class: "svg-header-title" }, "FVH1 CRC32:"));
    svg.appendChild(svgEl("text", { x: 396, y: 33, class: "svg-header-val" }, (meta.header_crc32_hex || "--") + " (" + formatBytes(meta.image_size_bytes) + ")"));

    svg.appendChild(svgEl("text", { x: 590, y: 33, class: "svg-header-title" }, "SECURE BOOT:"));
    svg.appendChild(
      svgEl(
        "text",
        { x: 682, y: 33, class: sb.passed ? "svg-status-ok" : "svg-status-bad" },
        sb.passed ? "PASS (SVN>=" + sb.effective_min_svn + ")" : "FAIL"
      )
    );

    svg.appendChild(svgEl("text", { x: 806, y: 33, class: "svg-header-title" }, "FLASH H:"));
    svg.appendChild(
      svgEl(
        "text",
        { x: 866, y: 33, class: ent.suspicious ? "svg-status-bad" : "svg-status-ok" },
        Number(ent.shannon_entropy || 0).toFixed(2) + " b/B" + (ent.suspicious ? " !" : "")
      )
    );

    const busY = 212;
    svg.appendChild(svgEl("line", { x1: 80, y1: busY, x2: 920, y2: busY, class: "svg-bus-line" }));
    svg.appendChild(
      svgEl("text", { x: 500, y: busY - 6, "text-anchor": "middle", class: "svg-stage-kicker" },
        "MEASURED-BOOT SHA-256 / SHA-384 EXTEND BUS  ->  PCR_new = H(PCR_old || measurement)")
    );
    svg.appendChild(
      svgEl("line", {
        x1: 318,
        y1: busY,
        x2: 318,
        y2: 242,
        class: "svg-bus-line",
        "marker-end": "url(#arrow-cyan)",
      })
    );

    const cardW = 124;
    const cardH = 104;
    const gap = 16;
    const startX = 18;
    const stageY = 64;

    let defaultSelected = state.selectedStageKey;
    if (!defaultSelected) {
      const badStage = STAGE_ORDER.find((st) =>
        (stageMap[st.key] || []).some((m) => m.verdict !== "VERIFIED")
      );
      defaultSelected = badStage ? badStage.key : "SecRom";
    }

    for (let i = 0; i < STAGE_ORDER.length; i += 1) {
      const spec = STAGE_ORDER[i];
      const mods = stageMap[spec.key] || [];
      const failedMods = mods.filter((m) => m.verdict !== "VERIFIED");
      const stageOk = failedMods.length === 0;
      const primary = failedMods.length > 0 ? failedMods[0] : mods[0];
      const x = startX + i * (cardW + gap);
      const cx = x + cardW / 2;

      if (i < STAGE_ORDER.length - 1) {
        const nextSpec = STAGE_ORDER[i + 1];
        const nextFailed = (stageMap[nextSpec.key] || []).some((m) => m.verdict !== "VERIFIED");
        const linkBad = !stageOk || nextFailed;
        svg.appendChild(
          svgEl("line", {
            x1: x + cardW,
            y1: stageY + cardH / 2,
            x2: x + cardW + gap - 2,
            y2: stageY + cardH / 2,
            class: linkBad ? "svg-bus-line-bad" : "svg-bus-line-ok",
            "marker-end": linkBad ? "url(#arrow-crimson)" : "url(#arrow-emerald)",
          })
        );
      }

      const pcrTarget = primary ? primary.pcr_target : spec.pcr;
      const pcrDiverged = divergedSet.has(pcrTarget) || !stageOk;
      svg.appendChild(
        svgEl("line", {
          x1: cx,
          y1: stageY + cardH,
          x2: cx,
          y2: busY,
          class: pcrDiverged ? "svg-drop-line-bad" : "svg-drop-line",
        })
      );

      const g = svgEl("g", {
        class: "svg-stage-group",
        tabindex: "0",
        role: "button",
        "aria-label":
          spec.label + " stage, PCR " + pcrTarget + ", verdict " + (primary ? primary.verdict : "UNKNOWN"),
      });

      const boxClass =
        "svg-stage-box " +
        (stageOk ? "svg-stage-verified" : "svg-stage-failed") +
        (defaultSelected === spec.key ? " svg-stage-selected" : "");
      g.appendChild(svgEl("rect", { x: x, y: stageY, width: cardW, height: cardH, rx: 8, class: boxClass }));

      g.appendChild(svgEl("text", { x: x + 9, y: stageY + 18, class: "svg-stage-kicker" }, "0" + (i + 1) + " \u2022 PCR" + pcrTarget));
      if (mods.length > 1) {
        g.appendChild(
          svgEl(
            "text",
            { x: x + cardW - 8, y: stageY + 18, "text-anchor": "end", class: stageOk ? "svg-stage-kicker" : "svg-stage-badge-bad" },
            mods.length + " MODS"
          )
        );
      }

      g.appendChild(svgEl("text", { x: x + 9, y: stageY + 37, class: "svg-stage-name" }, spec.label));
      g.appendChild(
        svgEl("text", { x: x + 9, y: stageY + 54, class: "svg-stage-module" }, truncText(primary ? primary.module_name : "(none)", 17))
      );

      const svnText = primary
        ? "SVN " + primary.security_version + " (min " + primary.effective_min_svn + ")"
        : "SVN --";
      g.appendChild(svgEl("text", { x: x + 9, y: stageY + 71, class: "svg-stage-kicker" }, svnText));

      const verdictLabel = primary ? primary.verdict : "NO_DATA";
      const verdictShort =
        verdictLabel === "VERIFIED"
          ? "\u2713 VERIFIED"
          : "\u2715 " + truncText(verdictLabel.replace("_MODULE", ""), 14);
      g.appendChild(
        svgEl("text", { x: x + 9, y: stageY + 91, class: stageOk ? "svg-stage-badge-ok" : "svg-stage-badge-bad" }, verdictShort)
      );

      const selectStage = () => {
        renderStageDetail(spec.key, mods);
        renderBootChainSvg(report);
      };
      g.addEventListener("click", selectStage);
      g.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectStage();
        }
      });

      svg.appendChild(g);
    }

    /* Bottom-Left Block: TPM 2.0 PCR[0..9] & TPMS_ATTEST Quote Silicon */
    const tpmOk = Boolean(quote.verified) && Boolean(evlog.verified) && divergedSet.size === 0;
    svg.appendChild(
      svgEl("rect", {
        x: 18,
        y: 244,
        width: 596,
        height: 162,
        rx: 10,
        class: quote.verified && evlog.verified ? "svg-tpm-box" : "svg-tpm-box-bad",
      })
    );

    svg.appendChild(svgEl("text", { x: 34, y: 268, class: "svg-block-title" }, "TPM 2.0 HARDWARE ROOT-OF-TRUST // PCR[0..9] & TPMS_ATTEST"));
    svg.appendChild(
      svgEl(
        "text",
        { x: 598, y: 268, "text-anchor": "end", class: quote.verified ? "svg-status-ok" : "svg-status-bad" },
        quote.verified ? "\u2713 QUOTE VERIFIED" : "\u2715 " + (quote.status || "QUOTE REJECTED")
      )
    );

    svg.appendChild(
      svgEl(
        "text",
        { x: 34, y: 288, class: "svg-block-sub" },
        "Magic " + (quote.magic_hex || "0xff544347") +
          " | Type " + (quote.attest_type_hex || "0x8018") +
          " | Wire " + (quote.quote_wire_bytes || 238) + "B Ed25519" +
          " | FW " + (quote.firmware_version_hex || "--")
      )
    );

    svg.appendChild(
      svgEl(
        "text",
        { x: 34, y: 306, class: evlog.verified ? "svg-status-ok" : "svg-status-bad" },
        "TCG Event Log Replay: " +
          (evlog.status || "--") +
          " (" + (evlog.events_replayed || 0) + " events" +
          (evlog.spoofed_log_supplied ? " \u2022 SPOOFED LOG CAUGHT" : "") + ")"
      )
    );

    const pcrRows = report.pcr_comparison || [];
    const tileW = 76;
    const tileGap = 6;
    for (let i = 0; i < pcrRows.length && i < 7; i += 1) {
      const p = pcrRows[i];
      const tx = 34 + i * (tileW + tileGap);
      const ty = 320;
      svg.appendChild(
        svgEl("rect", {
          x: tx,
          y: ty,
          width: tileW,
          height: 44,
          rx: 6,
          class: p.matches_golden ? "svg-pcr-chip-ok" : "svg-pcr-chip-bad",
        })
      );
      svg.appendChild(
        svgEl("text", { x: tx + tileW / 2, y: ty + 18, "text-anchor": "middle", class: "svg-pcr-chip-text" }, "PCR[" + p.pcr_index + "]")
      );
      svg.appendChild(
        svgEl(
          "text",
          {
            x: tx + tileW / 2,
            y: ty + 34,
            "text-anchor": "middle",
            class: p.matches_golden ? "svg-stage-badge-ok" : "svg-stage-badge-bad",
          },
          p.matches_golden ? "MATCH" : "DIVERGED"
        )
      );
    }

    svg.appendChild(
      svgEl(
        "text",
        { x: 34, y: 386, class: "svg-block-sub" },
        "Composite SHA-256: " + shortHex(quote.composite_sha256_hex, 22, 16) +
          (tpmOk ? "  [GOLDEN MATCH]" : "  [" + divergedSet.size + " PCR DIVERGED]")
      )
    );

    /* PolicyPCR + PolicyNV Gate Arrow */
    const unsealed = nv ? Boolean(nv.compound_policy_unsealed) : Boolean(seal.key_unsealed);
    svg.appendChild(
      svgEl("line", {
        x1: 614,
        y1: 325,
        x2: 660,
        y2: 325,
        class: unsealed ? "svg-bus-line-ok" : "svg-bus-line-bad",
        "marker-end": unsealed ? "url(#arrow-emerald)" : "url(#arrow-crimson)",
      })
    );
    svg.appendChild(svgEl("text", { x: 637, y: 314, "text-anchor": "middle", class: "svg-stage-kicker" }, "PCR+NV"));
    svg.appendChild(svgEl("text", { x: 637, y: 342, "text-anchor": "middle", class: "svg-stage-kicker" }, "GATE"));

    /* Bottom-Right Block: Compound PolicyPCR + PolicyNV Key Unseal Vault */
    svg.appendChild(
      svgEl("rect", {
        x: 664,
        y: 244,
        width: 318,
        height: 162,
        rx: 10,
        class: unsealed ? "svg-vault-open" : "svg-vault-locked",
      })
    );

    svg.appendChild(svgEl("text", { x: 682, y: 268, class: "svg-block-title" }, "POLICYPCR + POLICYNV VAULT"));

    const lockX = 936;
    const lockY = 266;
    svg.appendChild(
      svgEl("path", {
        d: unsealed
          ? "M " + (lockX + 4) + " " + (lockY + 12) + " V " + (lockY + 4) +
            " A 9 9 0 0 1 " + (lockX + 22) + " " + (lockY + 4) + " V " + (lockY + 7)
          : "M " + (lockX + 4) + " " + (lockY + 15) + " V " + (lockY + 7) +
            " A 9 9 0 0 1 " + (lockX + 22) + " " + (lockY + 7) + " V " + (lockY + 15),
        fill: "none",
        stroke: unsealed ? "#10B981" : "#F43F5E",
        "stroke-width": "2.6",
        "stroke-linecap": "round",
      })
    );
    svg.appendChild(
      svgEl("rect", {
        x: lockX,
        y: lockY + 15,
        width: 26,
        height: 20,
        rx: 4,
        fill: unsealed ? "rgba(16, 185, 129, 0.25)" : "rgba(244, 63, 94, 0.3)",
        stroke: unsealed ? "#10B981" : "#F43F5E",
        "stroke-width": "1.8",
      })
    );

    svg.appendChild(
      svgEl(
        "text",
        { x: 682, y: 304, class: unsealed ? "svg-status-ok" : "svg-status-bad" },
        unsealed ? "\u2713 UNSEALED \u2014 KEY RELEASED" : "\u2715 SEAL LOCKED \u2014 ACCESS DENIED"
      )
    );
    svg.appendChild(
      svgEl(
        "text",
        { x: 682, y: 326, class: "svg-block-sub" },
        "Status: " + (nv ? nv.status : (seal.unseal_status || "--"))
      )
    );
    svg.appendChild(
      svgEl(
        "text",
        { x: 682, y: 346, class: "svg-block-sub" },
        nv
          ? "NV Epoch: " + nv.observed_nv_epoch + " / req " + nv.expected_nv_epoch + " (Boot " + nv.boot_epoch + ")"
          : "Label: " + truncText(seal.label || "mission-key", 32)
      )
    );
    svg.appendChild(
      svgEl(
        "text",
        { x: 682, y: 366, class: "svg-block-sub" },
        unsealed
          ? "Key FP: " + shortHex((nv && nv.unsealed_key_fingerprint_hex) || seal.unsealed_key_fingerprint_hex, 16, 10)
          : "Policy: " + shortHex(seal.sealed_policy_sha256_hex, 16, 10)
      )
    );
    svg.appendChild(
      svgEl(
        "text",
        { x: 682, y: 388, class: "svg-stage-kicker" },
        "ChaCha20-Poly1305 AEAD \u2022 " + (seal.sealed_blob_bytes || 0) + "B \u2022 Mask 0x" +
          Number(seal.pcr_selection_mask || 919).toString(16)
      )
    );
  }

  function renderNvAndPqCards(report) {
    const nv = report && report.nv_policy;
    if (nv) {
      const ok = Boolean(nv.compound_policy_unsealed) && Boolean(nv.nv_anti_rollback_ok);
      dom.nvStatusBadge.className = "pill-tag " + (ok ? "pill-emerald" : "pill-crimson");
      dom.nvStatusBadge.textContent = (ok ? "\u2713 " : "\u2715 ") + nv.status;
      dom.nvBootEpoch.textContent = String(nv.boot_epoch);
      dom.nvMinSvn.textContent = String(nv.min_svn_counter);
      dom.nvPolicyEpoch.textContent =
        nv.policy_epoch + " (observed " + nv.observed_nv_epoch + " / req " + nv.expected_nv_epoch + ")";
      dom.nvRollbackStatus.textContent = nv.nv_anti_rollback_ok
        ? "PASS (observed >= expected)"
        : "ROLLBACK BLOCKED (" + nv.observed_nv_epoch + " < " + nv.expected_nv_epoch + ")";
      dom.nvIndexHex.textContent = nv.nv_index_hex || "0x01400003";
      dom.nvUnsealFp.textContent = nv.unsealed_key_fingerprint_hex
        ? shortHex(nv.unsealed_key_fingerprint_hex, 14, 8)
        : "LOCKED (zero key leakage)";
      dom.nvDetailBox.className = "stage-detail-box " + (ok ? "detail-ok" : "detail-bad");
      dom.nvDetailBox.textContent = ok
        ? "Compound PolicyPCR + PolicyNV AEAD authenticated cleanly; monotonic NV counters survived reboot with zero regression."
        : (nv.error || "Compound PolicyPCR + PolicyNV denied unseal (" + nv.status + ").");
    } else {
      dom.nvStatusBadge.className = "pill-tag pill-neutral";
      dom.nvStatusBadge.textContent = "UNAVAILABLE";
      dom.nvBootEpoch.textContent = "--";
      dom.nvMinSvn.textContent = "--";
      dom.nvPolicyEpoch.textContent = "--";
      dom.nvRollbackStatus.textContent = "--";
      dom.nvIndexHex.textContent = "--";
      dom.nvUnsealFp.textContent = "--";
    }

    const pq = report && report.pq_ek_activation;
    if (pq) {
      const ok = Boolean(pq.verified);
      dom.pqStatusBadge.className = "pill-tag " + (ok ? "pill-emerald" : "pill-crimson");
      dom.pqStatusBadge.textContent = (ok ? "\u2713 " : "\u2715 ") + pq.status;
      dom.pqAlgorithm.textContent = pq.algorithm || "ML-KEM-1024+X25519+ChaCha20Poly1305";
      dom.pqEkDims.textContent =
        "EK " + pq.ml_kem_ek_bytes + "B / CT " + pq.ml_kem_ciphertext_bytes + "B / X25519 " + pq.x25519_pub_bytes + "B";
      dom.pqEkFp.textContent = shortHex(pq.ek_fingerprint_hex, 14, 8);
      dom.pqEkFp.title = pq.ek_fingerprint_hex || "";
      dom.pqAikName.textContent = shortHex(pq.bound_aik_name_hex, 14, 8);
      dom.pqAikName.title = pq.bound_aik_name_hex || "";
      dom.pqChallengeMatch.textContent = pq.challenge_matched
        ? "\u2713 ACTIVATED (Constant-Time Match)"
        : "\u2715 REJECTED" + (pq.fake_aik_simulated ? " (Fake AIK MitM Caught)" : "");
      dom.pqSessionTag.textContent = pq.session_key_provisioned
        ? "PROVISIONED \u2022 " + shortHex(pq.session_confirmation_tag_hex || pq.session_key_fingerprint_hex, 14, 6)
        : "NOT PROVISIONED (Quarantined)";
      dom.pqDetailBox.className = "stage-detail-box " + (ok ? "detail-ok" : "detail-bad");
      dom.pqDetailBox.textContent = ok
        ? pq.session_key_provisioned
          ? "Hardware EK activated AIK via ML-KEM-1024 + X25519 Dual-PRF and confirmed quantum-safe 256-bit session key (FP " +
              shortHex(pq.session_key_fingerprint_hex, 14, 8) + ")."
          : "Hardware EK activated AIK via ML-KEM-1024 + X25519 Dual-PRF; PQ session key withheld until all policy gates pass."
        : (pq.error || "CredentialActivationFailed: spoofed AIK does not reside on genuine hardware EK.");
    } else {
      dom.pqStatusBadge.className = "pill-tag pill-neutral";
      dom.pqStatusBadge.textContent = "UNAVAILABLE";
    }
  }

  function renderPolicyEvaluation(report) {
    const evalData = report && report.policy_evaluation;
    clearNode(dom.policyRulesList);
    if (!evalData || !Array.isArray(evalData.rules)) {
      dom.policyEvalBadge.className = "pill-tag pill-neutral";
      dom.policyEvalBadge.textContent = "NO POLICY TRACE";
      dom.policyEvalSummary.textContent = "Run Fleet or Scenario attestation to evaluate Zero-Trust policy rules.";
      dom.policyRulesList.appendChild(el("li", "empty-item", "No policy evaluation trace returned."));
      return;
    }

    const passed = Boolean(evalData.passed);
    dom.policyEvalBadge.className = "pill-tag " + (passed ? "pill-emerald" : "pill-crimson");
    dom.policyEvalBadge.textContent =
      (passed ? "\u2713 " : "\u2715 ") +
      evalData.profile + " (" + evalData.rules_passed + "/" + evalData.rules_total + " PASS)";
    dom.policyEvalSummary.textContent =
      "Decision: " + evalData.decision +
      " | Score: " + evalData.observed_score + " (min " + evalData.min_score + ")" +
      " | Failed rules: " + evalData.rules_failed;

    for (let i = 0; i < evalData.rules.length; i += 1) {
      const rule = evalData.rules[i];
      const cls = rule.passed
        ? "policy-rule-pass"
        : rule.required
          ? "policy-rule-fail"
          : "policy-rule-advisory";
      const li = el("li", "policy-rule-card " + cls);
      const top = el("div", "policy-rule-top");
      top.appendChild(el("span", "policy-rule-id", rule.rule_id));
      const badgeCls = rule.passed
        ? "pill-emerald"
        : rule.required
          ? "pill-crimson"
          : "pill-amber";
      const badgeTxt = rule.passed
        ? "\u2713 PASS"
        : rule.required
          ? "\u2715 FAIL (" + rule.severity + ")"
          : "! ADVISORY";
      top.appendChild(el("span", "pill-tag " + badgeCls, badgeTxt));
      li.appendChild(top);
      li.appendChild(el("div", "policy-rule-label", rule.label + (rule.required ? " [REQ]" : " [OPT]")));
      li.appendChild(el("div", "policy-rule-detail", rule.detail || ""));
      dom.policyRulesList.appendChild(li);
    }
  }

  function renderBootDetailsAndTables(report) {
    if (!report) {
      return;
    }

    dom.bootScenarioDesc.textContent =
      (report.scenario_title || report.scenario_id) + " \u2014 " + (report.scenario_description || "");

    renderNvAndPqCards(report);
    renderPolicyEvaluation(report);

    const sb = report.secure_boot || {};
    const ent = report.padding_entropy || {};
    const meta = report.image_meta || {};
    const ev = report.event_log_replay || {};
    const q = report.tpm_quote || {};
    const seal = report.policy_seal || {};

    dom.sbChainBadge.className = "pill-tag " + (sb.passed ? "pill-emerald" : "pill-crimson");
    dom.sbChainBadge.textContent = sb.passed ? "\u2713 CHAIN VERIFIED" : "\u2715 SECURE BOOT FAILED";
    dom.sbPkId.textContent = sb.pk_key_id || "--";
    dom.sbCounts.textContent =
      (sb.kek_count || 0) + " KEK / " + (sb.db_count || 0) + " db / " + (sb.dbx_count || 0) + " dbx";
    dom.sbMinSvn.textContent = "min_svn = " + (sb.effective_min_svn !== undefined ? sb.effective_min_svn : "--");
    dom.sbEntropy.textContent =
      Number(ent.shannon_entropy || 0).toFixed(3) +
      " bits/B (limit " + Number(ent.threshold || 7.2).toFixed(1) + ")" +
      (ent.suspicious ? " [HIGH ENTROPY BLOB]" : " [CLEAN]");
    dom.sbImageCrc.textContent =
      (meta.header_crc32_hex || "--") + " \u2022 BLAKE3 " + shortHex(meta.image_blake3_hex, 10, 6);

    const stageMap = groupStageResults(report);
    const chosenKey =
      state.selectedStageKey ||
      (STAGE_ORDER.find((st) => (stageMap[st.key] || []).some((m) => m.verdict !== "VERIFIED")) || STAGE_ORDER[0]).key;
    renderStageDetail(chosenKey, stageMap[chosenKey] || []);

    dom.eventlogStatusBadge.className = "pill-tag " + (ev.verified ? "pill-emerald" : "pill-crimson");
    dom.eventlogStatusBadge.textContent = ev.verified ? "\u2713 " + ev.status : "\u2715 " + (ev.status || "FAILED");
    dom.eventlogCount.textContent = String(ev.events_replayed || 0) + " TCG_PCR_EVENT2 records";
    dom.eventlogBanks.textContent =
      "SHA-256: " + (ev.sha256_matched ? "OK" : "FAIL") + " | SHA-384: " + (ev.sha384_matched ? "OK" : "FAIL");
    dom.eventlogSpoof.textContent = ev.spoofed_log_supplied ? "YES (FORGED LOG SUBMITTED)" : "NO (GENUINE LOG)";
    dom.eventlogMismatched.textContent =
      (ev.mismatched_pcrs || []).length > 0
        ? ev.mismatched_pcrs.map((p) => "PCR[" + p + "]").join(", ")
        : "None (0 mismatched)";
    dom.quoteNonceStatus.textContent = q.verified
      ? "FRESH MATCH (" + shortHex(q.expected_nonce_hex, 10, 6) + ")"
      : (q.status || "REJECTED") + (q.error ? " \u2014 " + q.error : "");
    dom.policypcrDetail.textContent = seal.key_unsealed
      ? "UNSEALED (FP " + shortHex(seal.unsealed_key_fingerprint_hex, 12, 6) + ")"
      : "SEAL LOCKED (" + (seal.unseal_status || "DENIED_PCR_MISMATCH") + ")";
    dom.eventlogDetailBox.className =
      "stage-detail-box " + (ev.verified && q.verified ? "detail-ok" : "detail-bad");
    dom.eventlogDetailBox.textContent = ev.detail || "No event log detail.";

    /* PCR[0..9] Table */
    const pcrRows = report.pcr_comparison || [];
    const divergedCount = (report.diverged_pcrs || []).length;
    dom.pcrDivergedBadge.className =
      "pill-tag " + (divergedCount === 0 ? "pill-emerald" : "pill-crimson");
    dom.pcrDivergedBadge.textContent =
      divergedCount === 0 ? "\u2713 0 DIVERGED" : "\u2715 " + divergedCount + " DIVERGED";

    clearNode(dom.pcrDiffTbody);
    if (pcrRows.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-cell", "No PCR measurements returned.");
      td.setAttribute("colspan", "6");
      tr.appendChild(td);
      dom.pcrDiffTbody.appendChild(tr);
    } else {
      for (let i = 0; i < pcrRows.length; i += 1) {
        const p = pcrRows[i];
        const tr = el("tr", p.matches_golden ? "" : "row-diverged");
        const th = el("th", "", "PCR[" + p.pcr_index + "]");
        th.setAttribute("scope", "row");
        tr.appendChild(th);
        tr.appendChild(el("td", "", p.role || "--"));

        const tdGolden = el("td", "hash-cell", shortHex(p.golden_sha256_hex, 16, 10));
        tdGolden.title = p.golden_sha256_hex || "";
        tr.appendChild(tdGolden);

        const tdLive = el(
          "td",
          p.sha256_matches ? "hash-cell" : "hash-cell hash-cell-mismatch",
          shortHex(p.live_sha256_hex, 16, 10)
        );
        tdLive.title = p.live_sha256_hex || "";
        tr.appendChild(tdLive);

        const td384 = el("td");
        td384.appendChild(
          el(
            "span",
            "pill-tag " + (p.sha384_matches ? "pill-emerald" : "pill-crimson"),
            p.sha384_matches ? "SHA-384 MATCH" : "SHA-384 DIFF"
          )
        );
        tr.appendChild(td384);

        const tdVerdict = el("td");
        tdVerdict.appendChild(
          el(
            "span",
            "pill-tag " + (p.matches_golden ? "pill-emerald" : "pill-crimson"),
            p.matches_golden ? "\u2713 GOLDEN MATCH" : "\u2715 DIVERGED"
          )
        );
        tr.appendChild(tdVerdict);
        dom.pcrDiffTbody.appendChild(tr);
      }
    }

    /* Golden Byte Diff Strip */
    clearNode(dom.goldenDiffStrip);
    const gdiff = report.golden_diff;
    if (gdiff && !gdiff.matches_golden && Array.isArray(gdiff.diffs) && gdiff.diffs.length > 0) {
      dom.goldenDiffStrip.appendChild(
        el("strong", "", "GOLDEN MANIFEST BYTE-DIFF PINPOINTED (" + gdiff.diffs.length + " divergence" + (gdiff.diffs.length === 1 ? "" : "s") + "):")
      );
      for (let i = 0; i < gdiff.diffs.length; i += 1) {
        const d = gdiff.diffs[i];
        let desc = "[" + d.kind + "] " + d.module_name + " (" + d.stage + ")";
        if (d.first_diff_offset !== null && d.first_diff_offset !== undefined) {
          desc +=
            " @ offset 0x" + Number(d.first_diff_offset).toString(16) +
            " (" + d.changed_bytes + "B / " + d.changed_bits + " bit" + (d.changed_bits === 1 ? "" : "s") + ")";
          if (d.expected_byte !== null && d.actual_byte !== null) {
            desc +=
              " expected 0x" + Number(d.expected_byte).toString(16).padStart(2, "0") +
              " -> actual 0x" + Number(d.actual_byte).toString(16).padStart(2, "0");
          }
        }
        dom.goldenDiffStrip.appendChild(el("div", "", desc));
      }
      dom.goldenDiffStrip.hidden = false;
    } else {
      dom.goldenDiffStrip.hidden = true;
    }

    renderFindingsList(dom.findingsList, dom.findingsCountBadge, report.findings || []);
  }

  function renderFindingsList(listEl, badgeEl, findings) {
    if (badgeEl) {
      badgeEl.className = "pill-tag " + (findings.length === 0 ? "pill-emerald" : "pill-crimson");
      badgeEl.textContent =
        findings.length === 0
          ? "\u2713 0 FINDINGS"
          : findings.length + " FINDING" + (findings.length === 1 ? "" : "S");
    }
    clearNode(listEl);
    if (findings.length === 0) {
      listEl.appendChild(
        el("li", "pass-banner", "\u2713 Zero firmware, Secure Boot, entropy, DMAR, CVM, or isolation anomalies detected.")
      );
      return;
    }
    for (let i = 0; i < findings.length; i += 1) {
      const f = findings[i];
      const sev = String(f.severity || "INFO").toLowerCase();
      const li = el("li", "finding-item finding-" + sev);
      const main = el("div", "finding-main");
      const top = el("div", "finding-top");
      const sevPill = el(
        "span",
        "pill-tag " +
          (sev === "critical" ? "pill-crimson" : sev === "high" ? "pill-amber" : sev === "medium" ? "pill-cyan" : "pill-emerald"),
        f.severity || "INFO"
      );
      top.appendChild(sevPill);
      top.appendChild(el("span", "finding-code", f.code || "FINDING"));
      top.appendChild(el("span", "finding-subject", f.subject || "--"));
      main.appendChild(top);
      main.appendChild(el("div", "finding-msg", f.message || ""));
      li.appendChild(main);
      li.appendChild(
        el("span", "finding-deduction", f.score_deduction > 0 ? "-" + f.score_deduction + " pts" : "0 pts")
      );
      listEl.appendChild(li);
    }
  }

  /* ------------------------------------------------------------------------
   * TAB 2: Multi-Zone 16-Node Fleet Matrix & Autonomous Remediation Timeline
   * --------------------------------------------------------------------- */

  function renderZonesGrid(zones) {
    clearNode(dom.fleetZonesGrid);
    if (!Array.isArray(zones) || zones.length === 0) {
      return;
    }
    for (let i = 0; i < zones.length; i += 1) {
      const z = zones[i];
      const cls =
        z.quarantined === 0
          ? "zone-card-ok"
          : z.admitted > 0
            ? "zone-card-warn"
            : "zone-card-bad";
      const card = el("article", "zone-card " + cls);
      const top = el("div", "zone-card-top");
      top.appendChild(el("strong", "zone-name", z.zone));
      top.appendChild(
        el(
          "span",
          "pill-tag " + (z.quarantined === 0 ? "pill-emerald" : "pill-crimson"),
          z.admitted + "/" + z.total + " ADMITTED"
        )
      );
      card.appendChild(top);
      card.appendChild(
        el(
          "div",
          "zone-stats",
          "Quarantined: " + z.quarantined + " \u2022 Avg Score: " + Number(z.avg_score || 0).toFixed(1) + "/100"
        )
      );
      dom.fleetZonesGrid.appendChild(card);
    }
  }

  function renderRemediationBannerAndTimeline(rem) {
    if (!rem) {
      dom.remediationDeltaBanner.hidden = true;
      dom.remediationTimelineSection.hidden = true;
      clearNode(dom.remediationTimelineList);
      return;
    }

    dom.remediationRunTitle.textContent =
      "CLOSED-LOOP AUTONOMOUS REMEDIATION (" + rem.remediation_run_id + " \u2022 " + rem.policy_profile + ")";
    const allClean = rem.after_quarantined === 0 && rem.all_dice_verified && rem.all_nv_policy_unsealed;
    dom.remediationRunBadge.className = "pill-tag " + (allClean ? "pill-emerald" : "pill-amber");
    dom.remediationRunBadge.textContent = allClean
      ? "\u2713 " + rem.remediated_nodes + " NODES HEALED"
      : rem.after_quarantined + " STILL QUARANTINED";

    dom.remDeltaAdmitted.textContent =
      rem.before_admitted + "/" + rem.fleet_size + " \u2192 " + rem.after_admitted + "/" + rem.fleet_size + " ADMITTED";
    dom.remDeltaQuarantined.textContent =
      rem.before_quarantined + "/" + rem.fleet_size + " \u2192 " + rem.after_quarantined + "/" + rem.fleet_size + " QUARANTINED";
    dom.remDeltaPq.textContent =
      rem.pq_sessions_reprovisioned + "/" + rem.fleet_size + " ML-KEM-1024+X25519";
    dom.remDeltaScore.textContent =
      Number(rem.before_avg_score || 0).toFixed(1) + " \u2192 " + Number(rem.after_avg_score || 0).toFixed(1) + "/100";
    dom.remDeltaGates.textContent =
      "DICE:" + (rem.all_dice_verified ? "100%" : "FAIL") +
      " | NV:" + (rem.all_nv_policy_unsealed ? "UNSEALED" : "LOCKED");
    dom.remediationDeltaBanner.hidden = false;

    const results = rem.node_results || [];
    const remediatedList = results.filter((nr) => nr.remediated || (nr.actions && nr.actions.length > 0));
    clearNode(dom.remediationTimelineList);
    if (remediatedList.length === 0) {
      dom.remediationTimelineSection.hidden = true;
      return;
    }

    dom.remediationTimelineCount.textContent = remediatedList.length + " REMEDIATED NODES";
    for (let i = 0; i < remediatedList.length; i += 1) {
      const nr = remediatedList[i];
      const details = document.createElement("details");
      details.className = "timeline-node-details";
      if (i === 0) {
        details.open = true;
      }

      const summary = document.createElement("summary");
      summary.className = "timeline-summary";
      const leftTxt =
        nr.node_id + " [" + nr.zone + "] \u2022 " + nr.initial_scenario_id +
        " (" + nr.before_decision + " " + nr.before_score + " \u2192 " + nr.after_decision + " " + nr.after_score + ")";
      summary.appendChild(el("span", "", leftTxt));
      const rightTxt =
        (nr.actions || []).length + " actions" +
        (nr.pq_session_provisioned ? " \u2022 PQ FP " + shortHex(nr.pq_session_fingerprint_hex, 10, 4) : "");
      summary.appendChild(el("span", "pill-tag pill-emerald", rightTxt));
      details.appendChild(summary);

      const ul = el("ul", "timeline-steps-list");
      const actions = nr.actions || [];
      for (let j = 0; j < actions.length; j += 1) {
        const act = actions[j];
        const li = el("li", "timeline-step");
        li.appendChild(el("span", "timeline-step-num", "STEP " + act.step));
        li.appendChild(el("span", "timeline-step-code", (act.verified ? "\u2713 " : "\u2715 ") + act.action_code));
        li.appendChild(el("span", "timeline-step-target", "[" + act.target + "]"));
        li.appendChild(el("span", "", act.description));
        ul.appendChild(li);
      }
      details.appendChild(ul);
      dom.remediationTimelineList.appendChild(details);
    }
    dom.remediationTimelineSection.hidden = false;
  }

  function renderFleetTab(fleet) {
    clearNode(dom.fleetGrid);
    if (!fleet || !Array.isArray(fleet.nodes)) {
      renderZonesGrid([]);
      dom.fleetRunId.textContent = "--";
      dom.fleetAvgScore.textContent = "--";
      dom.fleetRatio.textContent = "--";
      dom.fleetGoldenHash.textContent = "--";
      dom.fleetGrid.appendChild(
        el("div", "empty-item", "Click 'ATTEST FLEET (16 NODES)' to attest all classified multi-zone bare-metal enclaves.")
      );
      return;
    }

    renderZonesGrid(fleet.zones || []);

    dom.fleetRunId.textContent =
      fleet.fleet_run_id + " (" + (fleet.policy_profile || "CLASSIFIED_TOP_SECRET") + ", seed " + fleet.seed + ")";
    dom.fleetAvgScore.textContent = Number(fleet.fleet_assurance_avg || 0).toFixed(1) + " / 100";
    dom.fleetRatio.textContent =
      fleet.admitted_count + " ADMITTED / " + fleet.quarantined_count + " QUARANTINED";
    dom.fleetGoldenHash.textContent = shortHex(fleet.golden_composite_sha256_hex, 20, 12);
    dom.fleetGoldenHash.title = fleet.golden_composite_sha256_hex || "";

    dom.fleetFilterAll.textContent = "ALL (" + fleet.total_nodes + ")";
    dom.fleetFilterAdmitted.textContent = "ADMITTED (" + fleet.admitted_count + ")";
    dom.fleetFilterQuarantined.textContent = "QUARANTINED (" + fleet.quarantined_count + ")";

    const filtered = fleet.nodes.filter((n) => {
      if (state.fleetFilter === "ALL") {
        return true;
      }
      return n.decision === state.fleetFilter;
    });

    if (filtered.length === 0) {
      dom.fleetGrid.appendChild(el("div", "empty-item", "No fleet nodes match this filter."));
      return;
    }

    for (let i = 0; i < filtered.length; i += 1) {
      const node = filtered[i];
      const admitted = node.decision === "ADMITTED";
      const isSelected = state.activeNodeId === node.node_id;

      const wrap = el("div", "fleet-card-wrap");
      const card = document.createElement("button");
      card.type = "button";
      card.className =
        "fleet-card " + (admitted ? "fleet-card-admitted" : "fleet-card-quarantined");
      card.setAttribute("aria-pressed", isSelected ? "true" : "false");

      const top = el("div", "fleet-card-top");
      const idWrap = el("div");
      idWrap.appendChild(el("div", "fleet-node-id", node.node_id));
      idWrap.appendChild(el("div", "fleet-zone", node.zone));
      top.appendChild(idWrap);
      top.appendChild(
        el(
          "span",
          "verdict-badge " + (admitted ? "verdict-admitted" : "verdict-quarantined"),
          (admitted ? "\u2713 " : "\u2715 ") + node.decision
        )
      );
      card.appendChild(top);

      card.appendChild(el("div", "fleet-scenario-slug", node.scenario_id));

      const scoreRow = el("div", "fleet-score-row");
      scoreRow.appendChild(el("span", "", "ASSURANCE SCORE"));
      scoreRow.appendChild(el("strong", "", node.assurance_score + " / 100"));
      card.appendChild(scoreRow);

      const meter = document.createElement("meter");
      meter.className = "score-meter";
      meter.min = 0;
      meter.max = 100;
      meter.low = 70;
      meter.high = 99;
      meter.optimum = 100;
      meter.value = Number(node.assurance_score || 0);
      meter.setAttribute("aria-label", node.node_id + " assurance score " + node.assurance_score + " out of 100");
      card.appendChild(meter);

      const gates = el("div", "fleet-gates-row");
      const addGate = (label, ok) => {
        gates.appendChild(
          el("span", "gate-chip " + (ok ? "gate-pass" : "gate-fail"), (ok ? "\u2713 " : "\u2715 ") + label)
        );
      };
      addGate("TPM", Boolean(node.quote_verified) && Boolean(node.event_log_verified));
      if (node.dice_verified !== undefined) {
        addGate("DICE", Boolean(node.dice_verified));
      }
      if (node.pq_ek_verified !== undefined) {
        addGate("PQ-EK", Boolean(node.pq_ek_verified));
      }
      if (node.cvm_verified !== undefined) {
        addGate("CVM", Boolean(node.cvm_verified));
      }
      if (node.acpi_pcie_clean !== undefined) {
        addGate("DMAR/PCIe", Boolean(node.acpi_pcie_clean));
      }
      if (node.nv_anti_rollback_ok !== undefined) {
        addGate("NV", Boolean(node.nv_anti_rollback_ok));
      }
      addGate("SECBOOT", Boolean(node.secure_boot_passed));
      addGate("EPT", Boolean(node.isolation_passed));
      card.appendChild(gates);

      const foot = el("div", "fleet-card-foot");
      const divStr =
        (node.diverged_pcrs || []).length > 0
          ? "PCR diff: [" + node.diverged_pcrs.join(",") + "]"
          : "0 PCR diffs";
      foot.appendChild(el("span", "", node.findings_count + " findings \u2022 " + divStr));
      foot.appendChild(el("span", "fleet-inspect-cta", "INSPECT \u2192"));
      card.appendChild(foot);

      card.addEventListener("click", () => {
        if (node.attestation) {
          state.activeNodeId = node.node_id;
          state.selectedStageKey = null;
          state.selectedDiceLayer = 0;
          setActiveReport(node.attestation);
          renderFleetTab(state.fleetReport);
          activateTab("boot", false);
          showToast(
            "Inspecting " + node.node_id + " (" + node.zone + " / " + node.scenario_id + ")",
            admitted ? "emerald" : "crimson"
          );
        }
      });

      wrap.appendChild(card);

      if (!admitted) {
        const remBtn = el(
          "button",
          "node-remediate-btn",
          "\u2726 REMEDIATE " + node.node_id.toUpperCase()
        );
        remBtn.type = "button";
        remBtn.addEventListener("click", () => {
          runNodeRemediation(node.node_id, node.scenario_id);
        });
        wrap.appendChild(remBtn);
      }

      dom.fleetGrid.appendChild(wrap);
    }
  }

  /* ------------------------------------------------------------------------
   * TAB 3: EPT / IOMMU Isolation Map + ACPI DMAR + PCIe ACS + Boot Guard
   * --------------------------------------------------------------------- */

  function renderIsolationSvg(isolation) {
    const svg = dom.svgIsolationMap;
    clearNode(svg);
    svg.appendChild(
      svgEl("title", null, "Stage-2 EPT, IOMMU DMA, and SMM SMRAM Physical Memory Isolation Map")
    );

    for (let gx = 50; gx < 1000; gx += 50) {
      svg.appendChild(svgEl("line", { x1: gx, y1: 0, x2: gx, y2: 420, class: "svg-grid-line" }));
    }

    if (!isolation || !Array.isArray(isolation.domain_map)) {
      svg.appendChild(
        svgEl("text", { x: 500, y: 215, "text-anchor": "middle", class: "svg-block-sub" },
          "Awaiting Stage-2 EPT / IOMMU isolation map...")
      );
      return;
    }

    const locks = isolation.smm_locks || {};
    const regions = isolation.domain_map;
    const violations = isolation.violations || [];

    svg.appendChild(svgEl("rect", { x: 16, y: 12, width: 968, height: 34, rx: 6, class: "svg-header-bar" }));
    svg.appendChild(
      svgEl("text", { x: 28, y: 33, class: "svg-header-title" }, "PHYSICAL ADDRESS-SPACE PROOF (5 HARDWARE DOMAINS)")
    );

    const drawSvgLock = (x, label, ok) => {
      svg.appendChild(svgEl("rect", { x: x, y: 18, width: 102, height: 22, rx: 11, class: ok ? "svg-lock-ok" : "svg-lock-bad" }));
      svg.appendChild(
        svgEl(
          "text",
          { x: x + 51, y: 32.5, "text-anchor": "middle", class: ok ? "svg-stage-badge-ok" : "svg-stage-badge-bad" },
          (ok ? "\u2713 " : "\u2715 ") + label
        )
      );
    };

    drawSvgLock(644, "D_LCK", Boolean(locks.smm_d_lck));
    drawSvgLock(754, "TSEG", Boolean(locks.smm_tseg_locked));
    drawSvgLock(864, "No-RWX", !Boolean(locks.smm_rwx_present));

    const pointSet = new Set();
    for (let i = 0; i < regions.length; i += 1) {
      pointSet.add(Number(regions[i].base));
      pointSet.add(Number(regions[i].end));
    }
    for (let i = 0; i < violations.length; i += 1) {
      const v = violations[i];
      if (v.overlap_base !== null && v.overlap_base !== undefined && v.overlap_size) {
        pointSet.add(Number(v.overlap_base));
        pointSet.add(Number(v.overlap_base) + Number(v.overlap_size));
      }
    }

    const sortedPts = Array.from(pointSet).sort((a, b) => a - b);
    const axisLeft = 176;
    const axisRight = 972;
    const axisSpan = axisRight - axisLeft;

    const mapAddrToX = (addr) => {
      const num = Number(addr);
      if (sortedPts.length <= 1) {
        return axisLeft;
      }
      const exactIdx = sortedPts.indexOf(num);
      if (exactIdx !== -1) {
        return axisLeft + (exactIdx / (sortedPts.length - 1)) * axisSpan;
      }
      for (let i = 0; i < sortedPts.length - 1; i += 1) {
        if (num >= sortedPts[i] && num <= sortedPts[i + 1]) {
          const frac = (num - sortedPts[i]) / Math.max(1, sortedPts[i + 1] - sortedPts[i]);
          return axisLeft + ((i + frac) / (sortedPts.length - 1)) * axisSpan;
        }
      }
      return axisRight;
    };

    const laneTop = 84;
    const laneH = 54;
    const laneGap = 6;
    const totalLanesBottom = laneTop + DOMAIN_LANES.length * laneH + (DOMAIN_LANES.length - 1) * laneGap;

    const labelStep = Math.max(1, Math.ceil(sortedPts.length / 7));
    for (let i = 0; i < sortedPts.length; i += 1) {
      const x = mapAddrToX(sortedPts[i]);
      svg.appendChild(svgEl("line", { x1: x, y1: 72, x2: x, y2: totalLanesBottom, class: "svg-axis-tick" }));
      if (i % labelStep === 0 || i === sortedPts.length - 1) {
        svg.appendChild(
          svgEl("text", { x: x, y: 66, "text-anchor": i === sortedPts.length - 1 ? "end" : "middle", class: "svg-axis-label" }, "0x" + sortedPts[i].toString(16))
        );
      }
    }

    const laneYByKey = {};
    for (let i = 0; i < DOMAIN_LANES.length; i += 1) {
      const lane = DOMAIN_LANES[i];
      const y = laneTop + i * (laneH + laneGap);
      laneYByKey[lane.key] = y;
      svg.appendChild(svgEl("rect", { x: 16, y: y, width: 968, height: laneH, rx: 6, class: "svg-lane-bg" }));
      svg.appendChild(svgEl("text", { x: 26, y: y + 23, class: "svg-lane-title" }, lane.title));
      svg.appendChild(svgEl("text", { x: 26, y: y + 40, class: "svg-lane-ring" }, lane.ring));
    }

    const overlapViolations = violations.filter(
      (v) => v.kind === "DOMAIN_OVERLAP" && v.overlap_base !== null && v.overlap_size
    );
    for (let i = 0; i < overlapViolations.length; i += 1) {
      const ov = overlapViolations[i];
      const x1 = mapAddrToX(ov.overlap_base);
      const x2 = mapAddrToX(Number(ov.overlap_base) + Number(ov.overlap_size));
      const yA = laneYByKey[ov.primary_domain];
      const yB = laneYByKey[ov.secondary_domain];
      const bandTop = yA !== undefined && yB !== undefined ? Math.min(yA, yB) : laneTop;
      const bandBot = yA !== undefined && yB !== undefined ? Math.max(yA, yB) + laneH : totalLanesBottom;
      svg.appendChild(
        svgEl("rect", {
          x: x1,
          y: bandTop,
          width: Math.max(24, x2 - x1),
          height: bandBot - bandTop,
          rx: 4,
          class: "svg-overlap-band",
        })
      );
    }

    for (let i = 0; i < regions.length; i += 1) {
      const r = regions[i];
      const laneIdx = DOMAIN_LANES.findIndex((l) => l.key === r.domain);
      if (laneIdx === -1) {
        continue;
      }
      const lane = DOMAIN_LANES[laneIdx];
      const y = laneYByKey[r.domain] + 8;
      const barH = laneH - 16;
      const x1 = mapAddrToX(r.base);
      const x2 = mapAddrToX(r.end);
      const barW = Math.max(38, x2 - x1);
      const clampedX = Math.min(x1, axisRight - barW);

      svg.appendChild(
        svgEl("rect", {
          x: clampedX,
          y: y,
          width: barW,
          height: barH,
          rx: 5,
          class: r.has_violation ? "svg-region-violation" : lane.cls,
        })
      );
      const maxChars = Math.max(6, Math.floor((barW - 10) / 6));
      svg.appendChild(svgEl("text", { x: clampedX + 6, y: y + 15, class: "svg-region-label" }, truncText(r.label, maxChars)));
      svg.appendChild(
        svgEl(
          "text",
          { x: clampedX + 6, y: y + 30, class: r.has_violation ? "svg-stage-badge-bad" : "svg-region-perms" },
          truncText(r.perms_str + (r.has_violation ? " !" : ""), maxChars)
        )
      );
    }

    for (let i = 0; i < overlapViolations.length; i += 1) {
      const ov = overlapViolations[i];
      const x1 = mapAddrToX(ov.overlap_base);
      const x2 = mapAddrToX(Number(ov.overlap_base) + Number(ov.overlap_size));
      const midX = Math.min(860, Math.max(260, (x1 + x2) / 2));
      const pillY = 88 + i * 24;
      const textStr =
        "OVERLAP: " + ov.primary_domain + " \u2194 " + (ov.secondary_domain || "?") +
        " (" + formatBytes(ov.overlap_size) + ")";
      const pillW = Math.min(270, Math.max(180, textStr.length * 6.2));
      svg.appendChild(svgEl("rect", { x: midX - pillW / 2, y: pillY, width: pillW, height: 20, rx: 10, class: "svg-overlap-pill" }));
      svg.appendChild(svgEl("text", { x: midX, y: pillY + 13.5, "text-anchor": "middle", class: "svg-overlap-text" }, textStr));
    }

    svg.appendChild(
      svgEl(
        "text",
        { x: 24, y: 408, class: isolation.passed ? "svg-status-ok" : "svg-status-bad" },
        isolation.passed
          ? "\u2713 STAGE-2 EPT / IOMMU / SMM ISOLATION PROVEN \u2014 0 OVERLAPS, STRICT W^X, SMM LOCKED"
          : "\u2715 HARDWARE ISOLATION BREACH DETECTED \u2014 " + violations.length + " INVARIANT VIOLATION" + (violations.length === 1 ? "" : "S")
      )
    );
    svg.appendChild(
      svgEl("text", { x: 976, y: 408, "text-anchor": "end", class: "svg-block-sub" }, (isolation.domains_checked || 5) + " domains \u2022 " + regions.length + " regions")
    );
  }

  function renderAcpiPcieTables(acpi) {
    clearNode(dom.dmarTbody);
    clearNode(dom.pcieTbody);

    if (!acpi) {
      dom.bgStatusBadge.className = "pill-tag pill-neutral";
      dom.bgStatusBadge.textContent = "UNAVAILABLE";
      dom.bgProfile.textContent = "--";
      dom.bgVerifiedBoot.textContent = "--";
      dom.bgMeasuredBoot.textContent = "--";
      dom.bgFuses.textContent = "--";
      dom.bgNvEpoch.textContent = "--";
      dom.bgDmarSummary.textContent = "--";
      dom.dmarStatusBadge.textContent = "0 UNITS";
      dom.pcieStatusBadge.textContent = "0 DEVICES";
      return;
    }

    const bg = acpi.boot_guard || {};
    const bgOk =
      acpi.boot_guard_profile_code === 5 &&
      Boolean(acpi.boot_guard_locked) &&
      Boolean(acpi.nv_epoch_ok);
    dom.bgStatusBadge.className = "pill-tag " + (bgOk ? "pill-emerald" : "pill-crimson");
    dom.bgStatusBadge.textContent = bgOk ? "\u2713 PROFILE-5 LOCKED" : "\u2715 POLICY BREACH";
    dom.bgProfile.textContent =
      "Profile-" + acpi.boot_guard_profile_code + " (" + acpi.boot_guard_profile + ")";
    dom.bgVerifiedBoot.textContent = bg.verified_boot_enabled ? "ENABLED" : "DISABLED";
    dom.bgMeasuredBoot.textContent = bg.measured_boot_enabled ? "ENABLED" : "DISABLED";
    dom.bgFuses.textContent = bg.fused_locked ? "LOCKED (OTP FPF)" : "UNLOCKED (MUTABLE)";
    dom.bgNvEpoch.textContent =
      "Observed " + bg.observed_nv_epoch + " / Min " + bg.min_nv_epoch + (acpi.nv_epoch_ok ? " [OK]" : " [ROLLBACK]");
    dom.bgDmarSummary.textContent =
      acpi.dmar_active_count + "/" + acpi.dmar_units_checked + " DMAR active \u2022 " + acpi.pcie_devices_checked + " PCIe endpoints";

    /* ACPI DMAR Table */
    const units = acpi.dmar_units || [];
    const dmarAllActive = units.length > 0 && units.every((u) => u.dmar_enabled && u.interrupt_remapping);
    dom.dmarStatusBadge.className = "pill-tag " + (dmarAllActive ? "pill-emerald" : "pill-crimson");
    dom.dmarStatusBadge.textContent = acpi.dmar_active_count + "/" + units.length + " ACTIVE";

    if (units.length === 0) {
      const tr = el("tr", "row-diverged");
      const td = el("td", "empty-cell", "ZERO ACPI DMAR remapping units declared!");
      td.setAttribute("colspan", "4");
      tr.appendChild(td);
      dom.dmarTbody.appendChild(tr);
    } else {
      for (let i = 0; i < units.length; i += 1) {
        const u = units[i];
        const ok = Boolean(u.dmar_enabled) && Boolean(u.interrupt_remapping);
        const tr = el("tr", ok ? "" : "row-diverged");
        const th = el("th", "", u.unit_id);
        th.setAttribute("scope", "row");
        tr.appendChild(th);

        const tdDmar = el("td");
        tdDmar.appendChild(
          el("span", "pill-tag " + (u.dmar_enabled ? "pill-emerald" : "pill-crimson"), u.dmar_enabled ? "ENABLED" : "DISABLED")
        );
        tr.appendChild(tdDmar);

        const tdIr = el("td");
        tdIr.appendChild(
          el("span", "pill-tag " + (u.interrupt_remapping ? "pill-emerald" : "pill-amber"), u.interrupt_remapping ? "ENABLED" : "DISABLED")
        );
        tr.appendChild(tdIr);

        tr.appendChild(el("td", "mono-val", (u.covered_bdf_devices || []).join(", ") || "(none)"));
        dom.dmarTbody.appendChild(tr);
      }
    }

    /* PCIe Endpoints Table */
    const devs = acpi.pcie_devices || [];
    dom.pcieStatusBadge.className = "pill-tag " + (acpi.passed ? "pill-emerald" : "pill-crimson");
    dom.pcieStatusBadge.textContent = devs.length + " DEVICES";

    if (devs.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-cell", "No PCIe devices enumerated.");
      td.setAttribute("colspan", "8");
      tr.appendChild(td);
      dom.pcieTbody.appendChild(tr);
    } else {
      for (let i = 0; i < devs.length; i += 1) {
        const d = devs[i];
        const devBad =
          (d.bus_master_enabled && (!d.iommu_mapped || !d.acs_enabled)) ||
          (d.hotplug_exposed && (!d.iommu_mapped || !d.acs_enabled)) ||
          (d.option_rom_present && !d.option_rom_signed);
        const tr = el("tr", devBad ? "row-diverged" : "");

        const th = el("th", "", d.bdf);
        th.setAttribute("scope", "row");
        tr.appendChild(th);
        tr.appendChild(el("td", "", d.name));
        tr.appendChild(el("td", "mono-val", formatHex16(d.vendor_id) + ":" + formatHex16(d.device_id)));
        tr.appendChild(el("td", "mono-val", d.bus_master_enabled ? "ON" : "OFF"));

        const tdAcs = el("td");
        tdAcs.appendChild(
          el("span", "pill-tag " + (d.acs_enabled ? "pill-emerald" : "pill-crimson"), d.acs_enabled ? "ACS ON" : "NO ACS")
        );
        tr.appendChild(tdAcs);

        const tdIommu = el("td");
        tdIommu.appendChild(
          el("span", "pill-tag " + (d.iommu_mapped ? "pill-emerald" : "pill-crimson"), d.iommu_mapped ? "MAPPED" : "UNMAPPED")
        );
        tr.appendChild(tdIommu);

        tr.appendChild(el("td", "mono-val", d.hotplug_exposed ? "HOTPLUG" : "INTERNAL"));

        const tdOprom = el("td");
        if (!d.option_rom_present) {
          tdOprom.appendChild(el("span", "pill-tag pill-neutral", "NONE"));
        } else {
          tdOprom.appendChild(
            el(
              "span",
              "pill-tag " + (d.option_rom_signed ? "pill-emerald" : "pill-crimson"),
              d.option_rom_signed ? "\u2713 SIGNED" : "\u2715 UNSIGNED"
            )
          );
        }
        tr.appendChild(tdOprom);
        dom.pcieTbody.appendChild(tr);
      }
    }
  }

  function renderIsolationTab(report) {
    if (!report || !report.isolation) {
      renderIsolationSvg(null);
      renderAcpiPcieTables(null);
      return;
    }

    const iso = report.isolation;
    const acpi = report.acpi_pcie_report || null;
    const locks = iso.smm_locks || {};

    const setLockBadge = (node, label, ok) => {
      node.className = "lock-badge " + (ok ? "lock-pass" : "lock-fail");
      node.textContent = (ok ? "\u2713 " : "\u2715 ") + label + ": " + (ok ? "LOCKED" : "BREACH");
    };
    setLockBadge(dom.badgeSmmDlck, "D_LCK", Boolean(locks.smm_d_lck));
    setLockBadge(dom.badgeSmmTseg, "TSEG", Boolean(locks.smm_tseg_locked));
    dom.badgeSmmNorwx.className = "lock-badge " + (!locks.smm_rwx_present ? "lock-pass" : "lock-fail");
    dom.badgeSmmNorwx.textContent = !locks.smm_rwx_present ? "\u2713 No-RWX: ENFORCED" : "\u2715 No-RWX: RWX FOUND";

    renderIsolationSvg(iso);
    renderAcpiPcieTables(acpi);

    const isoViolations = iso.violations || [];
    const hwViolations = (acpi && acpi.violations) || [];
    const totalViolations = isoViolations.length + hwViolations.length;
    dom.isolationViolationsBadge.className =
      "pill-tag " + (totalViolations === 0 ? "pill-emerald" : "pill-crimson");
    dom.isolationViolationsBadge.textContent =
      totalViolations === 0 ? "\u2713 0 VIOLATIONS" : "\u2715 " + totalViolations + " VIOLATIONS";

    clearNode(dom.isolationViolationsList);
    if (totalViolations === 0) {
      dom.isolationViolationsList.appendChild(
        el(
          "li",
          "pass-banner",
          "\u2713 All 5 hardware privilege domains, ACPI DMAR units, PCIe ACS/Option-ROMs, and Boot Guard Profile-5 passed with zero violations."
        )
      );
    } else {
      for (let i = 0; i < isoViolations.length; i += 1) {
        const v = isoViolations[i];
        const li = el("li", "finding-item finding-critical");
        const main = el("div", "finding-main");
        const top = el("div", "finding-top");
        top.appendChild(el("span", "pill-tag pill-crimson", v.kind || "VIOLATION"));
        top.appendChild(
          el("span", "finding-code", v.primary_domain + (v.secondary_domain ? " \u2194 " + v.secondary_domain : ""))
        );
        top.appendChild(
          el("span", "finding-subject", v.primary_region + (v.secondary_region ? " / " + v.secondary_region : ""))
        );
        main.appendChild(top);
        main.appendChild(el("div", "finding-msg", v.description || ""));
        li.appendChild(main);
        if (v.overlap_base !== null && v.overlap_base !== undefined && v.overlap_size) {
          li.appendChild(
            el("span", "finding-deduction", "0x" + Number(v.overlap_base).toString(16) + " (" + formatBytes(v.overlap_size) + ")")
          );
        }
        dom.isolationViolationsList.appendChild(li);
      }
      for (let i = 0; i < hwViolations.length; i += 1) {
        const hv = hwViolations[i];
        const li = el("li", "finding-item finding-critical");
        const main = el("div", "finding-main");
        const top = el("div", "finding-top");
        top.appendChild(el("span", "pill-tag pill-crimson", hv.code || hv.kind));
        top.appendChild(el("span", "finding-subject", hv.subject || "PLATFORM"));
        main.appendChild(top);
        main.appendChild(el("div", "finding-msg", hv.description || ""));
        li.appendChild(main);
        dom.isolationViolationsList.appendChild(li);
      }
    }

    const regions = iso.domain_map || [];
    dom.isolationRegionsBadge.textContent = regions.length + " REGIONS";
    clearNode(dom.isolationRegionsTbody);
    if (regions.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-cell", "No physical regions in isolation manifest.");
      td.setAttribute("colspan", "8");
      tr.appendChild(td);
      dom.isolationRegionsTbody.appendChild(tr);
    } else {
      for (let i = 0; i < regions.length; i += 1) {
        const r = regions[i];
        const tr = el("tr", r.has_violation ? "row-diverged" : "");
        const th = el("th", "", r.label);
        th.setAttribute("scope", "row");
        tr.appendChild(th);
        tr.appendChild(el("td", "mono-val", r.domain));
        tr.appendChild(el("td", "hash-cell", r.base_hex));
        tr.appendChild(el("td", "hash-cell", r.end_hex));
        tr.appendChild(el("td", "mono-val", formatBytes(r.size)));
        tr.appendChild(el("td", "mono-val", r.perms_str));
        tr.appendChild(el("td", "mono-val", r.dma_accessible ? "DMA-ENABLED" : "ISOLATED"));
        const tdStatus = el("td");
        tdStatus.appendChild(
          el("span", "pill-tag " + (r.has_violation ? "pill-crimson" : "pill-emerald"), r.has_violation ? "\u2715 VIOLATION" : "\u2713 ISOLATED")
        );
        tr.appendChild(tdStatus);
        dom.isolationRegionsTbody.appendChild(tr);
      }
    }
  }

  /* ------------------------------------------------------------------------
   * TAB 4: Interactive TCG DICE Identity SVG (1000x420) & CVM SEV-SNP / TDX
   * --------------------------------------------------------------------- */

  function renderDiceLayerDetail(layer) {
    if (!layer) {
      dom.diceLayerDetail.className = "stage-detail-box";
      dom.diceLayerDetail.textContent = "Click any DICE layer node above to inspect its certificate chain and golden CDI comparison.";
      return;
    }
    const ok = Boolean(layer.fw_digest_matches) && Boolean(layer.cdi_matches) && Boolean(layer.alias_key_matches);
    dom.diceLayerDetail.className = "stage-detail-box " + (ok ? "detail-ok" : "detail-bad");
    clearNode(dom.diceLayerDetail);
    dom.diceLayerDetail.appendChild(
      el(
        "div",
        "",
        "Layer " + layer.layer_index + " [" + layer.layer_name + "] SVN " + layer.svn +
          " | FW:" + (layer.fw_digest_matches ? "MATCH" : "DRIFT") +
          " | CDI:" + (layer.cdi_matches ? "MATCH" : "DRIFT") +
          " | AliasKey:" + (layer.alias_key_matches ? "MATCH" : "DRIFT")
      )
    );
    dom.diceLayerDetail.appendChild(
      el(
        "div",
        "",
        "Live CDI FP:   " + shortHex(layer.cdi_fingerprint_hex, 20, 12) +
          " | Golden: " + shortHex(layer.golden_cdi_fingerprint_hex, 20, 12)
      )
    );
    dom.diceLayerDetail.appendChild(
      el(
        "div",
        "",
        "Live AliasKey: " + shortHex(layer.alias_pub_hex, 20, 12) +
          " | Golden: " + shortHex(layer.golden_alias_pub_hex, 20, 12)
      )
    );
    dom.diceLayerDetail.appendChild(
      el("div", "", "Ed25519 Cert Sig: " + shortHex(layer.signature_hex, 28, 16))
    );
  }

  function renderDiceGraphSvg(dice) {
    const svg = dom.svgDiceGraph;
    clearNode(svg);
    svg.appendChild(
      svgEl("title", null, "TCG DICE Layered Hardware Identity Derivation and Drift Detection Graph")
    );

    const defs = svgEl("defs");
    const mkArrow = (id, fill) => {
      const marker = svgEl("marker", {
        id: id,
        viewBox: "0 0 10 10",
        refX: "8",
        refY: "5",
        markerWidth: "6",
        markerHeight: "6",
        orient: "auto-start-reverse",
      });
      marker.appendChild(svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: fill }));
      return marker;
    };
    defs.appendChild(mkArrow("dice-arrow-cyan", "#22D3EE"));
    defs.appendChild(mkArrow("dice-arrow-ok", "#10B981"));
    defs.appendChild(mkArrow("dice-arrow-drift", "#F43F5E"));
    svg.appendChild(defs);

    for (let gx = 50; gx < 1000; gx += 50) {
      svg.appendChild(svgEl("line", { x1: gx, y1: 0, x2: gx, y2: 420, class: "svg-grid-line" }));
    }
    for (let gy = 42; gy < 420; gy += 42) {
      svg.appendChild(svgEl("line", { x1: 0, y1: gy, x2: 1000, y2: gy, class: "svg-grid-line" }));
    }

    if (!dice || !Array.isArray(dice.layers)) {
      svg.appendChild(
        svgEl("text", { x: 500, y: 215, "text-anchor": "middle", class: "svg-block-sub" },
          "Awaiting TCG DICE layered hardware identity telemetry...")
      );
      return;
    }

    /* Header Bar */
    svg.appendChild(svgEl("rect", { x: 16, y: 12, width: 968, height: 34, rx: 6, class: "svg-header-bar" }));
    svg.appendChild(
      svgEl("text", { x: 28, y: 33, class: "svg-header-title" }, "TCG DICE HARDWARE IDENTITY CHAIN (RFC 5869 HKDF-SHA256 + ED25519)")
    );
    svg.appendChild(
      svgEl(
        "text",
        { x: 970, y: 33, "text-anchor": "end", class: dice.verified ? "svg-status-ok" : "svg-status-bad" },
        dice.verified
          ? "\u2713 CHAIN VERIFIED \u2014 ZERO IDENTITY DRIFT"
          : "\u2715 " + (dice.status || "IDENTITY DRIFT") + " (" + (dice.drifted_layers || []).length + " LAYERS)"
      )
    );

    /* Root Node: UDS -> DeviceID (x=18..178) */
    const yNode = 74;
    const hNode = 136;
    svg.appendChild(svgEl("rect", { x: 18, y: yNode, width: 160, height: hNode, rx: 10, class: "svg-dice-root" }));
    svg.appendChild(svgEl("text", { x: 30, y: yNode + 22, class: "svg-stage-kicker" }, "SILICON OTP FUSE"));
    svg.appendChild(svgEl("text", { x: 30, y: yNode + 42, class: "svg-block-title" }, "UDS \u2192 DeviceID"));
    svg.appendChild(svgEl("text", { x: 30, y: yNode + 64, class: "svg-stage-module" }, "Root Ed25519 Key"));
    svg.appendChild(svgEl("text", { x: 30, y: yNode + 84, class: "svg-block-sub" }, shortHex(dice.device_id_pub_hex, 10, 6)));
    svg.appendChild(svgEl("text", { x: 30, y: yNode + 106, class: "svg-stage-kicker" }, "UDS: [REDACTED]"));
    svg.appendChild(svgEl("text", { x: 30, y: yNode + 124, class: "svg-status-ok" }, "\u2713 ROOT ANCHORED"));

    /* 3 Chained Layers: CDI_0, CDI_1, CDI_2 */
    const layers = dice.layers;
    const layerXs = [214, 420, 626];
    const layerW = 170;

    for (let i = 0; i < layers.length && i < 3; i += 1) {
      const layer = layers[i];
      const lx = layerXs[i];
      const ok = Boolean(layer.fw_digest_matches) && Boolean(layer.cdi_matches) && Boolean(layer.alias_key_matches);
      const prevRight = i === 0 ? 178 : layerXs[i - 1] + layerW;

      svg.appendChild(
        svgEl("line", {
          x1: prevRight,
          y1: yNode + hNode / 2,
          x2: lx - 4,
          y2: yNode + hNode / 2,
          class: ok ? "svg-bus-line-ok" : "svg-bus-line-bad",
          "marker-end": ok ? "url(#dice-arrow-ok)" : "url(#dice-arrow-drift)",
        })
      );
      svg.appendChild(
        svgEl("text", { x: (prevRight + lx) / 2, y: yNode + hNode / 2 - 8, "text-anchor": "middle", class: "svg-stage-kicker" }, "HKDF")
      );

      const g = svgEl("g", {
        class: "svg-stage-group",
        tabindex: "0",
        role: "button",
        "aria-label":
          "DICE Layer " + layer.layer_index + " " + layer.layer_name + (ok ? " verified" : " drifted"),
      });

      const boxCls =
        (ok ? "svg-dice-ok" : "svg-dice-drift") +
        (state.selectedDiceLayer === i ? " svg-stage-selected" : "");
      g.appendChild(svgEl("rect", { x: lx, y: yNode, width: layerW, height: hNode, rx: 10, class: boxCls }));
      g.appendChild(svgEl("text", { x: lx + 12, y: yNode + 21, class: "svg-stage-kicker" }, "CDI_" + layer.layer_index + " \u2022 SVN " + layer.svn));
      g.appendChild(svgEl("text", { x: lx + 12, y: yNode + 40, class: "svg-stage-name" }, truncText(layer.layer_name, 19)));
      g.appendChild(
        svgEl("text", { x: lx + 12, y: yNode + 60, class: "svg-stage-module" }, "CDI: " + shortHex(layer.cdi_fingerprint_hex, 8, 5))
      );
      g.appendChild(
        svgEl("text", { x: lx + 12, y: yNode + 78, class: "svg-stage-module" }, "Key: " + shortHex(layer.alias_pub_hex, 8, 5))
      );
      g.appendChild(
        svgEl(
          "text",
          { x: lx + 12, y: yNode + 98, class: layer.fw_digest_matches ? "svg-stage-badge-ok" : "svg-stage-badge-bad" },
          "FW Digest: " + (layer.fw_digest_matches ? "MATCH" : "TAMPERED")
        )
      );
      g.appendChild(
        svgEl(
          "text",
          { x: lx + 12, y: yNode + 122, class: ok ? "svg-status-ok" : "svg-status-bad" },
          ok ? "\u2713 IDENTITY INTACT" : "\u2715 CDI / ALIAS DRIFT"
        )
      );

      const idxCopy = i;
      const onPick = () => {
        state.selectedDiceLayer = idxCopy;
        renderDiceLayerDetail(layer);
        renderDiceGraphSvg(dice);
      };
      g.addEventListener("click", onPick);
      g.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          onPick();
        }
      });
      svg.appendChild(g);
    }

    /* Final Leaf AliasKey Node (x=832..982) */
    const leafOk = Boolean(dice.verified);
    svg.appendChild(
      svgEl("line", {
        x1: 796,
        y1: yNode + hNode / 2,
        x2: 828,
        y2: yNode + hNode / 2,
        class: leafOk ? "svg-bus-line-ok" : "svg-bus-line-bad",
        "marker-end": leafOk ? "url(#dice-arrow-ok)" : "url(#dice-arrow-drift)",
      })
    );
    svg.appendChild(
      svgEl("rect", {
        x: 832,
        y: yNode,
        width: 150,
        height: hNode,
        rx: 10,
        class: leafOk ? "svg-dice-ok" : "svg-dice-drift",
      })
    );
    svg.appendChild(svgEl("text", { x: 844, y: yNode + 21, class: "svg-stage-kicker" }, "OPERATIONAL ID"));
    svg.appendChild(svgEl("text", { x: 844, y: yNode + 42, class: "svg-block-title" }, "AliasKey_2"));
    svg.appendChild(svgEl("text", { x: 844, y: yNode + 64, class: "svg-stage-module" }, "Pub: " + shortHex(dice.leaf_alias_pub_hex, 8, 4)));
    svg.appendChild(svgEl("text", { x: 844, y: yNode + 84, class: "svg-stage-module" }, "CDI: " + shortHex(dice.leaf_cdi_fingerprint_hex, 8, 4)));
    svg.appendChild(
      svgEl("text", { x: 844, y: yNode + 122, class: leafOk ? "svg-status-ok" : "svg-status-bad" }, leafOk ? "\u2713 TRUSTED LEAF" : "\u2715 DRIFT REJECTED")
    );

    /* Bottom Ed25519 Certificate Endorsement Strip */
    svg.appendChild(svgEl("rect", { x: 18, y: 244, width: 964, height: 158, rx: 10, class: "svg-header-bar" }));
    svg.appendChild(
      svgEl("text", { x: 34, y: 268, class: "svg-block-title" }, "CHAINED ED25519 DICE CERTIFICATE ENDORSEMENTS & CASCADING DRIFT TRACE")
    );

    const issuers = ["DeviceIdKey", "AliasKey_0", "AliasKey_1"];
    for (let i = 0; i < layers.length && i < 3; i += 1) {
      const layer = layers[i];
      const ok = Boolean(layer.fw_digest_matches) && Boolean(layer.cdi_matches) && Boolean(layer.alias_key_matches);
      const cx = 34 + i * 314;
      svg.appendChild(
        svgEl("rect", {
          x: cx,
          y: 284,
          width: 300,
          height: 102,
          rx: 8,
          class: ok ? "svg-dice-cert-ok" : "svg-dice-cert-drift",
        })
      );
      svg.appendChild(
        svgEl("text", { x: cx + 12, y: 304, class: "svg-stage-name" }, "CERT #" + i + ": " + issuers[i] + " \u2192 AliasKey_" + i)
      );
      svg.appendChild(
        svgEl("text", { x: cx + 12, y: 324, class: "svg-block-sub" }, "Layer: " + layer.layer_name + " (SVN " + layer.svn + ")")
      );
      svg.appendChild(
        svgEl("text", { x: cx + 12, y: 342, class: "svg-block-sub" }, "Live CDI:   " + shortHex(layer.cdi_fingerprint_hex, 12, 8))
      );
      svg.appendChild(
        svgEl("text", { x: cx + 12, y: 358, class: "svg-block-sub" }, "Golden CDI: " + shortHex(layer.golden_cdi_fingerprint_hex, 12, 8))
      );
      svg.appendChild(
        svgEl(
          "text",
          { x: cx + 12, y: 376, class: ok ? "svg-stage-badge-ok" : "svg-stage-badge-bad" },
          ok ? "\u2713 ED25519 SIG + GOLDEN CDI MATCH" : "\u2715 1-BIT TAMPER CASCADED CDI + ALIAS KEY"
        )
      );
    }
  }

  function renderDiceAndCvmTab(report) {
    const dice = report && report.dice_report;
    const cvm = report && report.cvm_report;

    /* DICE Section */
    renderDiceGraphSvg(dice);
    clearNode(dom.diceLayersTbody);

    if (dice) {
      dom.diceStatusBadge.className = "pill-tag " + (dice.verified ? "pill-emerald" : "pill-crimson");
      dom.diceStatusBadge.textContent = "DICE: " + (dice.verified ? "\u2713 VERIFIED" : "\u2715 " + dice.status);
      const driftedCount = (dice.drifted_layers || []).length;
      dom.diceDriftedBadge.className = "pill-tag " + (driftedCount === 0 ? "pill-emerald" : "pill-crimson");
      dom.diceDriftedBadge.textContent = driftedCount === 0 ? "\u2713 0 DRIFTED" : "\u2715 " + driftedCount + " DRIFTED";

      dom.diceDeviceId.textContent = shortHex(dice.device_id_pub_hex, 16, 10);
      dom.diceDeviceId.title = dice.device_id_pub_hex || "";
      dom.diceLeafAlias.textContent = shortHex(dice.leaf_alias_pub_hex, 16, 10);
      dom.diceLeafAlias.title = dice.leaf_alias_pub_hex || "";
      dom.diceLeafCdi.textContent = shortHex(dice.leaf_cdi_fingerprint_hex, 16, 10);
      dom.diceLeafCdi.title = dice.leaf_cdi_fingerprint_hex || "";
      dom.diceLayersCount.textContent = String(dice.layers_verified) + " / " + (dice.layers || []).length;
      dom.diceDriftedLayers.textContent =
        driftedCount > 0 ? dice.drifted_layers.join(", ") : "None (all layers match golden)";
      dom.diceChainError.textContent = dice.error || "All Ed25519 layer certificates verified";

      const layers = dice.layers || [];
      dom.diceTableBadge.textContent = layers.length + " LAYERS";
      const pickIdx = Math.min(state.selectedDiceLayer, Math.max(0, layers.length - 1));
      renderDiceLayerDetail(layers[pickIdx] || null);

      for (let i = 0; i < layers.length; i += 1) {
        const l = layers[i];
        const ok = Boolean(l.fw_digest_matches) && Boolean(l.cdi_matches) && Boolean(l.alias_key_matches);
        const tr = el("tr", ok ? "" : "row-diverged");
        const th = el("th", "", "L" + l.layer_index + " " + l.layer_name);
        th.setAttribute("scope", "row");
        tr.appendChild(th);
        tr.appendChild(el("td", "mono-val", String(l.svn)));
        tr.appendChild(el("td", l.fw_digest_matches ? "hash-cell" : "hash-cell hash-cell-mismatch", shortHex(l.fw_digest_sha256_hex, 12, 8)));
        tr.appendChild(el("td", l.cdi_matches ? "hash-cell" : "hash-cell hash-cell-mismatch", shortHex(l.cdi_fingerprint_hex, 12, 8)));
        tr.appendChild(el("td", l.alias_key_matches ? "hash-cell" : "hash-cell hash-cell-mismatch", shortHex(l.alias_pub_hex, 12, 8)));
        const tdV = el("td");
        tdV.appendChild(
          el("span", "pill-tag " + (ok ? "pill-emerald" : "pill-crimson"), ok ? "\u2713 MATCH" : "\u2715 DRIFTED")
        );
        tr.appendChild(tdV);
        dom.diceLayersTbody.appendChild(tr);
      }
    } else {
      dom.diceStatusBadge.className = "pill-tag pill-neutral";
      dom.diceStatusBadge.textContent = "DICE: STANDBY";
      const tr = el("tr");
      const td = el("td", "empty-cell", "Awaiting TCG DICE identity telemetry.");
      td.setAttribute("colspan", "6");
      tr.appendChild(td);
      dom.diceLayersTbody.appendChild(tr);
    }

    /* CVM SEV-SNP / Intel TDX Section */
    clearNode(dom.cvmViolationsList);
    if (cvm) {
      dom.cvmStatusBadge.className = "pill-tag " + (cvm.passed ? "pill-emerald" : "pill-crimson");
      dom.cvmStatusBadge.textContent = "CVM: " + (cvm.passed ? "\u2713 ATTESTED" : "\u2715 COMPROMISED");
      dom.cvmArchBadge.textContent = String(cvm.architecture || "SEV_SNP").replace("_", "-");
      dom.cvmChipId.textContent = cvm.chip_id_hex || "--";
      dom.cvmVcekSig.textContent = cvm.signature_valid ? "\u2713 VALID ED25519 VCEK" : "\u2715 INVALID VCEK SIG";
      dom.cvmDebugFlag.textContent = cvm.debug_disabled
        ? "\u2713 DEBUG DISABLED (RAM sealed)"
        : "\u2715 DEBUG_ALLOWED = TRUE (CRITICAL LEAK)";
      dom.cvmTcbSvns.textContent =
        "BL:" + cvm.tcb_bootloader_svn + " / TEE:" + cvm.tcb_tee_svn + " / uCode:" + cvm.tcb_microcode_svn +
        (cvm.tcb_compliant ? " [OK]" : " [STALE TCB]");
      dom.cvmMeasurementStatus.textContent = cvm.measurement_matched
        ? "\u2713 SHA-384 LAUNCH DIGEST MATCHED"
        : "\u2715 LAUNCH MEASUREMENT MISMATCH";
      dom.cvmNoncePolicies.textContent =
        "Nonce:" + (cvm.nonce_matched ? "OK" : "FAIL") +
        " | SMT:" + (cvm.policy_smt_allowed ? "ON" : "OFF") +
        " | MIG:" + (cvm.policy_migrate_ma ? "ON" : "OFF");
      dom.cvmVcekPub.textContent = shortHex(cvm.vcek_pub_key_hex, 16, 10);
      dom.cvmVcekPub.title = cvm.vcek_pub_key_hex || "";
      dom.cvmLaunchHash.textContent = shortHex(cvm.launch_measurement_hex, 18, 12);
      dom.cvmLaunchHash.title = cvm.launch_measurement_hex || "";

      const cvmViols = cvm.violations || [];
      if (cvmViols.length === 0) {
        dom.cvmViolationsList.appendChild(
          el("li", "pass-banner", "\u2713 Confidential VM VCEK signature, SHA-384 launch measurement, TCB SVNs, and non-debug policy verified.")
        );
      } else {
        for (let i = 0; i < cvmViols.length; i += 1) {
          const v = cvmViols[i];
          const li = el("li", "finding-item finding-critical");
          const main = el("div", "finding-main");
          const top = el("div", "finding-top");
          top.appendChild(el("span", "pill-tag pill-crimson", v.code || v.kind));
          main.appendChild(top);
          main.appendChild(el("div", "finding-msg", v.description || ""));
          li.appendChild(main);
          dom.cvmViolationsList.appendChild(li);
        }
      }
    } else {
      dom.cvmStatusBadge.className = "pill-tag pill-neutral";
      dom.cvmStatusBadge.textContent = "CVM: STANDBY";
      dom.cvmViolationsList.appendChild(el("li", "empty-item", "Awaiting Confidential VM telemetry."));
    }
  }

  /* ------------------------------------------------------------------------
   * TAB 5: Signed SBOM (veriboot-sbom-v2), Hex-Dump Diff & Custom SPI Lab
   * --------------------------------------------------------------------- */

  function renderHexDiffHunks(container, badgeEl, hunks, emptyText) {
    clearNode(container);
    const list = Array.isArray(hunks) ? hunks : [];
    if (badgeEl) {
      badgeEl.className = "pill-tag " + (list.length === 0 ? "pill-emerald" : "pill-crimson");
      badgeEl.textContent =
        list.length === 0
          ? "\u2713 0 HUNKS"
          : "\u2715 " + list.length + " DIFF HUNK" + (list.length === 1 ? "" : "S");
    }
    if (list.length === 0) {
      container.appendChild(el("div", "empty-item", emptyText || "Zero byte-level SPI mutations detected."));
      return;
    }

    for (let i = 0; i < list.length; i += 1) {
      const h = list[i];
      const card = el("article", "hex-hunk-card");
      const head = el("div", "hex-hunk-head");
      const modTitle = (h.module_name || "raw-spi-image") + " @ offset 0x" + Number(h.first_diff_offset || 0).toString(16);
      head.appendChild(el("strong", "", modTitle));
      head.appendChild(
        el(
          "span",
          "",
          h.changed_bytes + " changed B / " + h.changed_bits + " bit-flip" + (h.changed_bits === 1 ? "" : "s") +
            " (window start 0x" + Number(h.start_offset || 0).toString(16) + ")"
        )
      );
      card.appendChild(head);

      const pre = el("pre", "hex-hunk-pre");
      pre.setAttribute("tabindex", "0");
      pre.setAttribute("role", "region");
      pre.setAttribute("aria-label", "Forensic hex dump diff for " + modTitle);
      const code = document.createElement("code");
      const dumpText =
        h.formatted_dump ||
        ("GOLDEN:   " + h.golden_hex + "\nOBSERVED: " + h.observed_hex + "\nXOR MASK: " + h.xor_delta_hex);
      code.textContent = dumpText;
      pre.appendChild(code);
      card.appendChild(pre);
      container.appendChild(card);
    }
  }

  function renderSbomPayload(sbomResp) {
    state.sbomCache = sbomResp;
    clearNode(dom.sbomComponentsTbody);
    if (!sbomResp || !sbomResp.sbom) {
      dom.sbomSigBadge.className = "pill-tag pill-neutral";
      dom.sbomSigBadge.textContent = "SIGNATURE: --";
      const tr = el("tr");
      const td = el("td", "empty-cell", "Click 'FETCH LIVE SBOM' to load signed firmware inventory.");
      td.setAttribute("colspan", "9");
      tr.appendChild(td);
      dom.sbomComponentsTbody.appendChild(tr);
      return;
    }

    const sbom = sbomResp.sbom;
    const sigOk = Boolean(sbomResp.signature_verified);
    dom.sbomSchemaBadge.textContent = sbom.schema || "veriboot-sbom-v2";
    dom.sbomSigBadge.className = "pill-tag " + (sigOk ? "pill-emerald" : "pill-crimson");
    dom.sbomSigBadge.textContent = sigOk ? "\u2713 ED25519 SIGNED" : "\u2715 SIGNATURE INVALID";

    const comps = sbom.components || [];
    const verifiedCount = comps.filter((c) => c.verdict === "VERIFIED").length;
    const failedCount = comps.length - verifiedCount;

    dom.sbomPlatformAuthor.textContent = (sbom.platform_id || "--") + " \u2022 " + (sbom.author || "LIMITLESS (Barbu Mario-Mihael)");
    dom.sbomComponentCounts.textContent = comps.length + " total (" + verifiedCount + " verified / " + failedCount + " failed)";
    dom.sbomSignerId.textContent = sbom.signer_key_id || "--";
    dom.sbomImageHashes.textContent =
      "B3:" + shortHex(sbom.image_blake3_hex, 12, 6) + " | S256:" + shortHex(sbom.image_sha256_hex, 12, 6);

    for (let i = 0; i < comps.length; i += 1) {
      const c = comps[i];
      const ok = c.verdict === "VERIFIED";
      const tr = el("tr", ok ? "" : "row-diverged");
      const th = el("th", "", c.name);
      th.setAttribute("scope", "row");
      tr.appendChild(th);
      tr.appendChild(el("td", "mono-val", c.stage));
      tr.appendChild(el("td", "mono-val", "PCR[" + c.pcr_target + "]"));
      tr.appendChild(el("td", "mono-val", String(c.security_version)));
      tr.appendChild(el("td", "mono-val", formatBytes(c.size_bytes)));
      const tdS256 = el("td", "hash-cell", shortHex(c.sha256_hex, 10, 6));
      tdS256.title = c.sha256_hex || "";
      tr.appendChild(tdS256);
      const tdB3 = el("td", "hash-cell", shortHex(c.blake3_hex, 10, 6));
      tdB3.title = c.blake3_hex || "";
      tr.appendChild(tdB3);
      tr.appendChild(el("td", "mono-val", Number(c.shannon_entropy || 0).toFixed(2) + " b/B"));
      const tdV = el("td");
      tdV.appendChild(el("span", "pill-tag " + (ok ? "pill-emerald" : "pill-crimson"), c.verdict));
      tr.appendChild(tdV);
      dom.sbomComponentsTbody.appendChild(tr);
    }

    if (Array.isArray(sbomResp.hex_diffs)) {
      renderHexDiffHunks(
        dom.hexDiffContainer,
        dom.hexDiffBadge,
        sbomResp.hex_diffs,
        "Zero byte-level SPI mutations for scenario " + sbomResp.scenario_id + "."
      );
    }
  }

  function renderSbomSummaryFallback(report) {
    if (!report) {
      return;
    }
    const sum = report.sbom_summary;
    if (sum) {
      dom.sbomSchemaBadge.textContent = sum.schema || "veriboot-sbom-v2";
      dom.sbomSigBadge.className = "pill-tag " + (sum.signature_verified ? "pill-emerald" : "pill-crimson");
      dom.sbomSigBadge.textContent = sum.signature_verified ? "\u2713 ED25519 SIGNED" : "\u2715 UNVERIFIED";
      dom.sbomPlatformAuthor.textContent = (sum.platform_id || "--") + " \u2022 " + (sum.author || "LIMITLESS (Barbu Mario-Mihael)");
      dom.sbomComponentCounts.textContent =
        sum.component_count + " total (" + sum.verified_components + " verified / " + sum.failed_components + " failed)";
      dom.sbomSignerId.textContent = sum.signer_key_id || "--";
      dom.sbomImageHashes.textContent =
        "B3:" + shortHex(sum.image_blake3_hex, 12, 6) + " | S256:" + shortHex(sum.image_sha256_hex, 12, 6);
    }
    renderHexDiffHunks(
      dom.hexDiffContainer,
      dom.hexDiffBadge,
      report.hex_diffs || [],
      "Zero byte-level SPI mutations for scenario " + (report.scenario_id || "--") +
        ". Try evil-maid-spi-patch, dbx-rollback-attack, dice-cdi-identity-drift, or supply-chain-multi-fault."
    );
  }

  async function fetchSbomForScenario(scenarioId, announce) {
    const id = scenarioId || (state.activeReport && state.activeReport.scenario_id) || dom.selectScenario.value || "healthy-measured-boot";
    const seed = getSeedValue();
    try {
      const resp = await apiFetch(
        "/api/v1/sbom/" + encodeURIComponent(id) + "?seed=" + encodeURIComponent(String(seed))
      );
      renderSbomPayload(resp);
      if (announce) {
        showToast("Loaded signed SBOM (" + id + ", " + (resp.sbom.components || []).length + " components)", "emerald");
      }
      return resp;
    } catch (err) {
      if (announce) {
        showToast("SBOM fetch failed: " + err.message, "crimson");
      }
      return null;
    }
  }

  async function downloadSbomJson() {
    const id = (state.activeReport && state.activeReport.scenario_id) || dom.selectScenario.value || "healthy-measured-boot";
    let payload = state.sbomCache;
    if (!payload || payload.scenario_id !== id) {
      payload = await fetchSbomForScenario(id, false);
    }
    if (!payload) {
      showToast("Unable to download SBOM JSON", "crimson");
      return;
    }
    const jsonText = JSON.stringify(payload, null, 2);
    const blob = new Blob([jsonText], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "veriboot-sbom-" + id + ".json";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => {
      URL.revokeObjectURL(url);
    }, 500);
    showToast("Downloaded veriboot-sbom-" + id + ".json", "emerald");
  }

  function buildTamperedFvh1Hex() {
    /* Synthetic FVH1 header ("FVH1" = 46564831) + mutated payload bytes to exercise live SPI audit */
    let hex = "4656483101000000100056455249424f4f542d4c41422d54414d5045520003000000deadbeef";
    for (let i = 0; i < 96; i += 1) {
      hex += ((i * 37 + 19) & 0xff).toString(16).padStart(2, "0");
    }
    return hex;
  }

  function buildHighEntropySpiHex() {
    /* Exact 256 unique bytes 0x00..0xFF => Shannon entropy = 8.000 bits/byte (> 7.2 alert threshold) */
    let hex = "";
    for (let i = 0; i < 256; i += 1) {
      hex += i.toString(16).padStart(2, "0");
    }
    return hex;
  }

  async function runCustomSpiAudit() {
    const rawHex = (dom.customSpiHex.value || "").trim();
    if (!rawHex) {
      showToast("Paste hex-encoded SPI-flash bytes or load a sample first.", "amber");
      return;
    }
    if (state.busy) {
      return;
    }
    setBusy(true);
    try {
      const res = await apiFetch("/api/v1/audit/custom-spi", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          spi_image_hex: rawHex,
          policy_profile: getSelectedPolicy(),
          seed: getSeedValue(),
        }),
      });
      const admitted = res.decision === "ADMITTED";
      dom.customSpiBadge.className = "pill-tag " + (admitted ? "pill-emerald" : "pill-crimson");
      dom.customSpiBadge.textContent = res.verdict + " / " + res.decision;
      dom.customSpiVerdict.textContent = res.verdict + " (" + res.decision + ")";
      dom.customSpiScore.textContent =
        res.assurance_score + "/100 \u2022 FVH1: " + (res.valid_fvh1_header ? "VALID" : "INVALID");
      dom.customSpiDiffStats.textContent =
        res.diff_hunk_count + " hunks \u2022 " + res.total_changed_bytes + " B / " + res.total_changed_bits + " bits";
      dom.customSpiEntropy.textContent =
        formatBytes(res.bytes_inspected) + " (golden " + formatBytes(res.golden_bytes) + ") \u2022 H=" +
        Number(res.max_padding_entropy || 0).toFixed(3) + " b/B";

      renderFindingsList(dom.customSpiFindings, null, res.findings || []);
      renderHexDiffHunks(
        dom.customSpiHexDiffs,
        null,
        res.hex_diffs || [],
        "Submitted SPI bytes matched golden reference identically."
      );
      dom.customSpiResult.hidden = false;
      showToast(
        "Custom SPI audited: " + res.decision + " (" + res.assurance_score + "/100, " + res.total_changed_bits + " bit diffs)",
        admitted ? "emerald" : "crimson"
      );
    } catch (err) {
      dom.customSpiBadge.className = "pill-tag pill-crimson";
      dom.customSpiBadge.textContent = "REJECTED";
      showToast("Custom SPI audit rejected: " + err.message, "crimson");
    } finally {
      setBusy(false);
    }
  }

  /* ------------------------------------------------------------------------
   * Right Side Rail: BLAKE3 / Ed25519 Transparency Ledger + Live SSE Stream
   * --------------------------------------------------------------------- */

  function setCheckTile(node, ok) {
    node.className = "check-tile " + (ok ? "check-pass" : "check-fail");
    const glyph = node.querySelector(".check-glyph");
    if (glyph) {
      glyph.textContent = ok ? "\u2713" : "\u2715";
    }
  }

  function renderLedgerCard(ledger) {
    state.ledgerReport = ledger;
    if (!ledger) {
      return;
    }

    const valid = Boolean(ledger.valid);
    dom.ledgerPill.className =
      "status-pill status-ledger " + (valid ? "ledger-valid" : "ledger-invalid");
    dom.ledgerPillText.textContent =
      (valid ? "LEDGER SEALED \u2022 " : "LEDGER ALERT \u2022 ") + (ledger.tree_size || 0) + " LEAVES";

    dom.ledgerStatusBadge.className = "pill-tag " + (valid ? "pill-emerald" : "pill-crimson");
    dom.ledgerStatusBadge.textContent = valid ? "\u2713 VERIFIED" : "\u2715 INVALID";

    setCheckTile(dom.chkSthSig, Boolean(ledger.signature_valid));
    setCheckTile(dom.chkMerkleRoot, Boolean(ledger.merkle_root_valid));
    setCheckTile(dom.chkInclusion, Boolean(ledger.all_inclusion_proofs_valid));
    setCheckTile(dom.chkConsistency, Boolean(ledger.consistency_valid));

    dom.ledgerTreeMeta.textContent =
      (ledger.tree_size || 0) + " leaves / " + (ledger.sth_checkpoints_verified || 0) + " STH checkpoints";
    dom.ledgerRootFull.textContent = ledger.root_hash || "--";
    dom.ledgerPubkeyFull.textContent = ledger.signer_public_key_hex || "--";
    dom.ledgerSigShort.textContent = shortHex(ledger.signature_hex, 24, 16);
    dom.ledgerSigShort.title = ledger.signature_hex || "";

    dom.kpiLedgerRoot.textContent = shortHex(ledger.root_hash, 10, 6);
    dom.kpiLedgerSub.textContent =
      (ledger.tree_size || 0) + " leaves \u2022 " + (valid ? "Verified STH" : "Check failed");

    const entries = ledger.latest_entries || [];
    dom.ledgerEntriesCount.textContent = String(entries.length);
    clearNode(dom.ledgerEntriesList);
    if (entries.length === 0) {
      dom.ledgerEntriesList.appendChild(
        el("li", "empty-item", "Transparency ledger empty \u2014 run attestation to seal verdicts.")
      );
      return;
    }

    for (let i = entries.length - 1; i >= 0; i -= 1) {
      const entry = entries[i];
      const admitted = entry.decision === "ADMITTED";
      const li = el(
        "li",
        "ledger-entry " + (admitted ? "ledger-entry-admitted" : "ledger-entry-quarantined")
      );
      const top = el("div", "ledger-entry-top");
      top.appendChild(
        el("strong", "", "#" + entry.leaf_index + " " + entry.node_id + " (" + entry.assurance_score + ")")
      );
      top.appendChild(
        el("span", "pill-tag " + (admitted ? "pill-emerald" : "pill-crimson"), entry.decision)
      );
      li.appendChild(top);
      li.appendChild(
        el("div", "ledger-entry-hash", entry.scenario_id + " \u2022 " + shortHex(entry.leaf_hash, 14, 8))
      );
      dom.ledgerEntriesList.appendChild(li);
    }
  }

  function matchesSseFilter(evtType) {
    const f = state.sseFilter;
    if (f === "ALL") {
      return true;
    }
    const norm = String(evtType || "").toUpperCase();
    if (f === "ATTEST") {
      return norm === "ATTEST" || norm === "FLEET";
    }
    return norm === f;
  }

  function buildSseRow(item) {
    const kind = String(item.event_type || "attest").toLowerCase();
    const rowClass =
      kind === "quarantine"
        ? "sse-row-quarantine"
        : kind === "remediate"
          ? "sse-row-remediate"
          : kind === "ledger"
            ? "sse-row-ledger"
            : kind === "fleet"
              ? "sse-row-fleet"
              : "sse-row-attest";
    const row = el("div", "sse-row " + rowClass);
    const meta = el("div", "sse-row-meta");
    const badgeClass =
      kind === "quarantine"
        ? "pill-crimson"
        : kind === "remediate"
          ? "pill-violet"
          : kind === "ledger"
            ? "pill-amber"
            : kind === "fleet"
              ? "pill-emerald"
              : "pill-cyan";
    meta.appendChild(el("span", "pill-tag " + badgeClass, kind.toUpperCase()));
    const hostLabel = item.node_id ? item.node_id + (item.zone ? " @ " + item.zone : "") : "veriboot-core";
    meta.appendChild(el("span", "", hostLabel));
    meta.appendChild(el("span", "", formatTime(item.timestamp)));
    row.appendChild(meta);
    row.appendChild(el("div", "sse-row-summary", item.summary || "Telemetry event received"));
    return row;
  }

  function renderSseFeed() {
    clearNode(dom.sseFeed);
    const visible = state.sseEvents.filter((item) => matchesSseFilter(item.event_type));
    if (visible.length === 0) {
      dom.sseFeed.appendChild(
        el("div", "empty-item", "No SSE telemetry events matching filter '" + state.sseFilter + "'.")
      );
      return;
    }
    for (let i = 0; i < visible.length; i += 1) {
      dom.sseFeed.appendChild(buildSseRow(visible[i]));
    }
  }

  function pushSseEvent(eventType, rawData) {
    let parsed = null;
    try {
      parsed = JSON.parse(rawData);
    } catch (_err) {
      parsed = {
        event_type: eventType,
        timestamp: new Date().toISOString(),
        summary: String(rawData || ""),
      };
    }
    if (!parsed.event_type) {
      parsed.event_type = eventType;
    }
    state.sseEvents.unshift(parsed);
    if (state.sseEvents.length > MAX_SSE_ITEMS) {
      state.sseEvents.length = MAX_SSE_ITEMS;
    }
    if (parsed.ledger_root_hash) {
      dom.kpiLedgerRoot.textContent = shortHex(parsed.ledger_root_hash, 10, 6);
      if (parsed.ledger_tree_size !== undefined) {
        dom.kpiLedgerSub.textContent = parsed.ledger_tree_size + " leaves \u2022 Live SSE";
      }
    }
    renderSseFeed();
  }

  function connectSse() {
    if (state.eventSource) {
      state.eventSource.close();
    }
    const es = new EventSource("/api/v1/stream");
    state.eventSource = es;

    es.onopen = () => {
      dom.sseStatusBadge.className = "pill-tag pill-emerald";
      dom.sseStatusBadge.textContent = "\u25CF LIVE";
    };

    es.onerror = () => {
      dom.sseStatusBadge.className = "pill-tag pill-amber";
      dom.sseStatusBadge.textContent = "RECONNECTING";
    };

    const eventNames = ["attest", "fleet", "quarantine", "remediate", "ledger"];
    for (let i = 0; i < eventNames.length; i += 1) {
      const name = eventNames[i];
      es.addEventListener(name, (ev) => {
        pushSseEvent(name, ev.data);
      });
    }
    es.onmessage = (ev) => {
      pushSseEvent("attest", ev.data);
    };
  }

  /* ------------------------------------------------------------------------
   * Unified Active Report State Renderer
   * --------------------------------------------------------------------- */

  function setActiveReport(report) {
    state.activeReport = report;
    renderContextRibbon(report);
    renderActiveReportKpis(report);
    renderBootChainSvg(report);
    renderBootDetailsAndTables(report);
    renderIsolationTab(report);
    renderDiceAndCvmTab(report);
    renderSbomSummaryFallback(report);
    if (report && report.scenario_id) {
      fetchSbomForScenario(report.scenario_id, false);
    }
  }

  /* ------------------------------------------------------------------------
   * API Operations
   * --------------------------------------------------------------------- */

  async function refreshControlStatus() {
    try {
      const status = await apiFetch("/api/v1/control/status");
      renderControlStatus(status);
    } catch (_err) {
      dom.healthPill.className = "status-pill status-error";
      dom.healthText.textContent = "CONTROL PLANE UNREACHABLE";
    }
  }

  async function refreshScenariosAndPolicies() {
    try {
      const [scData, polData] = await Promise.all([
        apiFetch("/api/v1/scenarios"),
        apiFetch("/api/v1/policies").catch(() => null),
      ]);
      renderScenarioOptions(scData);
      if (polData) {
        renderPolicyOptions(polData);
      }
    } catch (_err) {
      /* Pre-populated HTML options remain intact if engine is momentarily restarting. */
    }
  }

  async function verifyLedger(announce) {
    try {
      const ledger = await apiFetch("/api/v1/ledger/verify");
      renderLedgerCard(ledger);
      if (announce) {
        showToast(
          ledger.valid
            ? "Transparency Ledger VERIFIED (" + ledger.tree_size + " BLAKE3 leaves + Ed25519 STH)"
            : "Transparency Ledger verification FAILED: " + (ledger.error || "unknown error"),
          ledger.valid ? "emerald" : "crimson"
        );
      }
    } catch (err) {
      if (announce) {
        showToast("Ledger verification error: " + err.message, "crimson");
      }
    }
  }

  async function runFleetAttestation(announce) {
    if (state.busy) {
      return;
    }
    setBusy(true);
    try {
      const payload = {
        seed: getSeedValue(),
        policy_profile: getSelectedPolicy(),
        fleet_size: 16,
      };
      let fleet = null;
      try {
        fleet = await apiFetch("/api/v1/fleet/attest", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
      } catch (_v2Err) {
        fleet = await apiFetch("/api/v1/attest/fleet", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
      }

      state.fleetReport = fleet;
      state.remediationReport = null;
      renderRemediationBannerAndTimeline(null);
      renderFleetKpis(fleet);

      const nodes = fleet.nodes || [];
      let chosen = null;
      if (state.activeNodeId) {
        chosen = nodes.find((n) => n.node_id === state.activeNodeId) || null;
      }
      if (!chosen && nodes.length > 0) {
        chosen = nodes[0];
      }
      if (chosen && chosen.attestation) {
        state.activeNodeId = chosen.node_id;
        state.selectedStageKey = null;
        state.selectedDiceLayer = 0;
        setActiveReport(chosen.attestation);
      }

      renderFleetTab(fleet);
      await verifyLedger(false);
      await refreshControlStatus();

      if (announce) {
        showToast(
          "Fleet attested (" + (fleet.policy_profile || getSelectedPolicy()) + "): " +
            fleet.admitted_count + "/" + fleet.total_nodes + " ADMITTED, " +
            fleet.quarantined_count + "/" + fleet.total_nodes + " QUARANTINED",
          "emerald"
        );
      }
    } catch (err) {
      showToast("Fleet attestation failed: " + err.message, "crimson");
    } finally {
      setBusy(false);
    }
  }

  async function runFleetRemediation() {
    if (state.busy) {
      return;
    }
    setBusy(true);
    try {
      const rem = await apiFetch("/api/v1/remediate/fleet", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          seed: getSeedValue(),
          policy_profile: getSelectedPolicy(),
          fleet_size: 16,
        }),
      });
      state.remediationReport = rem;
      state.fleetReport = rem.after_fleet || state.fleetReport;
      renderFleetKpis(state.fleetReport);
      renderRemediationBannerAndTimeline(rem);
      renderFleetTab(state.fleetReport);

      const healed = (rem.node_results || []).find((nr) => nr.remediated && nr.after_attestation);
      if (healed) {
        state.activeNodeId = healed.node_id;
        state.selectedStageKey = null;
        state.selectedDiceLayer = 0;
        setActiveReport(healed.after_attestation);
      }

      activateTab("fleet", false);
      await verifyLedger(false);
      await refreshControlStatus();
      showToast(
        "Auto-remediation complete: " +
          rem.before_admitted + "/" + rem.fleet_size + " \u2192 " +
          rem.after_admitted + "/" + rem.fleet_size + " ADMITTED (" +
          rem.pq_sessions_reprovisioned + " PQ sessions provisioned)",
        "emerald"
      );
    } catch (err) {
      showToast("Fleet auto-remediation failed: " + err.message, "crimson");
    } finally {
      setBusy(false);
    }
  }

  async function runNodeRemediation(nodeId, scenarioId) {
    if (state.busy) {
      return;
    }
    setBusy(true);
    try {
      const nr = await apiFetch("/api/v1/remediate/node", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          node_id: nodeId,
          scenario_id: scenarioId,
          seed: getSeedValue(),
          policy_profile: getSelectedPolicy(),
        }),
      });
      if (nr.after_attestation) {
        state.activeNodeId = nr.node_id;
        state.selectedStageKey = null;
        state.selectedDiceLayer = 0;
        setActiveReport(nr.after_attestation);
      }
      if (state.fleetReport && Array.isArray(state.fleetReport.nodes)) {
        const target = state.fleetReport.nodes.find((n) => n.node_id === nodeId);
        if (target && nr.after_attestation) {
          target.decision = nr.after_decision;
          target.assurance_score = nr.after_score;
          target.quote_verified = true;
          target.event_log_verified = true;
          target.key_unsealed = true;
          target.secure_boot_passed = true;
          target.isolation_passed = true;
          target.dice_verified = nr.dice_verified_after;
          target.pq_ek_verified = true;
          target.pq_session_provisioned = nr.pq_session_provisioned;
          target.cvm_verified = true;
          target.acpi_pcie_clean = true;
          target.nv_anti_rollback_ok = nr.nv_policy_unsealed_after;
          target.findings_count = 0;
          target.diverged_pcrs = [];
          target.attestation = nr.after_attestation;
          state.fleetReport.admitted_count = state.fleetReport.nodes.filter((n) => n.decision === "ADMITTED").length;
          state.fleetReport.quarantined_count = state.fleetReport.nodes.length - state.fleetReport.admitted_count;
          renderFleetKpis(state.fleetReport);
          renderFleetTab(state.fleetReport);
        }
      }
      await verifyLedger(false);
      await refreshControlStatus();
      showToast(
        nodeId + " remediated (" + nr.before_score + " \u2192 " + nr.after_score + "/100, " +
          (nr.actions || []).length + " actions verified)",
        "emerald"
      );
    } catch (err) {
      showToast("Node remediation failed: " + err.message, "crimson");
    } finally {
      setBusy(false);
    }
  }

  async function runScenarioAttestation() {
    if (state.busy) {
      return;
    }
    setBusy(true);
    try {
      const scenarioId = dom.selectScenario.value || "healthy-measured-boot";
      const seed = getSeedValue();
      const simulateReplay = Boolean(dom.toggleStaleNonce.checked);
      const policyProfile = getSelectedPolicy();

      const report = await apiFetch("/api/v1/attest/scenario", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scenario_id: scenarioId,
          seed: seed,
          simulate_nonce_replay: simulateReplay,
          policy_profile: policyProfile,
        }),
      });

      state.activeNodeId = report.node_id;
      state.selectedStageKey = null;
      state.selectedDiceLayer = 0;
      setActiveReport(report);
      renderFleetTab(state.fleetReport);
      await verifyLedger(false);
      await refreshControlStatus();

      const admitted = report.decision === "ADMITTED";
      showToast(
        scenarioId + " [" + policyProfile + "]: " + report.decision + " (" + report.assurance_score + "/100)" +
          (simulateReplay ? " [Stale Nonce Replay Blocked]" : ""),
        admitted ? "emerald" : "crimson"
      );
    } catch (err) {
      showToast("Scenario attestation failed: " + err.message, "crimson");
    } finally {
      setBusy(false);
    }
  }

  async function runReset() {
    if (state.busy) {
      return;
    }
    setBusy(true);
    try {
      const res = await apiFetch("/api/v1/reset", { method: "POST" });
      state.fleetReport = null;
      state.remediationReport = null;
      state.activeReport = null;
      state.activeNodeId = null;
      state.selectedStageKey = null;
      state.selectedDiceLayer = 0;
      state.sbomCache = null;

      renderFleetKpis(null);
      renderContextRibbon(null);
      renderActiveReportKpis(null);
      renderBootChainSvg(null);
      renderIsolationSvg(null);
      renderAcpiPcieTables(null);
      renderDiceAndCvmTab(null);
      renderSbomPayload(null);
      renderRemediationBannerAndTimeline(null);
      renderFleetTab(null);
      renderPolicyEvaluation(null);
      renderNvAndPqCards(null);
      renderHexDiffHunks(dom.hexDiffContainer, dom.hexDiffBadge, [], "Session reset.");

      dom.customSpiResult.hidden = true;
      dom.customSpiBadge.className = "pill-tag pill-neutral";
      dom.customSpiBadge.textContent = "READY";

      clearNode(dom.pcrDiffTbody);
      const pTr = el("tr");
      const pTd = el("td", "empty-cell", "Session reset \u2014 run Fleet or Scenario attestation.");
      pTd.setAttribute("colspan", "6");
      pTr.appendChild(pTd);
      dom.pcrDiffTbody.appendChild(pTr);

      clearNode(dom.findingsList);
      dom.findingsList.appendChild(el("li", "empty-item", "Session reset \u2014 no active findings."));
      dom.goldenDiffStrip.hidden = true;
      dom.sbChainBadge.className = "pill-tag pill-neutral";
      dom.sbChainBadge.textContent = "STANDBY";
      dom.eventlogStatusBadge.className = "pill-tag pill-neutral";
      dom.eventlogStatusBadge.textContent = "STANDBY";
      dom.pcrDivergedBadge.className = "pill-tag pill-neutral";
      dom.pcrDivergedBadge.textContent = "0 DIVERGED";
      dom.findingsCountBadge.className = "pill-tag pill-neutral";
      dom.findingsCountBadge.textContent = "0 FINDINGS";
      dom.badgeSmmDlck.className = "lock-badge lock-neutral";
      dom.badgeSmmDlck.textContent = "D_LCK: --";
      dom.badgeSmmTseg.className = "lock-badge lock-neutral";
      dom.badgeSmmTseg.textContent = "TSEG: --";
      dom.badgeSmmNorwx.className = "lock-badge lock-neutral";
      dom.badgeSmmNorwx.textContent = "No-RWX: --";
      dom.isolationViolationsBadge.className = "pill-tag pill-neutral";
      dom.isolationViolationsBadge.textContent = "0 VIOLATIONS";
      dom.isolationRegionsBadge.textContent = "0 REGIONS";

      clearNode(dom.isolationViolationsList);
      dom.isolationViolationsList.appendChild(el("li", "empty-item", "Session reset."));
      clearNode(dom.isolationRegionsTbody);
      const iTr = el("tr");
      const iTd = el("td", "empty-cell", "Session reset \u2014 run Fleet or Scenario attestation.");
      iTd.setAttribute("colspan", "8");
      iTr.appendChild(iTd);
      dom.isolationRegionsTbody.appendChild(iTr);

      await verifyLedger(false);
      await refreshControlStatus();
      showToast(res.message || "Attestation session and ledger reset", "amber");
    } catch (err) {
      showToast("Reset failed: " + err.message, "crimson");
    } finally {
      setBusy(false);
    }
  }

  /* ------------------------------------------------------------------------
   * Filter Bindings & Bootstrap
   * --------------------------------------------------------------------- */

  function bindFleetFilters() {
    const buttons = [dom.fleetFilterAll, dom.fleetFilterAdmitted, dom.fleetFilterQuarantined];
    for (let i = 0; i < buttons.length; i += 1) {
      const btn = buttons[i];
      btn.addEventListener("click", () => {
        state.fleetFilter = btn.getAttribute("data-fleet-filter") || "ALL";
        for (let j = 0; j < buttons.length; j += 1) {
          buttons[j].setAttribute("aria-pressed", buttons[j] === btn ? "true" : "false");
        }
        renderFleetTab(state.fleetReport);
      });
    }
  }

  function bindSseFilters() {
    const buttons = [
      dom.sseFilterAll,
      dom.sseFilterAttest,
      dom.sseFilterQuarantine,
      dom.sseFilterRemediate,
      dom.sseFilterLedger,
    ];
    for (let i = 0; i < buttons.length; i += 1) {
      const btn = buttons[i];
      btn.addEventListener("click", () => {
        state.sseFilter = btn.getAttribute("data-sse-filter") || "ALL";
        for (let j = 0; j < buttons.length; j += 1) {
          buttons[j].setAttribute("aria-pressed", buttons[j] === btn ? "true" : "false");
        }
        renderSseFeed();
      });
    }
    dom.btnClearSse.addEventListener("click", () => {
      state.sseEvents = [];
      renderSseFeed();
    });
  }

  function cacheDom() {
    dom.healthPill = byId("health-pill");
    dom.healthText = byId("health-text");
    dom.ledgerPill = byId("ledger-pill");
    dom.ledgerPillText = byId("ledger-pill-text");

    dom.selectScenario = byId("select-scenario");
    dom.selectPolicy = byId("select-policy");
    dom.inputSeed = byId("input-seed");
    dom.toggleStaleNonce = byId("toggle-stale-nonce");
    dom.btnAttestFleet = byId("btn-attest-fleet");
    dom.btnRemediateHeader = byId("btn-remediate-header");
    dom.btnAttestScenario = byId("btn-attest-scenario");
    dom.btnVerifyLedger = byId("btn-verify-ledger");
    dom.btnExportDossier = byId("btn-export-dossier");
    dom.btnReset = byId("btn-reset");
    dom.toast = byId("console-toast");

    dom.kpiAdmitted = byId("kpi-admitted");
    dom.kpiAdmittedSub = byId("kpi-admitted-sub");
    dom.kpiQuarantined = byId("kpi-quarantined");
    dom.kpiQuarantinedSub = byId("kpi-quarantined-sub");
    dom.kpiScoreCard = byId("kpi-score-card");
    dom.kpiScore = byId("kpi-score");
    dom.kpiScoreSub = byId("kpi-score-sub");
    dom.kpiQuoteCard = byId("kpi-quote-card");
    dom.kpiQuote = byId("kpi-quote");
    dom.kpiQuoteSub = byId("kpi-quote-sub");
    dom.kpiUnsealCard = byId("kpi-unseal-card");
    dom.kpiUnseal = byId("kpi-unseal");
    dom.kpiUnsealSub = byId("kpi-unseal-sub");
    dom.kpiDiceCard = byId("kpi-dice-card");
    dom.kpiDice = byId("kpi-dice");
    dom.kpiDiceSub = byId("kpi-dice-sub");
    dom.kpiIsolationCard = byId("kpi-isolation-card");
    dom.kpiIsolation = byId("kpi-isolation");
    dom.kpiIsolationSub = byId("kpi-isolation-sub");
    dom.kpiLedgerRoot = byId("kpi-ledger-root");
    dom.kpiLedgerSub = byId("kpi-ledger-sub");

    dom.contextNode = byId("context-node");
    dom.contextZone = byId("context-zone");
    dom.contextScenario = byId("context-scenario");
    dom.contextPolicy = byId("context-policy");
    dom.contextVerdict = byId("context-verdict");
    dom.contextAttestId = byId("context-attest-id");
    dom.denialBanner = byId("denial-banner");
    dom.denialReasonsList = byId("denial-reasons-list");

    dom.tabBoot = byId("tab-boot");
    dom.tabFleet = byId("tab-fleet");
    dom.tabIsolation = byId("tab-isolation");
    dom.tabDiceCvm = byId("tab-dice-cvm");
    dom.tabSbom = byId("tab-sbom");
    dom.panelBoot = byId("panel-boot");
    dom.panelFleet = byId("panel-fleet");
    dom.panelIsolation = byId("panel-isolation");
    dom.panelDiceCvm = byId("panel-dice-cvm");
    dom.panelSbom = byId("panel-sbom");

    /* Tab 1 */
    dom.bootScenarioDesc = byId("boot-scenario-desc");
    dom.svgBootChain = byId("svg-boot-chain");
    dom.bootSvgCaption = byId("boot-svg-caption");
    dom.nvStatusBadge = byId("nv-status-badge");
    dom.nvBootEpoch = byId("nv-boot-epoch");
    dom.nvMinSvn = byId("nv-min-svn");
    dom.nvPolicyEpoch = byId("nv-policy-epoch");
    dom.nvRollbackStatus = byId("nv-rollback-status");
    dom.nvIndexHex = byId("nv-index-hex");
    dom.nvUnsealFp = byId("nv-unseal-fp");
    dom.nvDetailBox = byId("nv-detail-box");

    dom.pqStatusBadge = byId("pq-status-badge");
    dom.pqAlgorithm = byId("pq-algorithm");
    dom.pqEkDims = byId("pq-ek-dims");
    dom.pqEkFp = byId("pq-ek-fp");
    dom.pqAikName = byId("pq-aik-name");
    dom.pqChallengeMatch = byId("pq-challenge-match");
    dom.pqSessionTag = byId("pq-session-tag");
    dom.pqDetailBox = byId("pq-detail-box");

    dom.sbChainBadge = byId("sb-chain-badge");
    dom.sbPkId = byId("sb-pk-id");
    dom.sbCounts = byId("sb-counts");
    dom.sbMinSvn = byId("sb-min-svn");
    dom.sbEntropy = byId("sb-entropy");
    dom.sbImageCrc = byId("sb-image-crc");
    dom.stageSelectedSummary = byId("stage-selected-summary");
    dom.stageDetailBox = byId("stage-detail-box");

    dom.eventlogStatusBadge = byId("eventlog-status-badge");
    dom.eventlogCount = byId("eventlog-count");
    dom.eventlogBanks = byId("eventlog-banks");
    dom.eventlogSpoof = byId("eventlog-spoof");
    dom.eventlogMismatched = byId("eventlog-mismatched");
    dom.quoteNonceStatus = byId("quote-nonce-status");
    dom.policypcrDetail = byId("policypcr-detail");
    dom.eventlogDetailBox = byId("eventlog-detail-box");

    dom.policyEvalBadge = byId("policy-eval-badge");
    dom.policyEvalSummary = byId("policy-eval-summary");
    dom.policyRulesList = byId("policy-rules-list");

    dom.pcrDivergedBadge = byId("pcr-diverged-badge");
    dom.pcrDiffTbody = byId("pcr-diff-tbody");
    dom.findingsCountBadge = byId("findings-count-badge");
    dom.goldenDiffStrip = byId("golden-diff-strip");
    dom.findingsList = byId("findings-list");

    /* Tab 2 */
    dom.btnRemediateFleet = byId("btn-remediate-fleet");
    dom.fleetFilterAll = byId("fleet-filter-all");
    dom.fleetFilterAdmitted = byId("fleet-filter-admitted");
    dom.fleetFilterQuarantined = byId("fleet-filter-quarantined");
    dom.remediationDeltaBanner = byId("remediation-delta-banner");
    dom.remediationRunTitle = byId("remediation-run-title");
    dom.remediationRunBadge = byId("remediation-run-badge");
    dom.remDeltaAdmitted = byId("rem-delta-admitted");
    dom.remDeltaQuarantined = byId("rem-delta-quarantined");
    dom.remDeltaPq = byId("rem-delta-pq");
    dom.remDeltaScore = byId("rem-delta-score");
    dom.remDeltaGates = byId("rem-delta-gates");
    dom.fleetZonesGrid = byId("fleet-zones-grid");
    dom.fleetRunId = byId("fleet-run-id");
    dom.fleetAvgScore = byId("fleet-avg-score");
    dom.fleetRatio = byId("fleet-ratio");
    dom.fleetGoldenHash = byId("fleet-golden-hash");
    dom.fleetGrid = byId("fleet-grid");
    dom.remediationTimelineSection = byId("remediation-timeline-section");
    dom.remediationTimelineCount = byId("remediation-timeline-count");
    dom.remediationTimelineList = byId("remediation-timeline-list");

    /* Tab 3 */
    dom.badgeSmmDlck = byId("badge-smm-dlck");
    dom.badgeSmmTseg = byId("badge-smm-tseg");
    dom.badgeSmmNorwx = byId("badge-smm-norwx");
    dom.svgIsolationMap = byId("svg-isolation-map");
    dom.isolationSvgCaption = byId("isolation-svg-caption");
    dom.bgStatusBadge = byId("bg-status-badge");
    dom.bgProfile = byId("bg-profile");
    dom.bgVerifiedBoot = byId("bg-verified-boot");
    dom.bgMeasuredBoot = byId("bg-measured-boot");
    dom.bgFuses = byId("bg-fuses");
    dom.bgNvEpoch = byId("bg-nv-epoch");
    dom.bgDmarSummary = byId("bg-dmar-summary");
    dom.dmarStatusBadge = byId("dmar-status-badge");
    dom.dmarTbody = byId("dmar-tbody");
    dom.pcieStatusBadge = byId("pcie-status-badge");
    dom.pcieTbody = byId("pcie-tbody");
    dom.isolationViolationsBadge = byId("isolation-violations-badge");
    dom.isolationViolationsList = byId("isolation-violations-list");
    dom.isolationRegionsBadge = byId("isolation-regions-badge");
    dom.isolationRegionsTbody = byId("isolation-regions-tbody");

    /* Tab 4 */
    dom.diceStatusBadge = byId("dice-status-badge");
    dom.cvmStatusBadge = byId("cvm-status-badge");
    dom.svgDiceGraph = byId("svg-dice-graph");
    dom.diceSvgCaption = byId("dice-svg-caption");
    dom.diceDriftedBadge = byId("dice-drifted-badge");
    dom.diceDeviceId = byId("dice-device-id");
    dom.diceLeafAlias = byId("dice-leaf-alias");
    dom.diceLeafCdi = byId("dice-leaf-cdi");
    dom.diceLayersCount = byId("dice-layers-count");
    dom.diceDriftedLayers = byId("dice-drifted-layers");
    dom.diceChainError = byId("dice-chain-error");
    dom.diceLayerDetail = byId("dice-layer-detail");
    dom.diceTableBadge = byId("dice-table-badge");
    dom.diceLayersTbody = byId("dice-layers-tbody");

    dom.cvmArchBadge = byId("cvm-arch-badge");
    dom.cvmChipId = byId("cvm-chip-id");
    dom.cvmVcekSig = byId("cvm-vcek-sig");
    dom.cvmDebugFlag = byId("cvm-debug-flag");
    dom.cvmTcbSvns = byId("cvm-tcb-svns");
    dom.cvmMeasurementStatus = byId("cvm-measurement-status");
    dom.cvmNoncePolicies = byId("cvm-nonce-policies");
    dom.cvmVcekPub = byId("cvm-vcek-pub");
    dom.cvmLaunchHash = byId("cvm-launch-hash");
    dom.cvmViolationsList = byId("cvm-violations-list");

    /* Tab 5 */
    dom.btnRefreshSbom = byId("btn-refresh-sbom");
    dom.btnDownloadSbom = byId("btn-download-sbom");
    dom.sbomSchemaBadge = byId("sbom-schema-badge");
    dom.sbomSigBadge = byId("sbom-sig-badge");
    dom.sbomPlatformAuthor = byId("sbom-platform-author");
    dom.sbomComponentCounts = byId("sbom-component-counts");
    dom.sbomSignerId = byId("sbom-signer-id");
    dom.sbomImageHashes = byId("sbom-image-hashes");
    dom.sbomComponentsTbody = byId("sbom-components-tbody");
    dom.hexDiffBadge = byId("hex-diff-badge");
    dom.hexDiffContainer = byId("hex-diff-container");
    dom.customSpiBadge = byId("custom-spi-badge");
    dom.btnLoadTamperedSpi = byId("btn-load-tampered-spi");
    dom.btnLoadEntropySpi = byId("btn-load-entropy-spi");
    dom.btnClearSpi = byId("btn-clear-spi");
    dom.btnAuditCustomSpi = byId("btn-audit-custom-spi");
    dom.customSpiHex = byId("custom-spi-hex");
    dom.customSpiResult = byId("custom-spi-result");
    dom.customSpiVerdict = byId("custom-spi-verdict");
    dom.customSpiScore = byId("custom-spi-score");
    dom.customSpiDiffStats = byId("custom-spi-diff-stats");
    dom.customSpiEntropy = byId("custom-spi-entropy");
    dom.customSpiFindings = byId("custom-spi-findings");
    dom.customSpiHexDiffs = byId("custom-spi-hex-diffs");

    /* Right Side Rail */
    dom.ledgerStatusBadge = byId("ledger-status-badge");
    dom.chkSthSig = byId("chk-sth-sig");
    dom.chkMerkleRoot = byId("chk-merkle-root");
    dom.chkInclusion = byId("chk-inclusion");
    dom.chkConsistency = byId("chk-consistency");
    dom.ledgerTreeMeta = byId("ledger-tree-meta");
    dom.ledgerRootFull = byId("ledger-root-full");
    dom.ledgerPubkeyFull = byId("ledger-pubkey-full");
    dom.ledgerSigShort = byId("ledger-sig-short");
    dom.ledgerEntriesCount = byId("ledger-entries-count");
    dom.ledgerEntriesList = byId("ledger-entries-list");

    dom.sseStatusBadge = byId("sse-status-badge");
    dom.sseFilterAll = byId("sse-filter-all");
    dom.sseFilterAttest = byId("sse-filter-attest");
    dom.sseFilterQuarantine = byId("sse-filter-quarantine");
    dom.sseFilterRemediate = byId("sse-filter-remediate");
    dom.sseFilterLedger = byId("sse-filter-ledger");
    dom.btnClearSse = byId("btn-clear-sse");
    dom.sseFeed = byId("sse-feed");
  }

  async function bootstrap() {
    cacheDom();
    initTabs();
    bindFleetFilters();
    bindSseFilters();
    updateDossierLink();

    dom.inputSeed.addEventListener("change", updateDossierLink);
    dom.btnAttestFleet.addEventListener("click", () => {
      runFleetAttestation(true);
    });
    dom.btnRemediateHeader.addEventListener("click", () => {
      runFleetRemediation();
    });
    dom.btnRemediateFleet.addEventListener("click", () => {
      runFleetRemediation();
    });
    dom.btnAttestScenario.addEventListener("click", () => {
      runScenarioAttestation();
    });
    dom.btnVerifyLedger.addEventListener("click", () => {
      verifyLedger(true);
    });
    dom.ledgerPill.addEventListener("click", () => {
      verifyLedger(true);
    });
    dom.btnReset.addEventListener("click", () => {
      runReset();
    });

    dom.btnRefreshSbom.addEventListener("click", () => {
      fetchSbomForScenario(null, true);
    });
    dom.btnDownloadSbom.addEventListener("click", () => {
      downloadSbomJson();
    });
    dom.btnLoadTamperedSpi.addEventListener("click", () => {
      dom.customSpiHex.value = buildTamperedFvh1Hex();
      showToast("Loaded synthetic tampered FVH1 SPI-flash hex sample", "amber");
    });
    dom.btnLoadEntropySpi.addEventListener("click", () => {
      dom.customSpiHex.value = buildHighEntropySpiHex();
      showToast("Loaded 256B maximum-entropy (8.00 b/B) SPI hex sample", "amber");
    });
    dom.btnClearSpi.addEventListener("click", () => {
      dom.customSpiHex.value = "";
      dom.customSpiResult.hidden = true;
      dom.customSpiBadge.className = "pill-tag pill-neutral";
      dom.customSpiBadge.textContent = "READY";
    });
    dom.btnAuditCustomSpi.addEventListener("click", () => {
      runCustomSpiAudit();
    });

    connectSse();
    await Promise.all([refreshControlStatus(), refreshScenariosAndPolicies()]);
    await runFleetAttestation(false);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bootstrap);
  } else {
    bootstrap();
  }
})();
