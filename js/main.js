import { escapeHtml, formatBytes } from "./escape.js";
import {
  acquireDevice,
  connectToHelper,
  discoverDevices,
  previewDevice,
} from "./liveAcquisitionClient.js";
import { PyWorkerClient } from "./workerClient.js";

const LARGE_FILE_WARN_BYTES = 100 * 1024 * 1024; // 100 MiB warning threshold

const client = new PyWorkerClient("./js/pyworker.js");
const state = {
  ready: false,
  metadata: null,
  cases: [],
  activeCaseId: null,
  activeCaseDetail: null,
  baseAnalysis: null,
  analysis: null,
  activeRunRequestId: null,
  findingsSort: { key: "category", asc: true },
  activeUtility: null,
  liveAuthorityConfirmed: false,
  liveAuthorityRef: "",
  liveDevices: [],
  livePreview: null,
};

const els = {
  activeCasePill: document.getElementById("active-case-pill"),
  activeCaseText: document.querySelector("#active-case-pill .status-text"),
  statusBadge: document.getElementById("engine-status-badge"),
  statusText: document.querySelector("#engine-status-badge .status-text"),
  themeToggleBtn: document.getElementById("theme-toggle-btn"),
  themeLabel: document.querySelector("#theme-toggle-btn .theme-label"),
  progressBar: document.getElementById("global-progress-bar"),
  progressLabel: document.getElementById("global-progress-label"),
  navTabs: Array.from(document.querySelectorAll(".nav-tab")),
  panels: {
    cases: document.getElementById("tab-cases"),
    intake: document.getElementById("tab-intake"),
    findings: document.getElementById("tab-findings"),
    report: document.getElementById("tab-report"),
  },
  // Utility drawer
  utilityBtns: Array.from(document.querySelectorAll(".utility-nav-btn")),
  utilityBackdrop: document.getElementById("utility-backdrop"),
  utilityDrawer: document.getElementById("utility-drawer"),
  utilityTitle: document.getElementById("utility-title"),
  utilityCloseBtn: document.getElementById("utility-close-btn"),
  utilityPanes: {
    custody: document.getElementById("utility-custody"),
    about: document.getElementById("utility-about"),
    metrics: document.getElementById("utility-metrics"),
    activity: document.getElementById("utility-activity"),
  },
  // Cases
  createCaseForm: document.getElementById("create-case-form"),
  examinerInput: document.getElementById("examiner-input"),
  authorityInput: document.getElementById("authority-input"),
  caseIdInput: document.getElementById("case-id-input"),
  createCaseBtn: document.getElementById("create-case-btn"),
  exportBundleBtn: document.getElementById("export-bundle-btn"),
  importBundleInput: document.getElementById("import-bundle-input"),
  purgeExpiredBtn: document.getElementById("purge-expired-btn"),
  casesList: document.getElementById("cases-list"),
  // Intake & Analysis
  intakeCaseBanner: document.getElementById("intake-case-banner"),
  familySelect: document.getElementById("family-select"),
  interfaceSelect: document.getElementById("interface-select"),
  subtypeRow: document.getElementById("subtype-row"),
  subtypeSelect: document.getElementById("subtype-select"),
  liveProfileRow: document.getElementById("live-profile-row"),
  timezoneInput: document.getElementById("timezone-input"),
  timezoneDatalist: document.getElementById("timezone-datalist"),
  intakeContextInput: document.getElementById("intake-context-input"),
  dropZone: document.getElementById("drop-zone"),
  fileInput: document.getElementById("file-input"),
  folderInput: document.getElementById("folder-input"),
  sizeWarning: document.getElementById("size-warning"),
  integrityErrorBanner: document.getElementById("integrity-error-banner"),
  ambiguousTzBanner: document.getElementById("ambiguous-tz-banner"),
  runAnalysisBtn: document.getElementById("run-analysis-btn"),
  cancelAnalysisBtn: document.getElementById("cancel-analysis-btn"),
  analysisStatusText: document.getElementById("analysis-status-text"),
  evidenceBody: document.getElementById("evidence-table-body"),
  // Live acquisition
  liveOptIn: document.getElementById("live-acquisition-opt-in"),
  liveControls: document.getElementById("live-acquisition-controls"),
  liveAuthRef: document.getElementById("live-authority-reference"),
  liveAuthConfirmed: document.getElementById("live-authority-confirmed"),
  liveConfirmAuthBtn: document.getElementById("live-confirm-authority-btn"),
  livePlatformControls: document.getElementById("live-platform-controls"),
  livePlatformSelect: document.getElementById("live-platform-select"),
  livePairingToken: document.getElementById("live-pairing-token"),
  liveDetectBtn: document.getElementById("live-detect-btn"),
  liveDeviceControls: document.getElementById("live-device-controls"),
  liveDeviceSelect: document.getElementById("live-device-select"),
  liveDeviceContext: document.getElementById("live-device-context"),
  liveVendorExports: document.getElementById("live-vendor-exports"),
  liveInspectBtn: document.getElementById("live-inspect-btn"),
  liveScopeResult: document.getElementById("live-scope-result"),
  liveExportList: document.getElementById("live-export-list"),
  liveProceedBtn: document.getElementById("live-proceed-btn"),
  liveHelperStatus: document.getElementById("live-helper-status"),
  // Participant window scoping
  scopeOptions: document.getElementById("scope-options"),
  participantIdInput: document.getElementById("participant-id-input"),
  scopeStartDate: document.getElementById("scope-start-date"),
  scopeEndDate: document.getElementById("scope-end-date"),
  scopeStatus: document.getElementById("scope-status"),
  viewFullFindingsBtn: document.getElementById("view-full-findings-btn"),
  applyScopeBtn: document.getElementById("apply-scope-btn"),
  // Findings
  verdictBanner: document.getElementById("verdict-banner"),
  chartsContainer: document.getElementById("charts-container"),
  determinationsBody: document.getElementById("determinations-body"),
  errorsContainer: document.getElementById("errors-container"),
  findingsSearch: document.getElementById("findings-search"),
  findingsCatFilter: document.getElementById("findings-cat-filter"),
  findingsArtFilter: document.getElementById("findings-art-filter"),
  findingsCountLabel: document.getElementById("findings-count-label"),
  exportFindingsCsvBtn: document.getElementById("export-findings-csv-btn"),
  findingsBody: document.getElementById("findings-body"),
  sortableHeaders: Array.from(document.querySelectorAll("th.sortable")),
  // Report
  downloadReportHtmlBtn: document.getElementById("download-report-html-btn"),
  downloadReportPdfBtn: document.getElementById("download-report-pdf-btn"),
  reportPlaceholder: document.getElementById("report-placeholder"),
  reportFrame: document.getElementById("report-frame"),
  reportDownloadStatus: document.getElementById("report-download-status"),
  // Utility panes
  chainStatusBox: document.getElementById("chain-status-box"),
  verifyChainBtn: document.getElementById("verify-chain-btn"),
  custodyBody: document.getElementById("custody-table-body"),
  versionsPanel: document.getElementById("versions-panel"),
  analysisMetricsBody: document.getElementById("analysis-metrics-body"),
  dailyMetricsSection: document.getElementById("daily-metrics-section"),
  dailyMetricsBody: document.getElementById("daily-metrics-body"),
  activityLog: document.getElementById("activity-log"),
  // Modal
  modal: document.getElementById("detail-modal"),
  modalTitle: document.getElementById("modal-title"),
  modalBody: document.getElementById("modal-body"),
  modalCloseBtn: document.getElementById("modal-close-btn"),
};

function logActivity(text, level = "info") {
  const row = document.createElement("div");
  row.className = `log-entry log-${level}`;
  const ts = new Date().toISOString();
  row.innerHTML = `<span class="mono">[${escapeHtml(ts)}]</span> ${escapeHtml(text)}`;
  els.activityLog.prepend(row);
}

function showModal(title, htmlContent) {
  els.modalTitle.textContent = title;
  els.modalBody.innerHTML = htmlContent;
  els.modal.showModal();
}

function switchTab(tabName) {
  for (const btn of els.navTabs) {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  }
  for (const [name, panel] of Object.entries(els.panels)) {
    panel.hidden = name !== tabName;
  }
}

const UTILITY_TITLES = {
  custody: "Chain of Custody Ledger",
  about: "About / Versions",
  metrics: "Analysis Metrics",
  activity: "Activity Log",
};

function openUtility(name) {
  if (state.activeUtility === name) {
    closeUtility();
    return;
  }
  state.activeUtility = name;
  els.utilityTitle.textContent = UTILITY_TITLES[name] || "Utilities";
  for (const btn of els.utilityBtns) {
    btn.classList.toggle("active", btn.dataset.utilityPanel === name);
  }
  for (const [key, pane] of Object.entries(els.utilityPanes)) {
    pane.hidden = key !== name;
  }
  els.utilityBackdrop.hidden = false;
  els.utilityDrawer.setAttribute("aria-hidden", "false");
}

function closeUtility() {
  state.activeUtility = null;
  for (const btn of els.utilityBtns) {
    btn.classList.remove("active");
  }
  els.utilityBackdrop.hidden = true;
  els.utilityDrawer.setAttribute("aria-hidden", "true");
}

els.utilityBtns.forEach((btn) => {
  btn.addEventListener("click", () => openUtility(btn.dataset.utilityPanel));
});
els.utilityCloseBtn.addEventListener("click", closeUtility);
els.utilityBackdrop.addEventListener("click", closeUtility);
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && state.activeUtility) closeUtility();
});

function initTheme() {
  const saved = localStorage.getItem("wp_theme") || "light";
  document.documentElement.setAttribute("data-theme", saved);
  els.themeLabel.textContent = saved === "dark" ? "Light Mode" : "Dark Mode";
}

els.themeToggleBtn.addEventListener("click", () => {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  const next = current === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("wp_theme", next);
  els.themeLabel.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
});

els.navTabs.forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

els.modalCloseBtn.addEventListener("click", () => els.modal.close());

client.onProgress((msg) => {
  if (msg.percent >= 0) {
    els.progressBar.value = msg.percent;
  }
  els.progressLabel.textContent = msg.message || msg.stage;
  if (state.activeRunRequestId === msg.id) {
    els.analysisStatusText.textContent = msg.message || msg.stage;
  }
});

function populateCatalog(meta) {
  const families = Object.keys(meta.families || {});
  els.familySelect.innerHTML = families
    .map((f) => `<option value="${escapeHtml(f)}">${escapeHtml(f)}</option>`)
    .join("");
  if (families.includes("Fitbit / Google Pixel Watch")) {
    els.familySelect.value = "Fitbit / Google Pixel Watch";
  }

  const interfaces = meta.interfaces || {};
  const ifaceKeys = ["device", "network", "live"].filter((key) => interfaces[key]);
  els.interfaceSelect.innerHTML = ifaceKeys
    .map((key) => `<option value="${escapeHtml(key)}">${escapeHtml(interfaces[key][0])}</option>`)
    .join("");
  els.interfaceSelect.value = "device";

  const timezones = meta.timezones || ["UTC"];
  els.timezoneDatalist.innerHTML = timezones
    .map((tz) => `<option value="${escapeHtml(tz)}"></option>`)
    .join("");
  if (!els.timezoneInput.value && timezones.includes("Asia/Kolkata")) {
    els.timezoneInput.value = "Asia/Kolkata";
  }

  updateSubtypes();
}

function updateSubtypes() {
  if (!state.metadata) return;
  const iface = els.interfaceSelect.value || "device";
  const subtypes = (state.metadata.subtypes || {})[iface] || [];
  els.subtypeSelect.innerHTML = subtypes
    .map((s) => `<option value="${escapeHtml(s)}">${escapeHtml(s)}</option>`)
    .join("");
  const isLive = iface === "live";
  els.subtypeRow.hidden = isLive;
  els.liveProfileRow.hidden = !isLive;
  els.liveOptIn.disabled = !isLive;
  if (!isLive && els.liveOptIn.checked) {
    els.liveOptIn.checked = false;
    els.liveControls.hidden = true;
  }
}

els.interfaceSelect.addEventListener("change", updateSubtypes);

function renderVersions(meta) {
  const pkgs = meta.pyodide_packages || {};
  const entries = [
    ["Engine", `smartwatch_fw v${meta.engine_version}`],
    ["Pyodide", meta.pyodide_version || "314.0.8"],
    ["Python", meta.python_version],
    ["Storage", meta.idbfsMounted ? "IndexedDB (IDBFS /cases)" : "Session memory"],
    ...Object.entries(pkgs).map(([k, v]) => [k, v]),
  ];
  els.versionsPanel.innerHTML = entries
    .map(([k, v]) => `<span class="chip"><strong>${escapeHtml(k)}:</strong> <span class="mono">${escapeHtml(v)}</span></span>`)
    .join("");
}

function renderCases() {
  if (!state.cases.length) {
    els.casesList.innerHTML = `<tr><td colspan="6" class="muted">No cases stored yet. Create one above.</td></tr>`;
    return;
  }
  els.casesList.innerHTML = state.cases
    .map((c) => {
      const isSelected = c.case_id === state.activeCaseId;
      return `
        <tr class="${isSelected ? "selected-row" : ""}">
          <td class="mono">${escapeHtml(c.case_id)}</td>
          <td>${escapeHtml(c.family || "—")}</td>
          <td>${escapeHtml(c.interface || "—")}</td>
          <td>${escapeHtml(String(c.status || "NOT_ANALYSED").replace(/_/g, " "))}</td>
          <td>${escapeHtml(c.examiner || "unspecified")}</td>
          <td>
            <button type="button" class="btn btn-sm" data-open-case="${escapeHtml(c.case_id)}">Open</button>
            <button type="button" class="btn btn-sm btn-danger" data-delete-case="${escapeHtml(c.case_id)}">Delete</button>
          </td>
        </tr>
      `;
    })
    .join("");
}

function renderActiveCase() {
  const detail = state.activeCaseDetail;
  if (!detail) {
    els.activeCaseText.textContent = "No active case";
    els.intakeCaseBanner.textContent = "Select or create a case on the Cases tab first.";
    els.exportBundleBtn.disabled = true;
    els.runAnalysisBtn.disabled = true;
    els.verifyChainBtn.disabled = true;
    els.evidenceBody.innerHTML = `<tr><td colspan="4" class="muted">No evidence ingested yet.</td></tr>`;
    els.custodyBody.innerHTML = `<tr><td colspan="6" class="muted">No custody entries yet.</td></tr>`;
    els.chainStatusBox.textContent = "Chain status: —";
    els.chainStatusBox.className = "status-pill";
    return;
  }

  const info = detail.case;
  const chain = detail.chain;
  els.activeCaseText.textContent = `Case: ${info.case_id}`;
  els.exportBundleBtn.disabled = false;
  els.verifyChainBtn.disabled = false;

  els.intakeCaseBanner.innerHTML = `
    <strong>Active Case:</strong> <span class="mono">${escapeHtml(info.case_id)}</span>
    · Examiner: ${escapeHtml(info.examiner)}
    · Authority: ${escapeHtml(info.authority)}
    · Status: <strong>${escapeHtml(String(info.status || "NOT_ANALYSED").replace(/_/g, " "))}</strong>
  `;

  if (info.family && Array.from(els.familySelect.options).some((o) => o.value === info.family)) {
    els.familySelect.value = info.family;
  }
  if (info.interface && Array.from(els.interfaceSelect.options).some((o) => o.value === info.interface)) {
    els.interfaceSelect.value = info.interface;
  }
  updateSubtypes();
  if (info.tz) {
    els.timezoneInput.value = info.tz;
  }
  if (info.context) {
    els.intakeContextInput.value = info.context;
  }

  const evidence = info.evidence || [];
  els.runAnalysisBtn.disabled = !state.ready || evidence.length === 0 || Boolean(state.activeRunRequestId);
  if (!evidence.length) {
    els.evidenceBody.innerHTML = `<tr><td colspan="4" class="muted">Drop or select files above to compute SHA-256 and preserve evidence.</td></tr>`;
  } else {
    els.evidenceBody.innerHTML = evidence
      .map(
        (ev) => `
        <tr>
          <td>${escapeHtml(ev.name)}</td>
          <td class="mono">${escapeHtml(formatBytes(ev.bytes))} (${escapeHtml(String(ev.bytes))})</td>
          <td class="mono hash-cell">${escapeHtml(ev.sha256)}</td>
          <td>${escapeHtml(ev.surface || "other")}</td>
        </tr>
      `
      )
      .join("");
  }

  const custody = detail.custody || [];
  if (!custody.length) {
    els.custodyBody.innerHTML = `<tr><td colspan="6" class="muted">No custody events recorded.</td></tr>`;
  } else {
    els.custodyBody.innerHTML = custody
      .map(
        (ev) => `
        <tr>
          <td class="mono">${escapeHtml(String(ev.sequence ?? ""))}</td>
          <td class="mono">${escapeHtml(ev.timestamp || "")}</td>
          <td><strong>${escapeHtml(ev.action || "")}</strong></td>
          <td>${escapeHtml(ev.actor || "")}</td>
          <td class="mono hash-cell">${escapeHtml(ev.artifact_sha256 ? ev.artifact_sha256.slice(0, 16) + "…" : "—")}</td>
          <td class="mono hash-cell">${escapeHtml((ev.entry_hash || "").slice(0, 16))}…</td>
        </tr>
      `
      )
      .join("");
  }

  if (chain) {
    els.chainStatusBox.textContent = chain.valid
      ? `Chain VALID (${chain.entries_checked} entries · head ${chain.head_hash.slice(0, 12)}…)`
      : `Chain INVALID at entry ${chain.first_broken_sequence}: ${chain.reason}`;
    els.chainStatusBox.className = `status-pill ${chain.valid ? "pill-ok" : "pill-err"}`;
  }
}

function updateScopeControls() {
  const base = state.baseAnalysis;
  const dates = base?.window_dates || [];
  if (!base || !dates.length) {
    els.scopeOptions.hidden = true;
    els.scopeStartDate.innerHTML = "";
    els.scopeEndDate.innerHTML = "";
    return;
  }
  els.scopeOptions.hidden = false;
  const opts = dates.map((d) => `<option value="${escapeHtml(d)}">${escapeHtml(d)}</option>`).join("");
  els.scopeStartDate.innerHTML = opts;
  els.scopeEndDate.innerHTML = opts;
  els.scopeStartDate.value = dates[0];
  els.scopeEndDate.value = dates[dates.length - 1];
  els.scopeStatus.textContent = `Analysis is ready (${dates.length} date(s) available in ${base.timezone}).`;
}

function renderMetricsUtility(analysis) {
  const stats = analysis?.report_stats || [];
  if (!stats.length) {
    els.analysisMetricsBody.innerHTML = `<tr><td colspan="7" class="muted">No recovered quantitative metrics in current scope.</td></tr>`;
  } else {
    els.analysisMetricsBody.innerHTML = stats
      .map(
        (r) => `
        <tr>
          <td>${escapeHtml(r.Metric)}</td>
          <td class="mono">${escapeHtml(String(r["Valid records"] ?? ""))}</td>
          <td class="mono">${escapeHtml(String(r.Mean ?? "—"))}</td>
          <td class="mono">${escapeHtml(String(r.Median ?? "—"))}</td>
          <td class="mono">${escapeHtml(String(r.Minimum ?? "—"))}</td>
          <td class="mono">${escapeHtml(String(r.Maximum ?? "—"))}</td>
          <td>${escapeHtml(r.Unit || "")}</td>
        </tr>
      `
      )
      .join("");
  }

  const daily = analysis?.report_daily || [];
  if (!daily.length) {
    els.dailyMetricsSection.hidden = true;
    els.dailyMetricsBody.innerHTML = "";
  } else {
    els.dailyMetricsSection.hidden = false;
    els.dailyMetricsBody.innerHTML = daily
      .map(
        (d) => `
        <tr>
          <td class="mono">${escapeHtml(d.Date)}</td>
          <td class="mono">${escapeHtml(String(d["Recorded steps"] ?? ""))}</td>
          <td>${escapeHtml(d["Aggregation basis"] || "")}</td>
        </tr>
      `
      )
      .join("");
  }
}

function renderAnalysis() {
  const analysis = state.analysis;
  if (!analysis) {
    els.verdictBanner.className = "banner";
    els.verdictBanner.textContent = "Run or load an analysed case to view findings.";
    els.chartsContainer.innerHTML = `<p class="muted">Run or load an analysis to view metric graphs.</p>`;
    els.determinationsBody.innerHTML = `<tr><td colspan="6" class="muted">No determinations yet.</td></tr>`;
    els.errorsContainer.innerHTML = `<p class="muted">No technical errors recorded.</p>`;
    els.findingsBody.innerHTML = `<tr><td colspan="7" class="muted">No findings yet.</td></tr>`;
    els.exportFindingsCsvBtn.disabled = true;
    els.ambiguousTzBanner.hidden = true;
    els.downloadReportHtmlBtn.disabled = true;
    els.downloadReportPdfBtn.disabled = true;
    els.reportPlaceholder.hidden = false;
    els.reportFrame.hidden = true;
    els.reportFrame.removeAttribute("srcdoc");
    els.reportDownloadStatus.textContent = "";
    renderMetricsUtility(null);
    return;
  }

  const outcome = analysis.outcome || {};
  const overall = outcome.overall || {};
  const status = String(overall.status || "UNKNOWN");
  const bannerClass =
    status === "HUMAN_METRICS_AVAILABLE"
      ? "banner-ok"
      : ["INSUFFICIENT_DATA", "NETWORK_METADATA_EXTRACTED", "APPLICATION_PAYLOAD_ENCRYPTED"].includes(status)
        ? "banner-warn"
        : "banner-err";

  const sanity = outcome.sanity || {};
  const scopeInfo = analysis.scope
    ? ` · Scoped to ${analysis.scope.participant_id} (${analysis.scope.start_local} → ${analysis.scope.end_local})`
    : "";
  els.verdictBanner.className = `banner ${bannerClass}`;
  els.verdictBanner.innerHTML = `
    <strong>${escapeHtml(status.replace(/_/g, " "))}</strong>: ${escapeHtml(overall.headline || "")}
    <div class="muted" style="margin-top:4px;">
      ${escapeHtml(overall.detail || "")}${escapeHtml(scopeInfo)}
      · Samples: ${escapeHtml(String(analysis.sample_count ?? 0))}
      · Findings: ${escapeHtml(String((analysis.findings || []).length))}
      · Duplicates removed: ${escapeHtml(String(sanity.duplicate_samples_removed ?? 0))}
      · Implausible removed: ${escapeHtml(String(sanity.implausible_samples_removed ?? 0))}
    </div>
  `;

  // Render charts
  const charts = analysis.charts || [];
  if (!charts.length) {
    els.chartsContainer.innerHTML = `<p class="muted">No quantitative time-series metrics available to plot for this scope.</p>`;
  } else {
    els.chartsContainer.innerHTML = charts
      .map(
        (ch) => `
        <figure class="metric-chart">
          <img src="${escapeHtml(ch.data_url)}" alt="${escapeHtml(ch.caption)}">
          <figcaption>${escapeHtml(ch.caption)}</figcaption>
        </figure>
      `
      )
      .join("");
  }

  // Determinations
  const dets = outcome.determinations || [];
  const hasAmbiguous = dets.some((d) => d.status === "TIMESTAMP_AMBIGUOUS");
  if (hasAmbiguous) {
    els.ambiguousTzBanner.hidden = false;
    els.ambiguousTzBanner.innerHTML = `
      <strong>Timestamp Ambiguity Detected (TimestampAmbiguousError):</strong>
      One or more files contain timestamps with multiple plausible epoch interpretations.
      No ambiguous observations were accepted. Review the determination details on the Findings tab,
      confirm the source epoch or timezone, and re-run analysis.
    `;
  } else {
    els.ambiguousTzBanner.hidden = true;
  }

  if (!dets.length) {
    els.determinationsBody.innerHTML = `<tr><td colspan="6" class="muted">No determinations recorded.</td></tr>`;
  } else {
    els.determinationsBody.innerHTML = dets
      .map(
        (d, idx) => `
        <tr>
          <td>${escapeHtml(d.artifact)}</td>
          <td class="mono">${escapeHtml(d.kind)}</td>
          <td><span class="status-pill">${escapeHtml(String(d.status).replace(/_/g, " "))}</span></td>
          <td>${escapeHtml(d.headline)}</td>
          <td class="mono">${escapeHtml(String(d.samples_in_scope ?? d.samples ?? 0))}</td>
          <td><button type="button" class="btn btn-sm" data-det-index="${idx}">Explanation</button></td>
        </tr>
      `
      )
      .join("");
  }

  // Errors
  const errs = outcome.errors || [];
  if (!errs.length) {
    els.errorsContainer.innerHTML = `<p class="muted">No technical errors recorded.</p>`;
  } else {
    els.errorsContainer.innerHTML = errs
      .map(
        (err) => `
        <div class="explain-card">
          <h4>${escapeHtml(err.title)} <span class="mono">(${escapeHtml(err.rule)})</span></h4>
          <p><strong>What happened:</strong> ${escapeHtml(err.what_happened)}</p>
          <p><strong>Likely cause:</strong> ${escapeHtml(err.likely_cause)}</p>
          <p><strong>What this does NOT mean / Interpretation limit:</strong> ${escapeHtml(err.what_it_means)}</p>
          <p><strong>Next steps:</strong> ${escapeHtml((err.next_steps || []).join(" · "))}</p>
          <p class="mono muted">Technical: ${escapeHtml(err.technical)}</p>
        </div>
      `
      )
      .join("");
  }

  // Populate filter dropdowns
  const rows = analysis.findings || [];
  const cats = Array.from(new Set(rows.map((r) => r.category).filter(Boolean))).sort();
  const arts = Array.from(new Set(rows.map((r) => r.artifact).filter(Boolean))).sort();
  els.findingsCatFilter.innerHTML =
    `<option value="">All categories (${cats.length})</option>` +
    cats.map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join("");
  els.findingsArtFilter.innerHTML =
    `<option value="">All artefacts (${arts.length})</option>` +
    arts.map((a) => `<option value="${escapeHtml(a)}">${escapeHtml(a)}</option>`).join("");

  renderFindingsTable();
  renderMetricsUtility(analysis);

  // Report iframe & buttons
  if (analysis.html) {
    els.reportPlaceholder.hidden = true;
    els.reportFrame.hidden = false;
    els.reportFrame.srcdoc = analysis.html;
    els.downloadReportHtmlBtn.disabled = false;
    els.downloadReportPdfBtn.disabled = false;
  } else {
    els.reportPlaceholder.hidden = false;
    els.reportFrame.hidden = true;
    els.downloadReportHtmlBtn.disabled = true;
    els.downloadReportPdfBtn.disabled = true;
  }
}

function getFilteredFindings() {
  const rows = (state.analysis && state.analysis.findings) || [];
  const q = els.findingsSearch.value.trim().toLowerCase();
  const cat = els.findingsCatFilter.value;
  const art = els.findingsArtFilter.value;
  const { key, asc } = state.findingsSort;

  const filtered = rows.filter((r) => {
    if (cat && r.category !== cat) return false;
    if (art && r.artifact !== art) return false;
    if (q) {
      const hay = `${r.category} ${r.key} ${r.value} ${r.artifact} ${r.vendor} ${r.surface}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  filtered.sort((a, b) => {
    const av = a[key] ?? "";
    const bv = b[key] ?? "";
    if (key === "confidence") {
      return asc ? Number(av) - Number(bv) : Number(bv) - Number(av);
    }
    return asc ? String(av).localeCompare(String(bv)) : String(bv).localeCompare(String(av));
  });
  return filtered;
}

function renderFindingsTable() {
  const filtered = getFilteredFindings();
  els.findingsCountLabel.textContent = `${filtered.length} row(s)`;
  els.exportFindingsCsvBtn.disabled = filtered.length === 0;
  if (!filtered.length) {
    els.findingsBody.innerHTML = `<tr><td colspan="7" class="muted">No matching findings.</td></tr>`;
    return;
  }
  const preview = filtered.slice(0, 500);
  els.findingsBody.innerHTML = preview
    .map(
      (r, idx) => `
      <tr data-finding-idx="${idx}" style="cursor:pointer;">
        <td class="mono">${escapeHtml(r.category)}</td>
        <td class="mono">${escapeHtml(r.key)}</td>
        <td>${escapeHtml(String(r.value).slice(0, 220))}${String(r.value).length > 220 ? "…" : ""}</td>
        <td>${escapeHtml(r.surface)}</td>
        <td>${escapeHtml(r.artifact)}</td>
        <td>${escapeHtml(r.vendor)}</td>
        <td class="mono">${escapeHtml(String(r.confidence))}</td>
      </tr>
    `
    )
    .join("");
}

els.findingsSearch.addEventListener("input", renderFindingsTable);
els.findingsCatFilter.addEventListener("change", renderFindingsTable);
els.findingsArtFilter.addEventListener("change", renderFindingsTable);
els.sortableHeaders.forEach((th) => {
  th.addEventListener("click", () => {
    const key = th.dataset.sort;
    if (state.findingsSort.key === key) {
      state.findingsSort.asc = !state.findingsSort.asc;
    } else {
      state.findingsSort = { key, asc: true };
    }
    renderFindingsTable();
  });
});

els.findingsBody.addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-finding-idx]");
  if (!tr) return;
  const row = getFilteredFindings()[Number(tr.dataset.findingIdx)];
  if (!row) return;
  showModal(
    `Finding: ${row.category}`,
    `
    <p><strong>Key:</strong> <span class="mono">${escapeHtml(row.key)}</span></p>
    <p><strong>Artifact:</strong> ${escapeHtml(row.artifact)} · <strong>Surface:</strong> ${escapeHtml(row.surface)} · <strong>Vendor:</strong> ${escapeHtml(row.vendor)} · <strong>Confidence:</strong> ${escapeHtml(String(row.confidence))}</p>
    <p><strong>Full Value:</strong></p>
    <pre class="mono" style="white-space:pre-wrap;word-break:break-word;background:var(--surface-alt);padding:10px;border-radius:6px;">${escapeHtml(row.value)}</pre>
    `
  );
});

els.determinationsBody.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-det-index]");
  if (!btn || !state.analysis) return;
  const det = (state.analysis.outcome?.determinations || [])[Number(btn.dataset.detIndex)];
  if (!det) return;
  const listHtml = (arr) =>
    arr && arr.length ? `<ul>${arr.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>` : `<p class="muted">None</p>`;
  showModal(
    `Determination: ${det.artifact}`,
    `
    <p><strong>Status:</strong> ${escapeHtml(String(det.status).replace(/_/g, " "))} · <strong>Kind:</strong> ${escapeHtml(det.kind)} · <strong>Confidence:</strong> ${escapeHtml(String(det.confidence))}</p>
    <p><strong>Headline:</strong> ${escapeHtml(det.headline)}</p>
    <h4>Why / Basis</h4>${listHtml(det.why)}
    <h4>What Cannot Be Concluded</h4>${listHtml(det.cannot_conclude)}
    <h4>Recommended Next Steps</h4>${listHtml(det.next_steps)}
    `
  );
});

els.exportFindingsCsvBtn.addEventListener("click", () => {
  const rows = getFilteredFindings();
  const cols = ["category", "key", "value", "surface", "artifact", "vendor", "confidence"];
  const csvEsc = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const lines = [cols.join(","), ...rows.map((r) => cols.map((c) => csvEsc(r[c])).join(","))];
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${state.activeCaseId || "findings"}_findings.csv`;
  a.click();
  URL.revokeObjectURL(a.href);
});

els.downloadReportHtmlBtn.addEventListener("click", () => {
  if (!state.analysis?.html) return;
  const blob = new Blob([state.analysis.html], { type: "text/html;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${state.activeCaseId || "wearable"}-report.html`;
  a.click();
  URL.revokeObjectURL(a.href);
  els.reportDownloadStatus.textContent = `Downloaded ${a.download}`;
});

els.downloadReportPdfBtn.addEventListener("click", async () => {
  if (!state.activeCaseId || !state.analysis) return;
  els.downloadReportPdfBtn.disabled = true;
  els.reportDownloadStatus.textContent = "Generating PDF with ReportLab…";
  try {
    const scope = state.analysis.scope;
    const res = await client.call("exportReportPdf", {
      caseId: state.activeCaseId,
      timezone: state.analysis.timezone || "UTC",
      participantId: scope ? scope.participant_id : "",
      start: scope ? scope.start_local : "",
      end: scope ? scope.end_local : "",
    });
    const raw = Uint8Array.from(atob(res.bytesBase64), (c) => c.charCodeAt(0));
    const digest = await crypto.subtle.digest("SHA-256", raw);
    const sha256 = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
    const blob = new Blob([raw], { type: "application/pdf" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = res.filename;
    a.click();
    URL.revokeObjectURL(a.href);
    els.reportDownloadStatus.textContent = `Downloaded ${res.filename} (${formatBytes(res.size)}) · SHA-256: ${sha256}`;
    logActivity(`Generated PDF ${res.filename} (SHA-256: ${sha256})`, "ok");
  } catch (err) {
    els.reportDownloadStatus.textContent = `PDF generation failed: ${err.message}`;
    logActivity(`PDF generation failed: ${err.message}`, "err");
  } finally {
    els.downloadReportPdfBtn.disabled = false;
  }
});

// Participant window scoping
els.viewFullFindingsBtn.addEventListener("click", () => {
  if (!state.baseAnalysis) return;
  state.analysis = state.baseAnalysis;
  renderAnalysis();
  switchTab("findings");
});

els.applyScopeBtn.addEventListener("click", async () => {
  if (!state.activeCaseId || !state.baseAnalysis) return;
  const participantId = els.participantIdInput.value.trim();
  const startDate = els.scopeStartDate.value;
  const endDate = els.scopeEndDate.value;
  if (!participantId) {
    els.scopeStatus.textContent = "Enter a participant ID label first.";
    return;
  }
  els.applyScopeBtn.disabled = true;
  els.scopeStatus.textContent = "Applying participant/time-window scope…";
  try {
    const res = await client.call("scopeAnalysis", {
      caseId: state.activeCaseId,
      participantId,
      start: `${startDate} 00:00:00`,
      end: `${endDate} 23:59:59`,
      timezone: state.baseAnalysis.timezone || "UTC",
    });
    state.analysis = res.analysis;
    els.scopeStatus.textContent = `Scoped to ${participantId}: ${res.analysis.sample_count} sample(s) in window.`;
    renderAnalysis();
    switchTab("findings");
  } catch (err) {
    els.scopeStatus.textContent = `Scope error: ${err.message}`;
  } finally {
    els.applyScopeBtn.disabled = false;
  }
});

// Live acquisition wiring
function updateLiveButtons() {
  const hasCase = Boolean(state.activeCaseId);
  const selectedProfile = els.livePlatformSelect.value;
  const supportedProfile = [
    "non_rooted_android",
    "non_jailbroken_iphone",
  ].includes(selectedProfile);
  els.liveConfirmAuthBtn.disabled =
    !hasCase || !els.liveAuthRef.value.trim() || !els.liveAuthConfirmed.checked;
  els.liveDetectBtn.disabled =
    !state.liveAuthorityConfirmed || !supportedProfile;
  els.liveInspectBtn.disabled =
    !state.liveAuthorityConfirmed || !supportedProfile || !els.liveDeviceSelect.value;
  els.liveProceedBtn.disabled =
    !state.liveAuthorityConfirmed || !supportedProfile || !state.livePreview || !els.livePairingToken.value.trim();
}

els.liveOptIn.addEventListener("change", () => {
  els.liveControls.hidden = !els.liveOptIn.checked;
  updateLiveButtons();
});
els.liveAuthRef.addEventListener("input", updateLiveButtons);
els.liveAuthConfirmed.addEventListener("change", updateLiveButtons);
els.livePlatformSelect.addEventListener("change", () => {
  const profile = els.livePlatformSelect.value;
  state.liveDevices = [];
  state.livePreview = null;
  els.liveDeviceControls.hidden = true;
  els.liveDeviceSelect.innerHTML = "";
  els.liveScopeResult.hidden = true;
  els.liveExportList.hidden = true;
  els.liveExportList.innerHTML = "";
  const unsupported = {
    rooted_android: "Rooted Android acquisition is not implemented.",
    jailbroken_iphone: "Jailbroken iPhone filesystem acquisition is not implemented.",
  };
  els.liveHelperStatus.textContent =
    unsupported[profile] || "Profile selected. Detect the connected device to continue.";
  updateLiveButtons();
});
els.liveDeviceSelect.addEventListener("change", updateLiveButtons);
els.livePairingToken.addEventListener("input", updateLiveButtons);
els.liveVendorExports.addEventListener("change", () => {
  state.livePreview = null;
  els.liveExportList.hidden = true;
  els.liveExportList.innerHTML = "";
  updateLiveButtons();
});

els.liveConfirmAuthBtn.addEventListener("click", async () => {
  if (!state.activeCaseId) return;
  try {
    const ref = els.liveAuthRef.value.trim();
    const res = await client.call("recordLiveAcquisitionConsent", {
      caseId: state.activeCaseId,
      authorityReference: ref,
      confirmed: true,
    });
    state.liveAuthorityConfirmed = true;
    state.liveAuthorityRef = ref;
    state.activeCaseDetail.custody = res.custody;
    renderActiveCase();
    els.livePlatformControls.hidden = false;
    els.liveHelperStatus.textContent = "Authority recorded in custody log. Checking local helper…";
    await connectToHelper();
    els.liveHelperStatus.textContent = "Connected to local helper at 127.0.0.1:8765.";
    updateLiveButtons();
  } catch (err) {
    els.liveHelperStatus.textContent = err.message;
  }
});

els.liveDetectBtn.addEventListener("click", async () => {
  try {
    const profile = els.livePlatformSelect.value;
    const platform = profile === "non_rooted_android" ? "android" : "ios";
    const res = await discoverDevices(platform);
    state.liveDevices = res.devices || [];
    els.liveDeviceControls.hidden = false;
    els.liveDeviceSelect.innerHTML = state.liveDevices.length
      ? state.liveDevices
          .map((d) => `<option value="${escapeHtml(d.device_id)}">${escapeHtml(d.model || d.device_id)}</option>`)
          .join("")
      : `<option value="">No devices detected</option>`;
    els.liveHelperStatus.textContent = `Detected ${state.liveDevices.length} ${platform} device(s).`;
    updateLiveButtons();
  } catch (err) {
    els.liveHelperStatus.textContent = err.message;
  }
});

els.liveInspectBtn.addEventListener("click", async () => {
  try {
    const profile = els.livePlatformSelect.value;
    const platform = profile === "non_rooted_android" ? "android" : "ios";
    const deviceId = els.liveDeviceSelect.value;
    const preview = await previewDevice(
      platform,
      deviceId,
      els.liveVendorExports.checked
    );
    state.livePreview = preview;
    els.liveScopeResult.hidden = false;
    els.liveScopeResult.textContent = preview.device?.assessment?.reason || "No acquisition assessment is available.";
    const exportsList = preview.exports || [];
    if (exportsList.length) {
      els.liveExportList.hidden = false;
      els.liveExportList.innerHTML = exportsList
        .map(
          (ex) => {
            const checked = ex.sensitive
              ? ""
              : ex.default_checked === false
                ? ""
                : "checked";
            return `
          <label class="live-export-item">
            <input type="checkbox" value="${escapeHtml(ex.name)}" ${checked}>
            <span>${escapeHtml(ex.display_name || ex.name)}</span>
          </label>
        `;
          }
        )
        .join("");
    }
    updateLiveButtons();
  } catch (err) {
    els.liveHelperStatus.textContent = err.message;
  }
});

els.liveProceedBtn.addEventListener("click", async () => {
  try {
    const profile = els.livePlatformSelect.value;
    const platform = profile === "non_rooted_android" ? "android" : "ios";
    const deviceId = els.liveDeviceSelect.value;
    const token = els.livePairingToken.value.trim();
    const selected = Array.from(els.liveExportList.querySelectorAll("input:checked")).map((i) => i.value);
    if (
      selected.includes("ADB/Bugreport.zip") &&
      !window.confirm(
        "An Android bug report can contain personal information, including app and device activity. Continue with this opt-in collection?"
      )
    ) {
      return;
    }
    if (
      selected.includes("ADB/Bluetooth_Snoop.log") &&
      !window.confirm(
        "A Bluetooth HCI snoop log may contain communications metadata. Continue with this opt-in collection?"
      )
    ) {
      return;
    }
    els.liveHelperStatus.textContent = "Acquiring from local device via helper…";
    let result;
    try {
      result = await acquireDevice(
        platform,
        deviceId,
        token,
        selected,
        profile,
        els.liveDeviceContext.checked,
        els.liveVendorExports.checked
      );
    } finally {
      els.livePairingToken.value = "";
      updateLiveButtons();
    }
    await client.call("recordLiveAcquisitionResult", {
      caseId: state.activeCaseId,
      platform,
      profile,
      deviceId,
      model: result.details?.model || "",
      osVersion: result.details?.os_version || "",
      status: result.status || "ready",
      partial: Boolean(result.partial),
      message: result.message || "",
      files: (result.files || []).map((f) => ({ name: f.name, bytes: f.size, sha256: result.fileHashes[f.name] })),
      details: result.details || {},
    });
    const acquisitionManifest = result.details?.acquisition_manifest || {};
    const acquisitionOptions = acquisitionManifest.selected_options || {};
    const selectedExports = acquisitionOptions.selected_exports || [];
    const summary = [
      `Profile: ${profile}`,
      `Selected exports: ${selectedExports.length ? selectedExports.join(", ") : "none"}`,
      `Device/app context: ${acquisitionOptions.include_device_context === false ? "not included" : "included"}`,
      result.details?.health_files_extracted === undefined
        ? "Health records: analysis pending"
        : `Health files extracted: ${result.details.health_files_extracted}`,
      `Manifest SHA-256: ${result.details?.manifest_sha256 || "unavailable"}`,
    ].join(" · ");
    if (result.files?.length) {
      const intakePrefix = `LIVE_${result.details?.acquisition_id || "acquisition"}`;
      const acquisitionMethods = Object.fromEntries(
        (result.details?.acquisition_manifest?.files || []).map((entry) => [
          `${intakePrefix}/${entry.path}`,
          entry.acquisition_method,
        ])
      );
      const ingested = await handleFiles(result.files, {
        intakePrefix,
        acquisitionMethods,
      });
      const count = result.files.length;
      els.liveHelperStatus.textContent = ingested
        ? `Acquisition ${result.status}: ${count} file(s) saved in browser storage for case ${state.activeCaseId} (/cases/${state.activeCaseId}/intake). ${summary}. Export a verified ZIP from Cases > Export Case Bundle to download a copy.`
        : `Acquired ${count} file(s), but case ingestion failed. ${summary}. Check the Activity Log; the helper's temporary transfer will expire, so retry acquisition after resolving the error.`;
    } else {
      els.liveHelperStatus.textContent =
        `${result.message || "Acquisition finished without files."} ${summary}`;
    }
  } catch (err) {
    els.liveHelperStatus.textContent = err.message;
  }
});

async function refreshCases(selectId = null) {
  const res = await client.call("listCases");
  state.cases = res.cases || [];
  if (selectId) {
    state.activeCaseId = selectId;
  } else if (state.activeCaseId && !state.cases.some((c) => c.case_id === state.activeCaseId)) {
    state.activeCaseId = null;
    state.activeCaseDetail = null;
    state.baseAnalysis = null;
    state.analysis = null;
  }
  renderCases();
  if (state.activeCaseId) {
    await openCase(state.activeCaseId);
  } else {
    renderActiveCase();
    updateScopeControls();
    renderAnalysis();
  }
}

async function openCase(caseId) {
  state.activeCaseId = caseId;
  state.activeCaseDetail = await client.call("getCaseInfo", { caseId });
  state.baseAnalysis = null;
  state.analysis = null;
  els.integrityErrorBanner.hidden = true;
  if (state.activeCaseDetail.hasAnalysis) {
    try {
      const tz = state.activeCaseDetail.case?.tz || els.timezoneInput.value || "UTC";
      const loaded = await client.call("getFindings", { caseId, timezone: tz });
      state.baseAnalysis = loaded.analysis;
      state.analysis = loaded.analysis;
    } catch (err) {
      logActivity(`Could not load saved analysis for ${caseId}: ${err.message}`, "warn");
    }
  }
  renderCases();
  renderActiveCase();
  updateScopeControls();
  renderAnalysis();
}

async function collectDroppedFiles(dataTransfer) {
  const items = Array.from(dataTransfer?.items || []);
  const out = [];
  async function walkEntry(entry, prefix = "") {
    if (entry.isFile) {
      const file = await new Promise((res, rej) => entry.file(res, rej));
      out.push({ name: prefix ? `${prefix}/${file.name}` : file.name, file });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      let batch;
      const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      do {
        batch = await new Promise((res, rej) => reader.readEntries(res, rej));
        for (const child of batch) {
          await walkEntry(child, nextPrefix);
        }
      } while (batch.length > 0);
    }
  }
  if (items.length && items[0].webkitGetAsEntry) {
    for (const item of items) {
      const entry = item.webkitGetAsEntry();
      if (entry) await walkEntry(entry);
    }
    return out;
  }
  return Array.from(dataTransfer?.files || []).map((f) => ({
    name: f.webkitRelativePath || f.name,
    file: f,
  }));
}

async function handleFiles(fileItems, options = {}) {
  if (!state.ready) return false;
  if (!state.activeCaseId) {
    logActivity("Create or open a case before ingesting files.", "warn");
    switchTab("cases");
    return false;
  }
  const normalized = Array.from(fileItems || [])
    .map((item) => (item?.file ? item : { name: item.webkitRelativePath || item.name, file: item }))
    .filter((item) => item.file && item.file.size >= 0);
  if (!normalized.length) return false;

  const totalBytes = normalized.reduce((acc, item) => acc + (item.file.size || 0), 0);
  if (totalBytes >= LARGE_FILE_WARN_BYTES) {
    els.sizeWarning.hidden = false;
    els.sizeWarning.textContent =
      `Large intake warning: ${formatBytes(totalBytes)} selected across ${normalized.length} file(s). Streaming in 4 MiB chunks to browser VFS.`;
  } else {
    els.sizeWarning.hidden = true;
  }

  try {
    els.integrityErrorBanner.hidden = true;
    logActivity(`Ingesting ${normalized.length} file(s) into ${state.activeCaseId}…`);
    const result = await client.call("ingestFiles", {
      caseId: state.activeCaseId,
      files: normalized,
      intakePrefix: options.intakePrefix || "",
      acquisitionMethods: options.acquisitionMethods || {},
      surface: els.interfaceSelect.value || "other",
      logIntake: true,
      family: els.familySelect.value,
      interface: els.interfaceSelect.value || "other",
      acquisitionDetail: els.subtypeSelect.value || "",
      context: els.intakeContextInput.value.trim(),
      timezone: els.timezoneInput.value.trim() || "UTC",
    });
    state.activeCaseDetail = {
      case: result.case,
      chain: result.chain,
      custody: result.custody,
      hasAnalysis: state.activeCaseDetail?.hasAnalysis || false,
    };
    renderCases();
    renderActiveCase();
    for (const item of result.ingested || []) {
      logActivity(`Preserved ${item.name} — SHA-256: ${item.sha256}`, "ok");
    }
    return true;
  } catch (err) {
    logActivity(`Ingest failed: ${err.message}`, "err");
    return false;
  }
}

els.createCaseForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.ready) return;
  els.createCaseBtn.disabled = true;
  try {
    const res = await client.call("createCase", {
      caseId: els.caseIdInput.value.trim(),
      examiner: els.examinerInput.value.trim() || "web-examiner",
      authority: els.authorityInput.value.trim() || "unspecified",
    });
    els.caseIdInput.value = "";
    logActivity(`Created case ${res.case.case_id} (custody head ${res.chain.head_hash.slice(0, 12)}…)`, "ok");
    await refreshCases(res.case.case_id);
    switchTab("intake");
  } catch (err) {
    logActivity(`Create case failed: ${err.message}`, "err");
  } finally {
    els.createCaseBtn.disabled = false;
  }
});

els.casesList.addEventListener("click", async (e) => {
  const openBtn = e.target.closest("[data-open-case]");
  if (openBtn) {
    await openCase(openBtn.dataset.openCase);
    switchTab("intake");
    return;
  }
  const delBtn = e.target.closest("[data-delete-case]");
  if (delBtn) {
    const cid = delBtn.dataset.deleteCase;
    try {
      await client.call("deleteCase", { caseId: cid });
      logActivity(`Deleted case ${cid}`, "warn");
      await refreshCases();
    } catch (err) {
      logActivity(`Delete case failed: ${err.message}`, "err");
    }
  }
});

els.exportBundleBtn.addEventListener("click", async () => {
  if (!state.activeCaseId) return;
  try {
    const res = await client.call("exportBundle", { caseId: state.activeCaseId });
    const raw = Uint8Array.from(atob(res.bytesBase64), (c) => c.charCodeAt(0));
    const blob = new Blob([raw], { type: "application/zip" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = res.filename;
    a.click();
    URL.revokeObjectURL(a.href);
    logActivity(`Exported case bundle ${res.filename} (${formatBytes(res.size)})`, "ok");
    await openCase(state.activeCaseId);
  } catch (err) {
    logActivity(`Export bundle failed: ${err.message}`, "err");
  }
});

els.importBundleInput.addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  e.target.value = "";
  if (!file) return;
  try {
    const res = await client.call("importBundle", { file });
    logActivity(
      `Imported case ${res.case.case_id} (chain ${res.chain.valid ? "VALID" : "INVALID"})`,
      res.chain.valid ? "ok" : "err"
    );
    await refreshCases(res.case.case_id);
  } catch (err) {
    logActivity(`Import bundle failed: ${err.message}`, "err");
  }
});

els.purgeExpiredBtn.addEventListener("click", async () => {
  try {
    const res = await client.call("purgeExpired");
    logActivity(`Purged ${res.purged.length} expired case(s).`, "info");
    await refreshCases();
  } catch (err) {
    logActivity(`Purge failed: ${err.message}`, "err");
  }
});

els.runAnalysisBtn.addEventListener("click", async () => {
  if (!state.ready || !state.activeCaseId) return;
  const tz = els.timezoneInput.value.trim() || "UTC";
  if (state.metadata?.timezones && !state.metadata.timezones.includes(tz)) {
    logActivity(`Invalid IANA timezone: ${tz}`, "err");
    return;
  }

  els.integrityErrorBanner.hidden = true;
  els.runAnalysisBtn.disabled = true;
  els.cancelAnalysisBtn.disabled = false;
  els.analysisStatusText.textContent = "Starting analysis…";

  const req = client.call("runAnalysis", {
    caseId: state.activeCaseId,
    family: els.familySelect.value,
    interface: els.interfaceSelect.value,
    acquisitionDetail: els.subtypeSelect.value,
    context: els.intakeContextInput.value.trim(),
    timezone: tz,
  });
  state.activeRunRequestId = req.requestId;

  try {
    const res = await req;
    if (res.status === "ok") {
      state.baseAnalysis = res.analysis;
      state.analysis = res.analysis;
      state.activeCaseDetail = {
        case: res.analysis.case,
        chain: res.analysis.chain,
        custody: res.analysis.custody,
        hasAnalysis: true,
      };
      renderCases();
      renderActiveCase();
      updateScopeControls();
      renderAnalysis();
      logActivity(
        `Analysis complete (${res.analysis.sample_count} samples, ${(res.analysis.findings || []).length} findings).`,
        "ok"
      );
      switchTab("findings");
    } else if (res.status === "cancelled") {
      logActivity("Analysis cancelled by user.", "warn");
      els.analysisStatusText.textContent = "Cancelled";
    } else if (res.status === "integrity_error") {
      els.integrityErrorBanner.hidden = false;
      els.integrityErrorBanner.textContent = `INTEGRITY MISMATCH — Analysis refused: ${res.message}`;
      state.activeCaseDetail.chain = res.chain;
      state.activeCaseDetail.custody = res.custody;
      renderActiveCase();
      logActivity(`Analysis refused due to integrity mismatch: ${res.message}`, "err");
    }
  } catch (err) {
    logActivity(`Analysis failed: ${err.message}`, "err");
    els.analysisStatusText.textContent = `Failed: ${err.message}`;
  } finally {
    state.activeRunRequestId = null;
    els.cancelAnalysisBtn.disabled = true;
    renderActiveCase();
  }
});

els.cancelAnalysisBtn.addEventListener("click", () => {
  if (state.activeRunRequestId !== null) {
    client.cancel(state.activeRunRequestId);
    els.analysisStatusText.textContent = "Cancelling after current step…";
  }
});

els.verifyChainBtn.addEventListener("click", async () => {
  if (!state.activeCaseId) return;
  try {
    const chain = await client.call("verifyChain", { caseId: state.activeCaseId });
    state.activeCaseDetail.chain = chain;
    renderActiveCase();
    logActivity(
      chain.valid
        ? `Chain verified (${chain.entries_checked} entries, head ${chain.head_hash})`
        : `Chain verification FAILED at sequence ${chain.first_broken_sequence}: ${chain.reason}`,
      chain.valid ? "ok" : "err"
    );
  } catch (err) {
    logActivity(`Verify failed: ${err.message}`, "err");
  }
});

els.fileInput.addEventListener("change", (e) => {
  handleFiles(e.target.files);
  e.target.value = "";
});

els.folderInput.addEventListener("change", (e) => {
  handleFiles(e.target.files);
  e.target.value = "";
});

els.dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  els.dropZone.classList.add("drag-over");
});
els.dropZone.addEventListener("dragleave", () => {
  els.dropZone.classList.remove("drag-over");
});
els.dropZone.addEventListener("drop", async (e) => {
  e.preventDefault();
  els.dropZone.classList.remove("drag-over");
  const files = await collectDroppedFiles(e.dataTransfer);
  handleFiles(files);
});
els.dropZone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    els.fileInput.click();
  }
});

async function boot() {
  initTheme();
  try {
    const swActive = await client.registerCancelServiceWorker();
    const meta = await client.call("init", { swActive });
    state.ready = true;
    state.metadata = meta;
    els.statusText.textContent = `Engine Ready (v${meta.engine_version})`;
    els.statusBadge.className = "status-pill pill-ok";
    els.createCaseBtn.disabled = false;
    els.purgeExpiredBtn.disabled = false;
    populateCatalog(meta);
    renderVersions(meta);
    logActivity(`Pyodide ${meta.pyodide_version} + smartwatch_fw v${meta.engine_version} initialized offline.`, "ok");
    await refreshCases();
    if (state.cases.length && !state.activeCaseId) {
      await openCase(state.cases[0].case_id);
    }
  } catch (err) {
    els.statusText.textContent = "Engine Init Failed";
    els.statusBadge.className = "status-pill pill-err";
    logActivity(`Init failed: ${err.message}`, "err");
  }
}

boot();
