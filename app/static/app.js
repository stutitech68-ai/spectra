/**
 * PII Sentinel — Interactive Application Controller & State Engine
 */

// Application State
const state = {
  sessionId: null,
  filename: "sample_aadhaar_kyc.txt",
  fileType: "text",
  rawText: "",
  redactedText: "",
  findings: [],
  riskData: null,
  tokenMap: {},
  vaultPayload: null,
  imagePreviewB64: null,
  redactedImageB64: null,
  selectedStyle: "BLACKOUT",
  activeViewMode: "highlight", // highlight, split, slider, doc
  samples: {}
};

// Initialize on DOM Ready
document.addEventListener("DOMContentLoaded", () => {
  if (window.lucide) {
    window.lucide.createIcons();
  }
  setupDragAndDrop();
  loadSamplesMetadata();

  // Load default sample to immediately present a populated interface
  setTimeout(() => {
    loadSample("aadhaar_kyc");
  }, 300);
});

// ---------------------------------------------------------------------------
// Main Navigation & View Switching
// ---------------------------------------------------------------------------

function switchMainTab(tabName) {
  const tabs = ["studio", "safeai", "vault"];
  tabs.forEach(t => {
    const btn = document.getElementById(`tab-btn-${t}`);
    const view = document.getElementById(`view-${t}`);
    if (t === tabName) {
      btn.className = "tab-btn active px-3.5 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-all text-emerald-400 bg-slate-800 shadow-sm";
      view.classList.remove("hidden");
    } else {
      btn.className = "tab-btn px-3.5 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-all text-slate-400 hover:text-slate-200";
      view.classList.add("hidden");
    }
  });

  if (tabName === "safeai") {
    updateSafeAIViews();
  } else if (tabName === "vault") {
    updateVaultInputs();
  }

  if (window.lucide) window.lucide.createIcons();
}

function setViewMode(mode) {
  state.activeViewMode = mode;
  const modes = ["highlight", "split", "slider", "doc"];
  modes.forEach(m => {
    const btn = document.getElementById(`view-mode-${m}`);
    const pane = document.getElementById(`container-${m}`);
    if (m === mode) {
      btn.className = "view-tab-btn active px-3 py-1.5 rounded-lg text-emerald-400 bg-slate-800";
      pane.classList.remove("hidden");
    } else {
      btn.className = "view-tab-btn px-3 py-1.5 rounded-lg text-slate-400 hover:text-white";
      pane.classList.add("hidden");
    }
  });

  renderActiveViews();
  if (window.lucide) window.lucide.createIcons();
}

// ---------------------------------------------------------------------------
// File Upload & Drag-and-Drop (Accepts ANY file and dotfile)
// ---------------------------------------------------------------------------

function setupDragAndDrop() {
  const dropZone = document.getElementById("drop-zone");
  const fileInput = document.getElementById("file-input");

  ['dragenter', 'dragover'].forEach(eventName => {
    dropZone.addEventListener(eventName, (e) => {
      e.preventDefault();
      dropZone.classList.add("border-emerald-500", "bg-emerald-950/20");
    }, false);
  });

  ['dragleave', 'drop'].forEach(eventName => {
    dropZone.addEventListener(eventName, (e) => {
      e.preventDefault();
      dropZone.classList.remove("border-emerald-500", "bg-emerald-950/20");
    }, false);
  });

  dropZone.addEventListener('drop', (e) => {
    const dt = e.dataTransfer;
    const files = dt.files;
    if (files.length > 0) {
      handleFileUpload(files[0]);
    }
  });

  fileInput.addEventListener('change', (e) => {
    if (fileInput.files.length > 0) {
      handleFileUpload(fileInput.files[0]);
    }
  });
}

async function handleFileUpload(file) {
  state.filename = file.name;
  updateFilenameDisplay(file.name);

  const formData = new FormData();
  formData.append("file", file);

  showScanningState(true);

  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      body: formData
    });

    const data = await res.json();
    if (data.status === "success") {
      processScanResponse(data);
    } else {
      alert("Error scanning document: " + (data.detail || "Unknown error"));
    }
  } catch (err) {
    console.error("Scan error:", err);
    alert("Scan failed. Ensure backend server is running.");
  } finally {
    showScanningState(false);
  }
}

function updateFilenameDisplay(name) {
  document.getElementById("active-filename-text").innerText = name;
  const labelElem = document.getElementById("download-orig-label");
  if (labelElem) {
    let ext = name.includes(".") ? name.substring(name.lastIndexOf(".")) : name;
    labelElem.innerText = `Download Redacted (${ext})`;
  }
  const hintElem = document.getElementById("export-format-hint");
  if (hintElem) {
    hintElem.innerText = `Input: ${name}`;
  }
}

// ---------------------------------------------------------------------------
// Scanning & Redaction Engine
// ---------------------------------------------------------------------------

async function triggerScan() {
  const textInput = document.getElementById("raw-text-input").value.trim();
  if (!textInput) {
    alert("Please enter text or upload a document to scan.");
    return;
  }

  showScanningState(true);

  const formData = new FormData();
  formData.append("text_data", textInput);
  formData.append("filename_override", state.filename || "document.txt");

  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      body: formData
    });

    const data = await res.json();
    if (data.status === "success") {
      processScanResponse(data);
    }
  } catch (err) {
    console.error("Scan error:", err);
  } finally {
    showScanningState(false);
  }
}

function processScanResponse(data) {
  state.sessionId = data.session_id;
  state.filename = data.filename;
  state.fileType = data.file_type;
  state.rawText = data.raw_text;
  state.findings = data.findings || [];
  state.riskData = data.risk_data;
  state.tokenMap = data.token_map || {};
  state.vaultPayload = data.vault_payload;
  state.imagePreviewB64 = data.image_preview_b64;
  state.redactedImageB64 = null;

  document.getElementById("raw-text-input").value = data.raw_text;
  updateFilenameDisplay(data.filename);

  updateRiskDashboard(data.risk_data);
  renderFindingsList();
  triggerRedaction(); // Auto-render default redacted output
}

async function triggerRedaction() {
  if (!state.rawText && state.findings.length === 0) return;

  const styleInput = document.querySelector('input[name="redaction-style"]:checked');
  state.selectedStyle = styleInput ? styleInput.value : "BLACKOUT";

  try {
    const res = await fetch("/api/redact", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: state.sessionId,
        text: state.rawText,
        findings: state.findings,
        style: state.selectedStyle,
        vault_payload: state.vaultPayload,
        file_type: state.fileType
      })
    });

    const data = await res.json();
    if (data.status === "success") {
      state.redactedText = data.redacted_text;
      state.redactedImageB64 = data.redacted_image_b64;
      renderActiveViews();
    }
  } catch (err) {
    console.error("Redact error:", err);
  }
}

function onStyleChange() {
  triggerRedaction();
}

// ---------------------------------------------------------------------------
// Risk Dashboard & Metrics Rendering
// ---------------------------------------------------------------------------

function updateRiskDashboard(riskData) {
  if (!riskData) return;

  const score = riskData.score || 0;
  const scoreCircle = document.getElementById("risk-score-circle");
  const scoreVal = document.getElementById("risk-score-val");
  const levelBadge = document.getElementById("risk-level-badge");
  const hintText = document.getElementById("risk-score-hint");

  // SVG Circle DashOffset animation: circumference 2 * pi * 32 ~= 201
  const offset = 201 - (score / 100) * 201;
  scoreCircle.style.strokeDashoffset = offset;
  scoreCircle.style.stroke = riskData.color || "#EF4444";
  scoreVal.innerText = score;

  levelBadge.innerText = `${riskData.level} / ${score}`;
  levelBadge.style.color = riskData.color;
  levelBadge.style.borderColor = riskData.color + "50";
  levelBadge.style.backgroundColor = riskData.color + "15";

  hintText.innerText = riskData.summary_text || "";

  // Severity Counts
  const counts = riskData.severity_counts || {};
  document.getElementById("pii-total-count").innerText = riskData.total_pii_count || 0;
  document.getElementById("count-critical").innerText = counts.CRITICAL || 0;
  document.getElementById("count-high").innerText = counts.HIGH || 0;
  document.getElementById("count-medium").innerText = (counts.MEDIUM || 0) + (counts.LOW || 0);

  // Compliance Matrix Badges
  const comp = riskData.compliance || {};
  updateComplianceBadge("badge-dpdp", comp.dpdp_act_2023);
  updateComplianceBadge("badge-gdpr", comp.gdpr);
  updateComplianceBadge("badge-hipaa", comp.hipaa);
  updateComplianceBadge("badge-pci", comp.pci_dss);
}

function updateComplianceBadge(elemId, compItem) {
  const elem = document.getElementById(elemId);
  if (!elem || !compItem) return;

  if (compItem.compliant) {
    elem.innerText = "COMPLIANT";
    elem.className = "mt-1 text-[11px] font-bold text-emerald-400";
  } else {
    elem.innerText = "VIOLATION RISK";
    elem.className = "mt-1 text-[11px] font-bold text-red-400 animate-pulse";
  }
}

// ---------------------------------------------------------------------------
// Findings Matrix & Checkbox Controls
// ---------------------------------------------------------------------------

function renderFindingsList() {
  const container = document.getElementById("findings-list");
  if (!state.findings || state.findings.length === 0) {
    container.innerHTML = `
      <div class="text-center py-6 text-slate-500 text-xs">
        <i data-lucide="check-circle" class="w-8 h-8 mx-auto mb-2 text-emerald-500/50"></i>
        Zero sensitive PII instances detected in document.
      </div>
    `;
    if (window.lucide) window.lucide.createIcons();
    return;
  }

  let html = "";
  state.findings.forEach((item, idx) => {
    const isChecked = item.selected_for_redaction !== false ? "checked" : "";
    const color = item.color || "#3B82F6";
    const icon = item.icon || "🔒";
    const methodTag = item.method === "REGEX_CHECKSUM" ? "Verhoeff/Luhn Checksum" :
                      item.method === "CONTEXTUAL_NLP" ? "Contextual NLP" :
                      item.method === "INDIRECT_AI_NLP" ? "Indirect Quasi-AI" : "Regex Rule";

    html += `
      <div class="p-2.5 rounded-xl bg-slate-950 border border-slate-800/90 hover:border-slate-700 flex items-center justify-between gap-2 transition text-xs">
        <div class="flex items-center space-x-2.5 min-w-0 flex-1">
          <input type="checkbox" id="chk-pii-${idx}" ${isChecked} onchange="toggleFinding(${idx}, this.checked)" class="rounded border-slate-700 text-emerald-500 focus:ring-0 cursor-pointer w-4 h-4">
          <span class="text-base">${icon}</span>
          <div class="min-w-0 flex-1">
            <div class="flex items-center gap-2">
              <span class="font-bold text-slate-200 truncate">${escapeHtml(item.label)}</span>
              <span class="text-[9px] font-mono px-1.5 py-0.2 rounded bg-slate-900 border border-slate-800 text-slate-400">${methodTag}</span>
            </div>
            <div class="font-mono text-[11px] text-slate-400 truncate mt-0.5" style="color: ${color}">
              ${escapeHtml(item.value)}
            </div>
          </div>
        </div>
        <div class="text-right flex-shrink-0">
          <span class="text-[10px] font-bold px-1.5 py-0.5 rounded" style="background: ${color}20; color: ${color}">
            ${Math.round((item.confidence || 0.9) * 100)}% Conf
          </span>
        </div>
      </div>
    `;
  });

  container.innerHTML = html;
  if (window.lucide) window.lucide.createIcons();
}

function toggleFinding(idx, isChecked) {
  if (state.findings[idx]) {
    state.findings[idx].selected_for_redaction = isChecked;
    triggerRedaction();
  }
}

function toggleAllFindings(selectAll) {
  state.findings.forEach(f => {
    f.selected_for_redaction = selectAll;
  });
  renderFindingsList();
  triggerRedaction();
}

// ---------------------------------------------------------------------------
// Views & Highlighting Rendering
// ---------------------------------------------------------------------------

function renderActiveViews() {
  renderHighlightsView();
  renderSplitView();
  renderCurtainSlider();
  renderDocumentCanvas();
}

function renderHighlightsView() {
  const box = document.getElementById("highlight-text-box");
  const countText = document.getElementById("highlight-status-text");

  if (!state.rawText) {
    box.innerHTML = `<span class="text-slate-600 italic">No document text available...</span>`;
    countText.innerText = "0 instances highlighted";
    return;
  }

  countText.innerText = `${state.findings.length} instances highlighted`;

  const sorted = [...state.findings].sort((a, b) => a.start - b.start);
  let html = "";
  let lastIdx = 0;

  sorted.forEach(item => {
    if (item.start < lastIdx) return;
    html += escapeHtml(state.rawText.substring(lastIdx, item.start));

    const color = item.color || "#3B82F6";
    const val = state.rawText.substring(item.start, item.end);
    html += `<span class="pii-highlight" style="background: ${color}30; border: 1px solid ${color}; color: #FFFFFF;" title="[${item.label}] Severity: ${item.severity} | Method: ${item.method}">`;
    html += escapeHtml(val);
    html += `</span>`;

    lastIdx = item.end;
  });

  html += escapeHtml(state.rawText.substring(lastIdx));
  box.innerHTML = html;
}

function renderSplitView() {
  document.getElementById("split-before-box").innerText = state.rawText || "No text";
  document.getElementById("split-after-box").innerText = state.redactedText || "No redacted text";
}

function renderCurtainSlider() {
  document.getElementById("curtain-before-text").innerText = state.rawText || "No text";
  document.getElementById("curtain-after-text").innerText = state.redactedText || "No text";
}

function updateCurtain(val) {
  const wrapper = document.getElementById("curtain-before-wrapper");
  if (wrapper) {
    wrapper.style.width = `${val}%`;
  }
}

function renderDocumentCanvas() {
  const imgElem = document.getElementById("doc-canvas-image");
  const placeholder = document.getElementById("doc-canvas-placeholder");

  const displayB64 = state.redactedImageB64 || state.imagePreviewB64;
  if (displayB64) {
    imgElem.src = displayB64;
    imgElem.classList.remove("hidden");
    placeholder.classList.add("hidden");
  } else {
    imgElem.classList.add("hidden");
    placeholder.classList.remove("hidden");
  }
}

// ---------------------------------------------------------------------------
// Reliable Direct Downloads (PDF, Original Format, Certificate, Vault Key)
// ---------------------------------------------------------------------------

function triggerBrowserDownload(url) {
  const link = document.createElement("a");
  link.href = url;
  link.setAttribute("target", "_blank");
  link.setAttribute("download", "");
  document.body.appendChild(link);
  link.click();
  setTimeout(() => {
    if (link.parentNode) {
      document.body.removeChild(link);
    }
  }, 300);
}

function downloadRedactedFile(format = 'original') {
  if (!state.sessionId) {
    const rawTxt = document.getElementById("raw-text-input").value.trim();
    if (rawTxt) {
      triggerScan().then(() => {
        downloadRedactedFile(format);
      });
      return;
    }
    alert("Please scan a document first before downloading.");
    return;
  }
  const url = `/api/download-redacted/${state.sessionId}?format=${encodeURIComponent(format)}`;
  triggerBrowserDownload(url);
}

function downloadAuditCertificate() {
  if (!state.sessionId) {
    const rawTxt = document.getElementById("raw-text-input").value.trim();
    if (rawTxt) {
      triggerScan().then(() => {
        downloadAuditCertificate();
      });
      return;
    }
    alert("Please scan a document first to generate its Security Audit Certificate.");
    return;
  }
  const url = `/api/download-audit-cert/${state.sessionId}`;
  triggerBrowserDownload(url);
}

function downloadVaultKey() {
  if (!state.sessionId) {
    alert("No active session found.");
    return;
  }
  const url = `/api/download-vault-key/${state.sessionId}`;
  triggerBrowserDownload(url);
}

// ---------------------------------------------------------------------------
// Safe-AI RAG Execution
// ---------------------------------------------------------------------------

function updateSafeAIViews() {
  const unsafeBox = document.getElementById("unsafe-ai-preview");
  const safeBox = document.getElementById("safe-ai-prompt-preview");

  if (state.findings.length > 0) {
    unsafeBox.innerText = `Raw Sensitive Text Leaked: ${state.findings.map(f => f.label + ': ' + f.value).slice(0, 4).join(', ')}...`;
    safeBox.innerText = `Clean De-Identified Text: ${state.redactedText.substring(0, 150)}...`;
  } else {
    unsafeBox.innerText = "No sensitive PII currently loaded.";
    safeBox.innerText = "Ready to receive sanitized embeddings.";
  }
}

async function executeSafeAI() {
  const task = document.getElementById("safe-ai-task").value;
  const customPrompt = document.getElementById("safe-ai-custom-prompt").value.trim();
  const outputBox = document.getElementById("safe-ai-output-box");

  outputBox.innerHTML = `<span class="text-cyan-400 animate-pulse">Running Safe-AI Analysis with Zero-Exposure Shield...</span>`;

  try {
    const res = await fetch("/api/safe-ai", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        raw_text: state.rawText,
        sanitized_text: state.redactedText || state.rawText,
        findings: state.findings,
        task: task,
        user_prompt: customPrompt
      })
    });

    const data = await res.json();
    if (data.status === "success" && data.result) {
      outputBox.innerText = data.result.ai_response;
    }
  } catch (err) {
    console.error("Safe AI error:", err);
    outputBox.innerText = "Error running Safe AI analysis.";
  }
}

// ---------------------------------------------------------------------------
// Reveal Vault De-tokenization
// ---------------------------------------------------------------------------

function updateVaultInputs() {
  if (state.redactedText && state.selectedStyle === "TOKENIZED") {
    document.getElementById("vault-tokenized-input").value = state.redactedText;
  }
  if (state.vaultPayload) {
    document.getElementById("vault-key-input").value = JSON.stringify(state.vaultPayload, null, 2);
  }
}

async function executeDetokenization() {
  const tokenizedInput = document.getElementById("vault-tokenized-input").value.trim();
  const keyInput = document.getElementById("vault-key-input").value.trim();
  const outputBox = document.getElementById("vault-restored-output");
  const statusBadge = document.getElementById("vault-status-badge");

  if (!tokenizedInput || !keyInput) {
    alert("Please provide both the tokenized text and the .vault.json key.");
    return;
  }

  let vaultObj = null;
  try {
    vaultObj = JSON.parse(keyInput);
  } catch (e) {
    alert("Invalid JSON format in vault key.");
    return;
  }

  try {
    const res = await fetch("/api/detokenize", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        tokenized_text: tokenizedInput,
        vault_payload: vaultObj
      })
    });

    const data = await res.json();
    if (data.status === "success") {
      outputBox.innerText = data.restored_text;
      statusBadge.innerText = `Unlocked ${data.tokens_revealed} tokens`;
      statusBadge.className = "text-emerald-400 font-mono text-[11px]";
    } else {
      outputBox.innerText = "Error: " + data.detail;
    }
  } catch (err) {
    console.error("Detokenize error:", err);
    outputBox.innerText = "De-tokenization failed.";
  }
}

// ---------------------------------------------------------------------------
// Pre-loaded Demo Samples
// ---------------------------------------------------------------------------

async function loadSamplesMetadata() {
  try {
    const res = await fetch("/api/samples");
    const data = await res.json();
    if (data.status === "success") {
      state.samples = data.samples;
    }
  } catch (err) {
    console.error("Error fetching samples:", err);
  }
}

function loadSample(sampleKey) {
  if (!state.samples || !state.samples[sampleKey]) {
    setTimeout(() => loadSample(sampleKey), 200);
    return;
  }

  const sample = state.samples[sampleKey];
  state.filename = `sample_${sampleKey}.txt`;
  document.getElementById("raw-text-input").value = sample.text;
  updateFilenameDisplay(state.filename);

  triggerScan();
}

function clearInputText() {
  document.getElementById("raw-text-input").value = "";
  state.rawText = "";
  state.findings = [];
  renderFindingsList();
  renderActiveViews();
}

// ---------------------------------------------------------------------------
// Modal & Utility Helpers
// ---------------------------------------------------------------------------

function openHowItWorksModal() {
  document.getElementById("modal-how-it-works").classList.remove("hidden");
}

function closeHowItWorksModal() {
  document.getElementById("modal-how-it-works").classList.add("hidden");
}

function showScanningState(isScanning) {
  const btn = document.getElementById("btn-scan");
  if (isScanning) {
    btn.innerHTML = `<i data-lucide="loader-2" class="w-4 h-4 animate-spin"></i><span>ANALYZING DOCUMENT & DETECTING ENTITIES...</span>`;
  } else {
    btn.innerHTML = `<i data-lucide="scan" class="w-4 h-4"></i><span>SCAN FOR PII (HYBRID AI + REGEX)</span>`;
  }
  if (window.lucide) window.lucide.createIcons();
}

function escapeHtml(str) {
  if (!str) return "";
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}
