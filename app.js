/**
 * SafePaste UI 글루 — 브라우저 로컬 전용.
 * 이 파일에는 네트워크 호출이 없다. 페이지 CSP의 connect-src 'none'이 외부 연결을 한 번 더 차단한다.
 */
import { RULES, SAMPLES, maskText, unmaskText, MASK_ENGINE_VERSION } from "./mask-engine.js";
import { readStats, recordVisit, recordRun, clearStats } from "./local-stats.js";
import { verifyMaskedOutput } from "./post-verify-gate.js";
import { decodeLocalFileBytes, maskLocalFile, triggerLocalDownload } from "./file-masker.js";

const $ = (id) => document.getElementById(id);

const els = {
  src: $("src-text"),
  out: $("out-text"),
  srcCount: $("src-count"),
  outCount: $("out-count"),
  ruleList: $("rule-list"),
  btnMask: $("btn-mask"),
  btnReset: $("btn-reset"),
  btnCopy: $("btn-copy"),
  btnDownload: $("btn-download"),
  btnUnmask: $("btn-unmask"),
  resultStats: $("result-stats"),
  findingsPanel: $("findings-panel"),
  findingsBody: $("findings-body"),
  localStats: $("local-stats"),
  btnClearStats: $("btn-clear-stats"),
  verifyStatus: $("verify-gate-status"),
  verifyOverrideWrap: $("verify-override-wrap"),
  verifyOverrideCb: $("verify-override-cb"),
  fileInput: $("file-input"),
  fileNeutralizeFormulas: $("file-neutralize-formulas"),
  fileStatus: $("file-status"),
};

/** 마지막 실행 결과 — 탭 메모리에만 존재한다. */
let lastResult = null;
let lastVerify = null;
let lastFileMeta = null;
let lastFileResult = null;
let autoTimer = null;

function enabledRuleIds() {
  return RULES.filter((r) => {
    const cb = els.ruleList.querySelector(`input[data-rule="${r.id}"]`);
    return cb ? cb.checked : r.defaultOn;
  }).map((r) => r.id);
}

function renderRules() {
  for (const rule of RULES) {
    const label = document.createElement("label");
    label.className = "rule-item";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = rule.defaultOn;
    cb.dataset.rule = rule.id;
    cb.addEventListener("change", () => runMask(false));
    const text = document.createElement("span");
    const name = document.createElement("span");
    name.className = "rule-label";
    name.textContent = rule.label;
    const hint = document.createElement("span");
    hint.className = "rule-hint";
    hint.textContent = rule.hint;
    text.append(name, hint);
    label.append(cb, text);
    els.ruleList.append(label);
  }
}

function setEmptyStats(message) {
  els.resultStats.textContent = message;
  els.resultStats.classList.add("is-empty");
}

function setActiveStats(message) {
  els.resultStats.textContent = message;
  els.resultStats.classList.remove("is-empty");
}

function formatVerifyCategories(findings) {
  const cats = [...new Set((findings || []).map((f) => f.category).filter(Boolean))];
  return cats.length ? cats.join(", ") : "";
}

function resetGateUI() {
  lastVerify = null;
  if (els.verifyOverrideCb) els.verifyOverrideCb.checked = false;
  if (els.verifyOverrideWrap) els.verifyOverrideWrap.hidden = true;
  if (els.verifyStatus) {
    els.verifyStatus.textContent = "사후 검증 대기 중";
    els.verifyStatus.className = "verify-gate-status is-idle";
  }
}

function runPostVerify(outputText, sourceInput, knownFindings) {
  return verifyMaskedOutput(outputText, {
    sourceInput,
    knownFindings,
    checkIpAsWarn: true,
  });
}

function setFileStatus(message, level = "info") {
  if (!els.fileStatus) return;
  if (!message) {
    els.fileStatus.textContent = "";
    els.fileStatus.hidden = true;
    els.fileStatus.className = "file-status";
    return;
  }
  els.fileStatus.textContent = message;
  els.fileStatus.hidden = false;
  els.fileStatus.className = `file-status is-${level}`;
}

function clearFileMode() {
  lastFileMeta = null;
  lastFileResult = null;
  if (els.btnDownload) els.btnDownload.textContent = ".txt 다운로드";
  setFileStatus("");
}

function syncExportButtons() {
  const hasOutput = Boolean(els.out.value);
  if (!hasOutput) {
    els.btnCopy.disabled = true;
    els.btnDownload.disabled = true;
    return;
  }
  if (lastFileResult) {
    const allowed = Boolean(lastFileResult.ok && lastFileResult.downloadAllowed === true);
    els.btnCopy.disabled = !allowed;
    els.btnDownload.disabled = !allowed;
    return;
  }
  const blocked = Boolean(lastVerify && !lastVerify.allow);
  const overrideChecked = Boolean(els.verifyOverrideCb && els.verifyOverrideCb.checked);
  const disabled = blocked && !overrideChecked;
  els.btnCopy.disabled = disabled;
  els.btnDownload.disabled = disabled;
}

function applyGateUI(verifyRes) {
  lastVerify = verifyRes;
  if (!els.verifyStatus) {
    syncExportButtons();
    return;
  }
  const cats = formatVerifyCategories(verifyRes.findings);
  const suffix = cats ? ` [${cats}]` : "";
  if (verifyRes.verdict === "PASS") {
    els.verifyStatus.textContent = `사후 검증 PASS · 잔존 민감정보 미탐지 (${verifyRes.scanMs}ms)`;
    els.verifyStatus.className = "verify-gate-status is-pass";
    if (els.verifyOverrideCb) els.verifyOverrideCb.checked = false;
    if (els.verifyOverrideWrap) els.verifyOverrideWrap.hidden = true;
  } else if (verifyRes.verdict === "WARN") {
    els.verifyStatus.textContent = `사후 검증 WARN · 주의 항목 ${verifyRes.warningCount}건${suffix} — 확인 후 복사하세요.`;
    els.verifyStatus.className = "verify-gate-status is-warn";
    if (els.verifyOverrideCb) els.verifyOverrideCb.checked = false;
    if (els.verifyOverrideWrap) els.verifyOverrideWrap.hidden = true;
  } else {
    els.verifyStatus.textContent = `사후 검증 BLOCK (${verifyRes.reasonCode}) · 차단 항목 ${verifyRes.blockingCount}건${suffix} — 복사·다운로드가 비활성화되었습니다.`;
    els.verifyStatus.className = "verify-gate-status is-block";
    if (els.verifyOverrideWrap) els.verifyOverrideWrap.hidden = Boolean(lastFileResult);
  }
  syncExportButtons();
}

function renderFindings(findings) {
  els.findingsBody.replaceChildren();
  if (!findings.length) {
    const p = document.createElement("p");
    p.className = "findings-empty";
    p.textContent = "치환된 민감정보가 없습니다.";
    els.findingsBody.append(p);
    return;
  }
  const table = document.createElement("table");
  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  for (const title of ["토큰", "유형", "원문(세션 메모리)"] ) {
    const th = document.createElement("th");
    th.scope = "col";
    th.textContent = title;
    headRow.append(th);
  }
  thead.append(headRow);
  const tbody = document.createElement("tbody");
  for (const f of findings) {
    const tr = document.createElement("tr");
    const tdToken = document.createElement("td");
    const codeToken = document.createElement("code");
    codeToken.textContent = f.token;
    tdToken.append(codeToken);
    const tdType = document.createElement("td");
    tdType.textContent = f.type;
    const tdValue = document.createElement("td");
    const codeValue = document.createElement("code");
    const value = f.value.length > 48 ? `${f.value.slice(0, 45)}…` : f.value;
    codeValue.textContent = value;
    tdValue.append(codeValue);
    tr.append(tdToken, tdType, tdValue);
    tbody.append(tr);
  }
  table.append(thead, tbody);
  els.findingsBody.append(table);
}

function updateCharCounts() {
  els.srcCount.textContent = `${els.src.value.length.toLocaleString("ko-KR")}자`;
  els.outCount.textContent = `${els.out.value.length.toLocaleString("ko-KR")}자`;
}

function renderLocalStats() {
  const s = readStats();
  const visitText = s.visits ? `${s.visits}회${s.returning ? " (재방문)" : ""}` : "–";
  const runText = s.runs ? `${s.runs}회` : "–";
  els.localStats.textContent = `이 브라우저 누적: 방문 ${visitText} · 마스킹 ${runText} — localStorage에만 기록, 서버 전송 없음`;
}

function runFileMask(countRun) {
  if (!lastFileMeta) return;
  const content = els.src.value;
  const res = maskLocalFile({
    filename: lastFileMeta.filename,
    mimeType: lastFileMeta.mimeType,
    sizeBytes: lastFileMeta.sizeBytes,
    content,
    rules: enabledRuleIds(),
    neutralizeFormulas: Boolean(els.fileNeutralizeFormulas && els.fileNeutralizeFormulas.checked),
    checkIpAsWarn: true,
  });
  if (!res.ok) {
    lastResult = null;
    lastFileResult = null;
    els.out.value = "";
    updateCharCounts();
    renderFindings([]);
    resetGateUI();
    setEmptyStats("파일 검증에 실패했습니다.");
    setFileStatus(`차단 (${res.reasonCode}): ${res.message}`, "block");
    els.btnCopy.disabled = true;
    els.btnDownload.disabled = true;
    els.btnUnmask.disabled = true;
    return;
  }
  lastFileResult = res;
  lastResult = { output: res.output, findings: res.findings, stats: res.stats };
  els.out.value = res.output;
  updateCharCounts();
  const st = res.stats;
  setActiveStats(
    `[파일] ${st.totalOccurrences}건 마스킹 · 고유 ${st.uniqueValues}개 · ${st.bytesIn.toLocaleString("ko-KR")}→${st.bytesOut.toLocaleString("ko-KR")}B · ${st.durationMs}ms · 서버 전송 0바이트`
  );
  renderFindings(res.findings);
  if (els.verifyOverrideCb) els.verifyOverrideCb.checked = false;
  applyGateUI(res.verify);
  els.btnUnmask.disabled = res.findings.length === 0;
  if (els.btnDownload) {
    const extLabel = res.downloadFilename.endsWith(".csv") ? ".csv" : ".txt";
    els.btnDownload.textContent = `${extLabel} 다운로드`;
  }
  const warnings = [];
  if (res.stats.hasReplacementChar) {
    warnings.push("EUC-KR/CP949 등 비 UTF-8 인코딩 의심 대체문자(U+FFFD)가 감지되었습니다. UTF-8로 다시 저장 후 재시도하세요.");
  }
  if (res.csvMeta && res.csvMeta.unclosedQuote) {
    warnings.push("CSV에 닫히지 않은 따옴표가 감지되었습니다.");
  }
  if (res.csvMeta && !res.csvMeta.structurePreserved) {
    warnings.push("CSV 행/열 구조 변경이 감지되었습니다. 결과를 확인하세요.");
  }
  const encLabel = lastFileMeta.encodingLabel || "UTF-8";
  if (!res.downloadAllowed) {
    warnings.push(`사후 검증 미통과(${res.reasonCode})로 다운로드가 차단되었습니다.`);
    setFileStatus(`차단 [${encLabel}]: ${warnings.join(" ")}`, "block");
  } else if (warnings.length) {
    setFileStatus(`경고 [${encLabel}]: ${warnings.join(" ")}`, "warn");
  } else {
    const formulaNote = els.fileNeutralizeFormulas && els.fileNeutralizeFormulas.checked ? " · CSV 수식 중화 적용" : "";
    setFileStatus(`로컬 파일 처리 완료 (${res.downloadFilename} · 인코딩: ${encLabel}${formulaNote}) · 서버 전송 0바이트`, "pass");
  }
  if (countRun) {
    recordRun();
    renderLocalStats();
  }
}

async function handleFileSelect(evt) {
  const file = evt && evt.target && evt.target.files ? evt.target.files[0] : null;
  if (!file) return;
  try {
    const buffer = await file.arrayBuffer();
    const decoded = decodeLocalFileBytes(buffer);
    if (!decoded.ok) {
      lastFileMeta = null;
      lastFileResult = null;
      lastResult = null;
      els.out.value = "";
      updateCharCounts();
      renderFindings([]);
      resetGateUI();
      setEmptyStats("파일 인코딩 검증에 실패했습니다.");
      setFileStatus(`차단 (${decoded.reasonCode}): ${decoded.message}`, "block");
      els.btnCopy.disabled = true;
      els.btnDownload.disabled = true;
      els.btnUnmask.disabled = true;
      return;
    }
    lastFileMeta = {
      filename: file.name,
      mimeType: file.type,
      sizeBytes: file.size,
      encoding: decoded.encoding,
      encodingLabel: decoded.encodingLabel,
      usedFallback: decoded.usedFallback,
    };
    els.src.value = decoded.text;
    updateCharCounts();
    runFileMask(true);
  } catch {
    lastFileMeta = null;
    lastFileResult = null;
    setFileStatus("파일을 로컬에서 읽는 중 오류가 발생했습니다.", "block");
  }
}

function runMask(countRun) {
  if (lastFileMeta) {
    runFileMask(countRun);
    return;
  }
  const input = els.src.value;
  if (!input.trim()) {
    lastResult = null;
    els.out.value = "";
    updateCharCounts();
    setEmptyStats("아직 실행하지 않았습니다.");
    renderFindings([]);
    resetGateUI();
    els.btnCopy.disabled = true;
    els.btnDownload.disabled = true;
    els.btnUnmask.disabled = true;
    return;
  }
  const result = maskText(input, { rules: enabledRuleIds() });
  lastResult = result;
  els.out.value = result.output;
  updateCharCounts();
  const st = result.stats;
  setActiveStats(
    `${st.totalOccurrences}건 마스킹 · 고유 ${st.uniqueValues}개 · ${st.charsIn.toLocaleString("ko-KR")}→${st.charsOut.toLocaleString("ko-KR")}자 · ${st.durationMs}ms · 서버 전송 0바이트`
  );
  renderFindings(result.findings);
  if (els.verifyOverrideCb) els.verifyOverrideCb.checked = false;
  applyGateUI(runPostVerify(result.output, input, result.findings));
  els.btnUnmask.disabled = result.findings.length === 0;
  if (countRun) {
    recordRun();
    renderLocalStats();
  }
}

function scheduleAutoMask() {
  clearFileMode();
  updateCharCounts();
  if (autoTimer) clearTimeout(autoTimer);
  autoTimer = setTimeout(() => {
    autoTimer = null;
    runMask(false);
  }, 180);
}

async function copyOutput() {
  const text = els.out.value;
  if (!text) return;
  if (lastFileResult && (!lastFileResult.ok || lastFileResult.downloadAllowed !== true)) {
    setActiveStats("사후 검증 미통과(downloadAllowed=false)로 복사가 차단되었습니다.");
    return;
  }
  const verifyRes = runPostVerify(text, els.src.value, lastResult ? lastResult.findings : []);
  applyGateUI(verifyRes);
  if (!verifyRes.allow && !(els.verifyOverrideCb && els.verifyOverrideCb.checked)) {
    setActiveStats("사후 검증 BLOCK으로 복사가 차단되었습니다. 잔존 항목 확인 후 임시 허용 체크박스를 선택하세요.");
    return;
  }
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
    } else {
      els.out.focus();
      els.out.select();
      document.execCommand("copy");
    }
    const prev = els.resultStats.textContent;
    setActiveStats("복사했습니다. 이제 안전하게 붙여넣으세요.");
    setTimeout(() => setActiveStats(prev), 1800);
  } catch {
    setActiveStats("복사 권한이 없습니다. 결과 칸에서 직접 선택해 복사하세요.");
  }
}

function downloadOutput() {
  const text = els.out.value;
  if (!text) return;
  if (lastFileResult) {
    if (!lastFileResult.ok || lastFileResult.downloadAllowed !== true) {
      setActiveStats("사후 검증 미통과(downloadAllowed=false)로 파일 다운로드가 차단되었습니다.");
      return;
    }
    const dl = triggerLocalDownload(lastFileResult);
    if (!dl.downloaded) {
      setActiveStats(`파일 다운로드가 차단되었습니다 (${dl.reasonCode}).`);
    }
    return;
  }
  const verifyRes = runPostVerify(text, els.src.value, lastResult ? lastResult.findings : []);
  applyGateUI(verifyRes);
  if (!verifyRes.allow && !(els.verifyOverrideCb && els.verifyOverrideCb.checked)) {
    setActiveStats("사후 검증 BLOCK으로 다운로드가 차단되었습니다. 잔존 항목 확인 후 임시 허용 체크박스를 선택하세요.");
    return;
  }
  const blow = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blow);
  const a = document.createElement("a");
  const now = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  a.href = url;
  a.download = `safepaste-masked-${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}.txt`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function unmaskOutput() {
  if (!lastResult || !lastResult.findings.length) return;
  lastFileResult = null;
  els.out.value = unmaskText(lastResult.output, lastResult.findings);
  updateCharCounts();
  if (els.verifyOverrideCb) els.verifyOverrideCb.checked = false;
  applyGateUI(runPostVerify(els.out.value, els.src.value, lastResult.findings));
  setActiveStats("세션 메모리의 치환 내역으로 원문을 복원했습니다. 확인용으로만 쓰고 다시 복사하지 마세요.");
}

function resetAll() {
  els.src.value = "";
  els.out.value = "";
  lastResult = null;
  clearFileMode();
  if (els.fileInput) els.fileInput.value = "";
  setEmptyStats("아직 실행하지 않았습니다.");
  renderFindings([]);
  resetGateUI();
  updateCharCounts();
  els.btnCopy.disabled = true;
  els.btnDownload.disabled = true;
  els.btnUnmask.disabled = true;
}

function loadSample(id, evt) {
  const sample = SAMPLES.find((s) => s.id === id);
  if (!sample) return;
  clearFileMode();
  if (els.fileInput) els.fileInput.value = "";
  els.src.value = sample.text;
  updateCharCounts();
  runMask(true);
  if (evt && typeof evt.preventDefault === "function") evt.preventDefault();
}

function init() {
  renderRules();
  recordVisit();
  renderLocalStats();
  resetAll();

  els.src.addEventListener("input", scheduleAutoMask);
  if (els.fileInput) {
    els.fileInput.addEventListener("change", handleFileSelect);
  }
  if (els.fileNeutralizeFormulas) {
    els.fileNeutralizeFormulas.addEventListener("change", () => {
      if (lastFileMeta) runFileMask(false);
    });
  }
  if (els.verifyOverrideCb) {
    els.verifyOverrideCb.addEventListener("change", syncExportButtons);
  }
  els.btnMask.addEventListener("click", () => runMask(true));
  els.btnReset.addEventListener("click", resetAll);
  els.btnCopy.addEventListener("click", copyOutput);
  els.btnDownload.addEventListener("click", downloadOutput);
  els.btnUnmask.addEventListener("click", unmaskOutput);
  els.btnClearStats.addEventListener("click", () => {
    clearStats();
    renderLocalStats();
  });

  for (const btn of document.querySelectorAll("[data-sample]")) {
    btn.addEventListener("click", (evt) => loadSample(btn.dataset.sample, evt));
  }

  document.documentElement.dataset.appVersion = MASK_ENGINE_VERSION;
  if (typeof console !== "undefined" && console.info) {
    console.info(`[SafePaste] 로컬 전용 v${MASK_ENGINE_VERSION} · 서버 전송 없음 (CSP connect-src 'none')`);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
