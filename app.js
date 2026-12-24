/**
 * SafePaste UI 글루 — 브라우저 로컬 전용.
 * 이 파일에는 네트워크 호출이 없다. 페이지 CSP의 connect-src 'none'이 외부 연결을 한 번 더 차단한다.
 */
import { RULES, SAMPLES, maskText, unmaskText, MASK_ENGINE_VERSION } from "./mask-engine.js";
import { readStats, recordVisit, recordRun, clearStats } from "./local-stats.js";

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
};

/** 마지막 실행 결과 — 탭 메모리에만 존재한다. */
let lastResult = null;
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

function runMask(countRun) {
  const input = els.src.value;
  if (!input.trim()) {
    lastResult = null;
    els.out.value = "";
    updateCharCounts();
    setEmptyStats("아직 실행하지 않았습니다.");
    renderFindings([]);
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
  els.btnCopy.disabled = false;
  els.btnDownload.disabled = false;
  els.btnUnmask.disabled = result.findings.length === 0;
  if (countRun) {
    recordRun();
    renderLocalStats();
  }
}

function scheduleAutoMask() {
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
  els.out.value = unmaskText(lastResult.output, lastResult.findings);
  updateCharCounts();
  setActiveStats("세션 메모리의 치환 내역으로 원문을 복원했습니다. 확인용으로만 쓰고 다시 복사하지 마세요.");
}

function resetAll() {
  els.src.value = "";
  els.out.value = "";
  lastResult = null;
  setEmptyStats("아직 실행하지 않았습니다.");
  renderFindings([]);
  updateCharCounts();
  els.btnCopy.disabled = true;
  els.btnDownload.disabled = true;
  els.btnUnmask.disabled = true;
}

function loadSample(id, evt) {
  const sample = SAMPLES.find((s) => s.id === id);
  if (!sample) return;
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
