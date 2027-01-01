/**
 * SafePaste CSP·보안 헤더 및 입력 격리 자동검증 회귀 테스트 (후보 2 · 기준본 f8eb07a)
 *
 * 실행:
 *   - 오프라인(기본, CI 안전): node --test test-csp-headers.mjs
 *   - 라이브 검증(선택): SAFEPASTE_LIVE_URL=https://safepaste-kr.pages.dev node --test test-csp-headers.mjs
 *
 * 환경변수:
 *   - SAFEPASTE_TARGET_DIR: 검증할 배포 파일 디렉터리 (기본: 현재 스크립트 디렉터리 또는 상위 safepaste 루트)
 *   - SAFEPASTE_LIVE_URL: 지정 시 라이브 HTTP 응답 헤더 및 루트 HTML 메타 CSP를 직접 검증
 *
 * 출처·라이선스:
 * - 자체 작성 (MIT 상당 프로젝트 동일 기준).
 * - W3C Content Security Policy Level 3 및 Cloudflare Pages _headers 명세 참조.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TARGET_DIR = process.env.SAFEPASTE_TARGET_DIR || __dirname;

/* ========================================================================== */
/* 1. CSP & 보안 헤더 파서 및 검증 엔진 (순수 함수)                            */
/* ========================================================================== */

export function parseHeadersFile(content) {
  const map = {};
  for (const rawLine of String(content || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("/")) continue;
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    map[key] = value;
  }
  return map;
}

export function parseCspDirectives(policy) {
  const directives = new Map();
  for (const part of String(policy || "").split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/).filter(Boolean);
    directives.set(tokens[0].toLowerCase(), tokens.slice(1));
  }
  return directives;
}

export function evaluateCsp(policy, { isHttpHeader = true } = {}) {
  const errors = [];
  const d = parseCspDirectives(policy);

  const requireExact = (name, expected) => {
    const val = d.get(name);
    if (!val || val.length !== 1 || val[0] !== expected) {
      errors.push(`${name}: expected '${expected}', got '${val ? val.join(" ") : "<missing>"}'`);
    }
  };

  requireExact("default-src", "'none'");
  requireExact("script-src", "'self'");
  requireExact("style-src", "'self'");
  requireExact("connect-src", "'none'");
  requireExact("form-action", "'none'");
  requireExact("base-uri", "'none'");
  if (isHttpHeader) {
    requireExact("frame-ancestors", "'none'");
  }

  const imgSrc = d.get("img-src") || [];
  if (!imgSrc.includes("'self'")) {
    errors.push(`img-src: missing 'self' (got '${imgSrc.join(" ") || "<missing>"}')`);
  }

  for (const [name, vals] of d.entries()) {
    for (const v of vals) {
      if (v === "*") errors.push(`${name}: wildcard '*' forbidden`);
      if (v === "'unsafe-inline'") errors.push(`${name}: 'unsafe-inline' forbidden`);
      if (v === "'unsafe-eval'") errors.push(`${name}: 'unsafe-eval' forbidden`);
      if (/^(?:https?|wss?):/i.test(v)) errors.push(`${name}: external origin '${v}' forbidden`);
    }
  }

  return { ok: errors.length === 0, errors };
}

export function evaluateSecurityHeaders(headers) {
  const norm = {};
  for (const [k, v] of Object.entries(headers || {})) {
    norm[k.toLowerCase()] = String(v).trim();
  }
  const errors = [];

  if (!norm["content-security-policy"]) {
    errors.push("missing header: content-security-policy");
  } else {
    const cspRes = evaluateCsp(norm["content-security-policy"], { isHttpHeader: true });
    errors.push(...cspRes.errors);
  }

  if (norm["x-content-type-options"]?.toLowerCase() !== "nosniff") {
    errors.push(`x-content-type-options: expected 'nosniff', got '${norm["x-content-type-options"] || "<missing>"}'`);
  }
  if (norm["x-frame-options"]?.toUpperCase() !== "DENY") {
    errors.push(`x-frame-options: expected 'DENY', got '${norm["x-frame-options"] || "<missing>"}'`);
  }
  if (norm["referrer-policy"]?.toLowerCase() !== "no-referrer") {
    errors.push(`referrer-policy: expected 'no-referrer', got '${norm["referrer-policy"] || "<missing>"}'`);
  }

  const pp = (norm["permissions-policy"] || "").toLowerCase();
  for (const feat of ["geolocation=()", "camera=()", "microphone=()", "payment=()", "usb=()"]) {
    if (!pp.includes(feat)) {
      errors.push(`permissions-policy: missing '${feat}'`);
    }
  }

  return { ok: errors.length === 0, errors };
}

export function extractMetaCsp(html) {
  const re =
    /<meta[^>]+http-equiv\s*=\s*(?:"Content-Security-Policy"|'Content-Security-Policy')[^>]*content\s*=\s*(?:"([^"]+)"|'([^']+)')[^>]*>/i;
  const m = String(html || "").match(re);
  return m ? (m[1] ?? m[2]) : null;
}

/**
 * 주석 제거 없이 문자열/정규식 오탐을 줄인 입력 격리·무전송 스캐너.
 * - 실행 코드 영역에서 네트워크 API 및 동적 코드 실행 패턴을 탐지.
 */
export function scanJsIsolation(sourceCode) {
  // 블록/라인 주석 제거(문자열 리터럴 안의 URL은 보존하지 않아도 안전한 검사)
  const stripped = String(sourceCode || "")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1");

  const rules = [
    { id: "no_fetch", re: /\bfetch\s*\(/ },
    { id: "no_xhr", re: /\bXMLHttpRequest\b/ },
    { id: "no_beacon", re: /\bsendBeacon\s*\(/ },
    { id: "no_websocket", re: /\bWebSocket\b/ },
    { id: "no_eventsource", re: /\bEventSource\b/ },
    { id: "no_eval", re: /\beval\s*\(/ },
    { id: "no_new_function", re: /\bnew\s+Function\s*\(/ },
    { id: "no_import_scripts", re: /\bimportScripts\s*\(/ },
  ];

  const violations = [];
  for (const r of rules) {
    if (r.re.test(stripped)) {
      violations.push(r.id);
    }
  }
  return { ok: violations.length === 0, violations };
}

export function scanHtmlIsolation(html) {
  const violations = [];
  const src = String(html || "");

  // 인라인 이벤트 핸들러 (onclick=, onload= 등)
  if (/\s+on[a-z]+\s*=/i.test(src)) {
    violations.push("inline_event_handler");
  }

  // <script> 태그 검사: type="application/ld+json" 또는 외부 없는 src='self'만 허용
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  for (const m of src.matchAll(scriptRe)) {
    const attrs = m[1] || "";
    const body = (m[2] || "").trim();
    const isJsonLd = /type\s*=\s*["']application\/ld\+json["']/i.test(attrs);
    const srcMatch = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
    if (isJsonLd) {
      try {
        JSON.parse(body);
      } catch {
        violations.push("invalid_jsonld");
      }
      continue;
    }
    if (srcMatch) {
      if (/^(?:https?:|\/\/)/i.test(srcMatch[1])) {
        violations.push(`external_script:${srcMatch[1]}`);
      }
    } else if (body.length > 0) {
      violations.push("inline_script_block");
    }
  }

  // 외부 스타일시트 차단
  const linkRe = /<link\b[^>]*rel\s*=\s*["']stylesheet["'][^>]*href\s*=\s*["']([^"']+)["'][^>]*>/gi;
  for (const m of src.matchAll(linkRe)) {
    if (/^(?:https?:|\/\/)/i.test(m[1])) {
      violations.push(`external_stylesheet:${m[1]}`);
    }
  }

  return { ok: violations.length === 0, violations };
}

/* ========================================================================== */
/* 2. 양성/음성 결함주입 단위 테스트 (오프라인 상시 실행)                      */
/* ========================================================================== */

const VALID_HEADERS = {
  "content-security-policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "permissions-policy": "geolocation=(), camera=(), microphone=(), payment=(), usb=()",
};

describe("CSP·보안 헤더 검증기 — 양성/음성 결함주입", () => {
  it("양성: 기준본 f8eb07a 헤더 세트 PASS", () => {
    const res = evaluateSecurityHeaders(VALID_HEADERS);
    assert.equal(res.ok, true, res.errors.join("; "));
  });

  it("음성: connect-src 완화/누락 탐지", () => {
    const weakened = {
      ...VALID_HEADERS,
      "content-security-policy": VALID_HEADERS["content-security-policy"].replace(
        "connect-src 'none'",
        "connect-src 'self'"
      ),
    };
    const r = evaluateSecurityHeaders(weakened);
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes("connect-src")));
  });

  it("음성: wildcard / unsafe-inline / unsafe-eval / 외부 오리진 탐지", () => {
    for (const bad of [
      "default-src *; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
      "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self'; img-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
      "default-src 'none'; script-src 'self' 'unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
      "default-src 'none'; script-src 'self' https://cdn.example; style-src 'self'; img-src 'self'; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
    ]) {
      assert.equal(evaluateCsp(bad, { isHttpHeader: true }).ok, false);
    }
  });

  it("음성: X-Content-Type-Options / X-Frame-Options / Referrer-Policy / Permissions-Policy 약화 탐지", () => {
    assert.equal(evaluateSecurityHeaders({ ...VALID_HEADERS, "x-content-type-options": "" }).ok, false);
    assert.equal(evaluateSecurityHeaders({ ...VALID_HEADERS, "x-frame-options": "SAMEORIGIN" }).ok, false);
    assert.equal(evaluateSecurityHeaders({ ...VALID_HEADERS, "referrer-policy": "origin" }).ok, false);
    assert.equal(evaluateSecurityHeaders({ ...VALID_HEADERS, "permissions-policy": "geolocation=()" }).ok, false);
  });

  it("JS 입력 격리 스캐너 — 양성(주석 허용) 및 음성(결함주입)", () => {
    assert.equal(scanJsIsolation("// 이 파일에는 fetch() 코드가 없다.\nconst x = 1;").ok, true);
    assert.deepEqual(scanJsIsolation("fetch('/api/leak')").violations, ["no_fetch"]);
    assert.deepEqual(scanJsIsolation("navigator.sendBeacon('/x', d)").violations, ["no_beacon"]);
    assert.deepEqual(scanJsIsolation("new XMLHttpRequest()").violations, ["no_xhr"]);
    assert.deepEqual(scanJsIsolation("new WebSocket('wss://x')").violations, ["no_websocket"]);
    assert.deepEqual(scanJsIsolation("eval('1+1')").violations, ["no_eval"]);
  });

  it("HTML 입력 격리 스캐너 — JSON-LD 양성 및 인라인/외부 스크립트 음성", () => {
    const goodHtml = `
      <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'" />
      <script type="application/ld+json">{"@context":"https://schema.org","name":"SafePaste"}</script>
      <script type="module" src="app.js"></script>
    `;
    assert.equal(scanHtmlIsolation(goodHtml).ok, true);
    assert.equal(evaluateCsp(extractMetaCsp(goodHtml), { isHttpHeader: false }).ok, true);

    assert.equal(scanHtmlIsolation(`<script>alert(1)</script>`).ok, false);
    assert.equal(scanHtmlIsolation(`<script src="https://evil.example/a.js"></script>`).ok, false);
    assert.equal(scanHtmlIsolation(`<button onclick="x()">hi</button>`).ok, false);
    assert.equal(scanHtmlIsolation(`<link rel="stylesheet" href="https://evil.example/s.css" />`).ok, false);
  });
});

/* ========================================================================== */
/* 3. 로컬 기준본(TARGET_DIR) 정적 회귀 검증                                   */
/* ========================================================================== */

describe("CSP·보안 헤더 — 기준본 파일 정적 회귀", () => {
  const headersPath = path.join(TARGET_DIR, "_headers");
  const indexPath = path.join(TARGET_DIR, "index.html");

  it("_headers 파일 존재 시 보안 헤더 전수 통과", (t) => {
    if (!fs.existsSync(headersPath)) {
      t.skip(`_headers 없음 (${headersPath})`);
      return;
    }
    const headers = parseHeadersFile(fs.readFileSync(headersPath, "utf8"));
    const res = evaluateSecurityHeaders(headers);
    assert.equal(res.ok, true, res.errors.join("; "));
  });

  it("index.html 존재 시 meta CSP 및 입력 격리 통과", (t) => {
    if (!fs.existsSync(indexPath)) {
      t.skip(`index.html 없음 (${indexPath})`);
      return;
    }
    const html = fs.readFileSync(indexPath, "utf8");
    const metaCsp = extractMetaCsp(html);
    assert.ok(metaCsp, "index.html meta CSP 누락");
    const cspRes = evaluateCsp(metaCsp, { isHttpHeader: false });
    assert.equal(cspRes.ok, true, cspRes.errors.join("; "));
    const htmlRes = scanHtmlIsolation(html);
    assert.equal(htmlRes.ok, true, htmlRes.violations.join("; "));
  });

  it("런타임 JS 파일 입력 격리(무전송) 통과", (t) => {
    const jsFiles = ["app.js", "mask-engine.js", "post-verify-gate.js", "local-stats.js", "file-masker.js"];
    let checked = 0;
    for (const f of jsFiles) {
      const full = path.join(TARGET_DIR, f);
      if (!fs.existsSync(full)) continue;
      checked += 1;
      const res = scanJsIsolation(fs.readFileSync(full, "utf8"));
      assert.equal(res.ok, true, `${f} 위반: ${res.violations.join(", ")}`);
    }
    if (checked === 0) {
      t.skip(`런타임 JS 없음 (${TARGET_DIR})`);
    }
  });
});

/* ========================================================================== */
/* 4. 라이브 HTTP 응답 헤더 검증 (SAFEPASTE_LIVE_URL 지정 시에만 실행)          */
/* ========================================================================== */

describe("CSP·보안 헤더 — 라이브 응답 검증 (opt-in)", () => {
  const liveUrl = process.env.SAFEPASTE_LIVE_URL;

  it("라이브 헤더 및 index.html meta CSP 일치", async (t) => {
    if (!liveUrl) {
      t.skip("SAFEPASTE_LIVE_URL 미지정 (오프라인 모드)");
      return;
    }
    const res = await fetch(liveUrl, { method: "GET" });
    assert.equal(res.status, 200, `HTTP ${res.status}`);
    const headersObj = {};
    res.headers.forEach((v, k) => {
      headersObj[k] = v;
    });
    const hRes = evaluateSecurityHeaders(headersObj);
    assert.equal(hRes.ok, true, `라이브 헤더 위반: ${hRes.errors.join("; ")}`);

    const html = await res.text();
    const metaCsp = extractMetaCsp(html);
    assert.ok(metaCsp, "라이브 HTML meta CSP 누락");
    const mRes = evaluateCsp(metaCsp, { isHttpHeader: false });
    assert.equal(mRes.ok, true, `라이브 meta CSP 위반: ${mRes.errors.join("; ")}`);
    const htmlRes = scanHtmlIsolation(html);
    assert.equal(htmlRes.ok, true, `라이브 HTML 격리 위반: ${htmlRes.violations.join("; ")}`);
  });
});
