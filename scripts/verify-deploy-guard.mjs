#!/usr/bin/env node
/**
 * SafePaste 배포 가드 (U5 · seq 2674)
 *
 * 목적: SafePaste Cloudflare Pages 배포에서 필수 산출물(특히 rule-pack.js)이 빠진 dist가
 *       그대로 배포되어 라이브가 깨지는 사고를 배포 전·후 양쪽에서 막는다.
 *
 * 모드
 *   1) dist 가드 (기본 또는 `--dist <dir>`)
 *      - 필수 9개 파일 존재·비어있지 않음 assert. 하나라도 누락/0바이트면 exit 1.
 *        index.html, app.js, mask-engine.js, local-stats.js, rule-pack.js,
 *        styles.css, favicon.svg, robots.txt, sitemap.xml
 *   2) 라이브 가드 (`--live`, 보통 `--base https://safepaste-kr.pages.dev --dist dist`)
 *      - 라이브 각 필수 파일에 대해:
 *          · HTTP 200 (리다이렉트 미추적. Cloudflare Pages는 /index.html → / 로 308 하므로 index.html은 / 로 대조)
 *          · SHA256(원본 바이트) + 바이트 수가 로컬 dist와 일치
 *          · 응답 Content-Security-Policy 에 `connect-src 'none'` 포함
 *          · Content-Type 이 기대값과 일치
 *      - 불일치 시 exit 1.
 *   3) `--selftest`
 *      - 오프라인 자기검증: rule-pack.js 누락 가짜 dist → 확실히 FAIL(exit 1),
 *        완전한 가짜 dist → PASS(exit 0), CSP 파서, 로컬 HTTP 목 서버로 라이브 대조 성공/실패 케이스.
 *
 * 사용 예
 *   node scripts/verify-deploy-guard.mjs --dist dist
 *   node scripts/verify-deploy-guard.mjs --live --base https://safepaste-kr.pages.dev --dist dist
 *   node scripts/verify-deploy-guard.mjs --selftest
 *   node scripts/test-deploy-guard.mjs --live-dist /workspace/v3_relay_evidence/pages_dist_v3
 *
 * 의존성 없음 (node: 내장 모듈 + 전역 fetch, Node 18+).
 * 종료 코드: 0 PASS · 1 FAIL · 2 사용법 오류
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const HERE = path.dirname(fileURLToPath(import.meta.url));
/** 저장소 루트(미러: experiments/biz-a, safepaste 저장소: repo root) */
export const ROOT = path.dirname(HERE);

export const REQUIRED_FILES = Object.freeze([
  "index.html",
  "app.js",
  "mask-engine.js",
  "local-stats.js",
  "rule-pack.js",
  "styles.css",
  "favicon.svg",
  "robots.txt",
  "sitemap.xml",
]);

export const LIVE_BASE_DEFAULT = "https://safepaste-kr.pages.dev";

/** Cloudflare Pages는 /index.html 요청을 / 로 308 리다이렉트 → 라이브 대조 경로는 /. */
export const LIVE_PATH = Object.freeze({ "index.html": "/" });

export const EXPECTED_CONTENT_TYPE = Object.freeze({
  "index.html": "text/html",
  "app.js": "javascript",
  "mask-engine.js": "javascript",
  "local-stats.js": "javascript",
  "rule-pack.js": "javascript",
  "styles.css": "text/css",
  "favicon.svg": "image/svg+xml",
  "robots.txt": "text/plain",
  "sitemap.xml": "xml",
});

export const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

/**
 * CSP 헤더 값에 `connect-src 'none'` 디렉티브가 정확히 있는지 검사.
 * @param {string|null|undefined} headerValue
 * @returns {boolean}
 */
export function cspHasConnectSrcNone(headerValue) {
  if (!headerValue || typeof headerValue !== "string") return false;
  const directives = headerValue
    .split(";")
    .map((s) => s.trim())
    .filter(Boolean);
  const found = directives.find((d) => d.split(/\s+/)[0].toLowerCase() === "connect-src");
  if (!found) return false;
  const tokens = found
    .split(/\s+/)
    .slice(1)
    .map((t) => t.toLowerCase());
  return tokens.length === 1 && tokens[0] === "'none'";
}

/**
 * 검사할 dist 디렉터리 결정. 명시 값이 없으면 루트 기준으로
 * dist/index.html → public/index.html → 루트/index.html 순으로 찾는다.
 */
export function resolveDistDir(explicit, root = ROOT) {
  if (explicit) return path.resolve(explicit);
  const candidates = [path.join(root, "dist"), path.join(root, "public"), root];
  for (const dir of candidates) {
    try {
      if (fs.statSync(path.join(dir, "index.html")).isFile()) return dir;
    } catch {
      /* 다음 후보 */
    }
  }
  return path.join(root, "dist");
}

/**
 * dist 산출물 가드: 필수 파일 존재 + 비어있지 않음.
 * @param {string} distDir
 */
export function verifyDist(distDir) {
  const checks = [];
  for (const name of REQUIRED_FILES) {
    const filePath = path.join(distDir, name);
    let stat = null;
    try {
      stat = fs.statSync(filePath);
    } catch {
      stat = null;
    }
    if (!stat || !stat.isFile()) {
      checks.push({ name, ok: false, status: "MISSING", path: filePath });
      continue;
    }
    const buf = fs.readFileSync(filePath);
    if (buf.length === 0) {
      checks.push({ name, ok: false, status: "EMPTY", path: filePath, bytes: 0 });
      continue;
    }
    checks.push({ name, ok: true, status: "OK", path: filePath, bytes: buf.length, sha256: sha256(buf) });
  }
  const missing = checks.filter((c) => !c.ok).map((c) => `${c.name}(${c.status})`);
  return { ok: missing.length === 0, distDir, required: [...REQUIRED_FILES], checks, missing };
}

/**
 * 라이브 가드: 로컬 dist와 라이브 파일을 1:1 대조(HTTP 200 · SHA256 · CSP · Content-Type).
 * @param {string} distDir
 * @param {string} baseUrl
 * @param {{ fetchImpl?: typeof fetch }} [opts]
 */
export async function verifyLive(distDir, baseUrl = LIVE_BASE_DEFAULT, opts = {}) {
  const fetchImpl = opts.fetchImpl || fetch;
  const dist = verifyDist(distDir);
  if (!dist.ok) {
    return {
      ok: false,
      distOk: false,
      distDir,
      baseUrl,
      error: `dist 가드 실패: ${dist.missing.join(", ")}`,
      checks: [],
      failed: [],
      dist,
    };
  }
  const base = String(baseUrl).replace(/\/+$/, "");
  const checks = [];

  for (const name of REQUIRED_FILES) {
    const local = dist.checks.find((c) => c.name === name);
    const livePath = LIVE_PATH[name] ?? `/${name}`;
    const url = base + livePath;
    const entry = {
      name,
      livePath,
      url,
      ok: false,
      local: { bytes: local.bytes, sha256: local.sha256 },
      http: null,
      remote: null,
      csp: null,
      checks: { statusOk: false, hashOk: false, cspOk: false, contentTypeOk: false },
    };
    try {
      const res = await fetchImpl(url, {
        redirect: "manual",
        headers: {
          "cache-control": "no-cache",
          "user-agent": "SafePasteDeployGuard/1.0 (deploy-guard)",
        },
        signal: AbortSignal.timeout(20000),
      });
      const buf = Buffer.from(await res.arrayBuffer());
      const sha = sha256(buf);
      const ctHeader = res.headers.get("content-type") || "";
      const cspHeader = res.headers.get("content-security-policy") || null;
      const statusOk = res.status === 200;
      const hashOk = sha === local.sha256 && buf.length === local.bytes;
      const cspOk = cspHasConnectSrcNone(cspHeader);
      const contentTypeOk = ctHeader.toLowerCase().includes(EXPECTED_CONTENT_TYPE[name]);
      entry.http = res.status;
      entry.remote = { bytes: buf.length, sha256: sha, contentType: ctHeader || null };
      entry.csp = cspHeader;
      entry.checks = { statusOk, hashOk, cspOk, contentTypeOk };
      entry.ok = statusOk && hashOk && cspOk && contentTypeOk;
    } catch (err) {
      entry.error = err && err.message ? err.message : String(err);
    }
    checks.push(entry);
  }

  const failed = checks.filter((c) => !c.ok).map((c) => c.name);
  return { ok: failed.length === 0, distOk: true, distDir, baseUrl: base, checks, failed };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function verifyLiveWithRetries(distDir, baseUrl, retries, retryDelayMs) {
  const attempts = Math.max(1, Number(retries) || 1);
  let result = null;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    result = await verifyLive(distDir, baseUrl);
    result.attempts = attempt;
    if (result.ok) break;
    if (result.distOk === false) break;
    if (attempt < attempts) await sleep(Math.max(0, Number(retryDelayMs) || 0));
  }
  return result;
}

function printDistResult(result) {
  console.log(`[deploy-guard:dist] ${result.distDir}`);
  for (const c of result.checks) {
    if (c.ok) {
      console.log(`  OK       ${c.name.padEnd(16)} ${String(c.bytes).padStart(7)}B  ${c.sha256.slice(0, 16)}…`);
    } else {
      console.log(`  ${c.status.padEnd(8)} ${c.name}`);
    }
  }
  const okCount = result.checks.filter((c) => c.ok).length;
  console.log(
    `[deploy-guard:dist] ${okCount}/${result.checks.length} OK → ${result.ok ? "PASS" : "FAIL"}${
      result.ok ? "" : ` (missing: ${result.missing.join(", ")})`
    }`,
  );
}

function printLiveResult(result) {
  console.log(`[deploy-guard:live] base=${result.baseUrl} dist=${result.distDir}`);
  if (result.distOk === false) {
    console.log(`  ${result.error}`);
    console.log("[deploy-guard:live] FAIL");
    return;
  }
  for (const c of result.checks) {
    const status = c.error
      ? `ERROR ${c.error}`
      : `${c.checks.statusOk ? "HTTP " + c.http : "HTTP " + c.http + "!"} ${
          c.checks.hashOk ? "SHA256=OK" : "SHA256=MISMATCH"
        } ${c.checks.cspOk ? "CSP=connect-src 'none'" : "CSP=FAIL"} ${
          c.checks.contentTypeOk ? "CT=OK" : "CT=FAIL"
        }`;
    console.log(`  ${c.ok ? "PASS" : "FAIL"} ${c.name.padEnd(16)} ${status}`);
    if (!c.ok && c.remote) {
      console.log(
        `       local ${c.local.bytes}B ${c.local.sha256} | live ${c.remote.bytes}B ${c.remote.sha256} | ct=${
          c.remote.contentType || "-"
        }`,
      );
    }
  }
  const okCount = result.checks.filter((c) => c.ok).length;
  console.log(
    `[deploy-guard:live] ${okCount}/${result.checks.length} PASS → ${result.ok ? "PASS" : "FAIL"}${
      result.ok ? "" : ` (failed: ${result.failed.join(", ")})`
    }${result.attempts > 1 ? ` [attempts=${result.attempts}]` : ""}`,
  );
}

function printUsage() {
  console.log(`Usage:
  verify-deploy-guard.mjs [--dist <dir>] [--json]
  verify-deploy-guard.mjs --live [--base <url>] [--dist <dir>] [--retries N] [--retry-delay-ms MS] [--json]
  verify-deploy-guard.mjs --selftest [--json]

설명:
  --dist <dir>   검사할 dist 디렉터리(미지정 시 루트의 dist/ → public/ → 루트 순 자동 선택)
  --live         라이브(기본 ${LIVE_BASE_DEFAULT})와 해시·CSP 대조
  --base <url>   라이브 base URL
  --retries N    라이브 대조 재시도 횟수(기본 1)
  --retry-delay-ms MS  재시도 간격(기본 5000)
  --selftest     오프라인 자기검증
  --json         결과를 JSON 한 덩어리로 출력
종료 코드: 0 PASS · 1 FAIL · 2 사용법 오류`);
}

function parseArgs(argv) {
  const opts = {
    dist: null,
    live: false,
    base: LIVE_BASE_DEFAULT,
    selftest: false,
    json: false,
    retries: 1,
    retryDelayMs: 5000,
    help: false,
  };
  const num = (v) => {
    const n = Number(v);
    if (!Number.isFinite(n) || n < 0) throw new Error(`invalid number: ${v}`);
    return n;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dist") opts.dist = argv[++i];
    else if (a.startsWith("--dist=")) opts.dist = a.slice("--dist=".length);
    else if (a === "--live") opts.live = true;
    else if (a === "--base") opts.base = argv[++i];
    else if (a.startsWith("--base=")) opts.base = a.slice("--base=".length);
    else if (a === "--retries") opts.retries = num(argv[++i]);
    else if (a.startsWith("--retries=")) opts.retries = num(a.slice("--retries=".length));
    else if (a === "--retry-delay-ms") opts.retryDelayMs = num(argv[++i]);
    else if (a.startsWith("--retry-delay-ms=")) opts.retryDelayMs = num(a.slice("--retry-delay-ms=".length));
    else if (a === "--selftest" || a === "--self-test") opts.selftest = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--help" || a === "-h") opts.help = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  if (opts.dist === undefined || opts.base === undefined) throw new Error("missing value for --dist/--base");
  return opts;
}

/* ------------------------------------------------------------------ */
/* --selftest (오프라인)                                                */
/* ------------------------------------------------------------------ */

function writeFixture(dir, { skip = [], empty = [], tamper = {}, contentOverride = {} } = {}) {
  fs.mkdirSync(dir, { recursive: true });
  for (const name of REQUIRED_FILES) {
    if (skip.includes(name)) continue;
    let content = contentOverride[name] ?? `/* fixture ${name} */\n`;
    if (empty.includes(name)) content = "";
    if (tamper[name]) content += tamper[name];
    fs.writeFileSync(path.join(dir, name), content);
  }
}

function runCli(args) {
  const r = spawnSync(process.execPath, [fileURLToPath(import.meta.url), ...args], {
    encoding: "utf8",
    timeout: 60000,
  });
  return { status: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
}

function startMockServer(distDir, { csp = true, spaFallback = false } = {}) {
  const CSP =
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
  const CT = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "application/javascript",
    "mask-engine.js": "application/javascript",
    "local-stats.js": "application/javascript",
    "rule-pack.js": "application/javascript",
    "styles.css": "text/css; charset=utf-8",
    "favicon.svg": "image/svg+xml",
    "robots.txt": "text/plain; charset=utf-8",
    "sitemap.xml": "application/xml",
  };
  const server = http.createServer((req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    const headers = { "access-control-allow-origin": "*", "cache-control": "public, max-age=0, must-revalidate" };
    if (csp) headers["content-security-policy"] = CSP;

    if (urlPath === "/index.html") {
      headers.location = "/";
      res.writeHead(308, headers);
      res.end();
      return;
    }
    const name = urlPath === "/" ? "index.html" : urlPath.replace(/^\//, "");
    const file = path.join(distDir, name);
    if (!REQUIRED_FILES.includes(name)) {
      res.writeHead(404, headers);
      res.end("not found");
      return;
    }
    if (!fs.existsSync(file)) {
      if (spaFallback) {
        headers["content-type"] = CT["index.html"];
        res.writeHead(200, headers);
        res.end(fs.readFileSync(path.join(distDir, "index.html")));
      } else {
        res.writeHead(404, headers);
        res.end("not found");
      }
      return;
    }
    headers["content-type"] = CT[name];
    res.writeHead(200, headers);
    res.end(fs.readFileSync(file));
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, base: `http://127.0.0.1:${port}` });
    });
  });
}

export async function runSelftest() {
  const results = [];
  const record = (name, pass, detail = "") => {
    results.push({ name, pass, detail });
    console.log(`  ${pass ? "PASS" : "FAIL"} selftest: ${name}${detail ? ` — ${detail}` : ""}`);
  };
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "sp-deploy-guard-"));

  try {
    /* 1) dist 가드: CLI 종료코드 실측 */
    const okDir = path.join(tmpRoot, "ok");
    writeFixture(okDir);
    let r = runCli(["--dist", okDir]);
    record("complete fake dist → exit 0", r.status === 0, `exit=${r.status}`);

    const noRuleDir = path.join(tmpRoot, "no-rule-pack");
    writeFixture(noRuleDir, { skip: ["rule-pack.js"] });
    r = runCli(["--dist", noRuleDir]);
    record(
      "fake dist missing rule-pack.js → exit 1",
      r.status === 1 && /MISSING\s+rule-pack\.js/.test(r.stdout) && /FAIL/.test(r.stdout),
      `exit=${r.status}`,
    );

    const emptyRuleDir = path.join(tmpRoot, "empty-rule-pack");
    writeFixture(emptyRuleDir, { empty: ["rule-pack.js"] });
    r = runCli(["--dist", emptyRuleDir]);
    record(
      "fake dist empty(0B) rule-pack.js → exit 1",
      r.status === 1 && /EMPTY\s+rule-pack\.js/.test(r.stdout),
      `exit=${r.status}`,
    );

    const noSitemapDir = path.join(tmpRoot, "no-sitemap");
    writeFixture(noSitemapDir, { skip: ["sitemap.xml"] });
    r = runCli(["--dist", noSitemapDir]);
    record(
      "fake dist missing sitemap.xml → exit 1",
      r.status === 1 && /MISSING\s+sitemap\.xml/.test(r.stdout),
      `exit=${r.status}`,
    );

    /* 2) CSP 파서 */
    record(
      "cspHasConnectSrcNone: connect-src 'none' → true",
      cspHasConnectSrcNone("default-src 'none'; script-src 'self'; connect-src 'none'; frame-ancestors 'none'") === true,
    );
    record("cspHasConnectSrcNone: connect-src 없음 → false", cspHasConnectSrcNone("default-src 'none'; script-src 'self'") === false);
    record("cspHasConnectSrcNone: connect-src 'self' → false", cspHasConnectSrcNone("default-src 'none'; connect-src 'self'") === false);
    record(
      "cspHasConnectSrcNone: connect-src 'none' 'self' → false",
      cspHasConnectSrcNone("connect-src 'none' 'self'") === false,
    );
    record("cspHasConnectSrcNone: null → false", cspHasConnectSrcNone(null) === false);

    /* 3) 라이브 대조: 로컬 HTTP 목 서버 */
    const { server, base } = await startMockServer(okDir);
    try {
      let live = await verifyLive(okDir, base);
      record("mock live: good dist + good server → PASS", live.ok === true, `failed=${live.failed.join(",")}`);

      const tamperedDir = path.join(tmpRoot, "tampered");
      writeFixture(tamperedDir, { tamper: { "rule-pack.js": "\n/* tampered */\n" } });
      live = await verifyLive(tamperedDir, base);
      record(
        "mock live: tampered rule-pack.js → FAIL(hash)",
        live.ok === false && live.failed.includes("rule-pack.js") && live.checks.find((c) => c.name === "rule-pack.js").checks.hashOk === false,
        `failed=${live.failed.join(",")}`,
      );

      // 로컬 dist(okDir)는 완전하지만, 라이브 서버에 rule-pack.js가 없어 SPA fallback(200 HTML)을 주는 상황
      const spaServedDir = path.join(tmpRoot, "spa-served");
      writeFixture(spaServedDir, { skip: ["rule-pack.js"] });
      const spa = await startMockServer(spaServedDir, { spaFallback: true });
      try {
        live = await verifyLive(okDir, spa.base);
        const rp = live.checks.find((c) => c.name === "rule-pack.js");
        record(
          "mock live: missing rule-pack.js + SPA fallback(200 HTML) → FAIL",
          live.ok === false &&
            live.failed.includes("rule-pack.js") &&
            rp && rp.http === 200 && rp.checks.statusOk === true && rp.checks.hashOk === false && rp.checks.contentTypeOk === false,
          `failed=${live.failed.join(",")}`,
        );
      } finally {
        spa.server.close();
      }
    } finally {
      server.close();
    }

    const noCsp = await startMockServer(okDir, { csp: false });
    try {
      const live = await verifyLive(okDir, noCsp.base);
      record(
        "mock live: CSP 헤더 없음 → FAIL(csp)",
        live.ok === false && live.checks.every((c) => c.checks.cspOk === false),
        `failed=${live.failed.join(",")}`,
      );
    } finally {
      noCsp.server.close();
    }

    /* 4) --live 인데 dist 가드 실패 → 즉시 exit 1 */
    r = runCli(["--live", "--base", "http://127.0.0.1:1", "--dist", noRuleDir]);
    record(
      "--live with missing rule-pack.js dist → exit 1 (no network needed)",
      r.status === 1 && /dist 가드 실패|FAIL/.test(r.stdout + r.stderr),
      `exit=${r.status}`,
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  const failed = results.filter((x) => !x.pass);
  console.log(`[deploy-guard:selftest] ${results.length - failed.length}/${results.length} PASS → ${failed.length ? "FAIL" : "PASS"}`);
  return { ok: failed.length === 0, total: results.length, failed: failed.map((f) => f.name), results };
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`[deploy-guard] ${err.message}`);
    printUsage();
    process.exit(2);
  }
  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  if (opts.selftest) {
    const r = await runSelftest();
    if (opts.json) console.log(JSON.stringify(r, null, 2));
    process.exit(r.ok ? 0 : 1);
  }

  const distDir = resolveDistDir(opts.dist);

  if (!opts.live) {
    const result = verifyDist(distDir);
    if (opts.json) console.log(JSON.stringify(result, null, 2));
    else printDistResult(result);
    process.exit(result.ok ? 0 : 1);
  }

  const result = await verifyLiveWithRetries(distDir, opts.base, opts.retries, opts.retryDelayMs);
  if (opts.json) console.log(JSON.stringify(result, null, 2));
  else printLiveResult(result);
  process.exit(result.ok ? 0 : 1);
}
