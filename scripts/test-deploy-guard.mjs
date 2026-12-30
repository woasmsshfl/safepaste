#!/usr/bin/env node
/**
 * SafePaste 배포 가드 테스트 (U5 · seq 2674)
 *
 * 검증 항목
 *  1) 오프라인 자기검증: `verify-deploy-guard.mjs --selftest` → exit 0
 *     (rule-pack.js가 빠진 가짜 dist는 확실히 FAIL(exit 1), 완전한 가짜 dist는 PASS(exit 0),
 *      CSP 파서, 로컬 HTTP 목 서버 라이브 대조 성공/실패)
 *  2) 실측 라이브: 실제 dist(기본: 저장소 dist/ → public/ → 루트, 또는 --live-dist)
 *     + https://safepaste-kr.pages.dev → `--live` PASS(exit 0)
 *  3) 라이브 실패 케이스: rule-pack.js를 변조한 가짜 dist로 `--live` → FAIL(exit 1)
 *
 * 사용 예
 *   node scripts/test-deploy-guard.mjs
 *   node scripts/test-deploy-guard.mjs --live-dist /workspace/v3_relay_evidence/pages_dist_v3
 *   node scripts/test-deploy-guard.mjs --base https://safepaste-kr.pages.dev
 *   node scripts/test-deploy-guard.mjs --offline      # 네트워크 테스트 생략(selftest만)
 *
 * 종료 코드: 0 ALL PASS · 1 FAIL · 2 사용법 오류
 * 의존성 없음 (node: 내장 모듈 + 전역 fetch, Node 18+).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { REQUIRED_FILES, LIVE_BASE_DEFAULT, verifyDist } from "./verify-deploy-guard.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(HERE);
const GUARD = path.join(HERE, "verify-deploy-guard.mjs");

function parseArgs(argv) {
  const opts = { liveDist: null, base: LIVE_BASE_DEFAULT, offline: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--live-dist") opts.liveDist = argv[++i];
    else if (a.startsWith("--live-dist=")) opts.liveDist = a.slice("--live-dist=".length);
    else if (a === "--base") opts.base = argv[++i];
    else if (a.startsWith("--base=")) opts.base = a.slice("--base=".length);
    else if (a === "--offline") opts.offline = true;
    else {
      console.error(`[test-deploy-guard] unknown argument: ${a}`);
      process.exit(2);
    }
  }
  return opts;
}

function runGuard(args) {
  const r = spawnSync(process.execPath, [GUARD, ...args], { encoding: "utf8", timeout: 120000 });
  return { status: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
}

function resolveLiveDist(explicit) {
  if (explicit) return path.resolve(explicit);
  if (process.env.DEPLOY_GUARD_DIST) return path.resolve(process.env.DEPLOY_GUARD_DIST);
  for (const dir of [path.join(ROOT, "dist"), path.join(ROOT, "public"), ROOT]) {
    try {
      if (fs.statSync(path.join(dir, "index.html")).isFile()) return dir;
    } catch {
      /* 다음 후보 */
    }
  }
  return null;
}

const results = [];
const record = (name, pass, detail = "") => {
  results.push({ name, pass });
  console.log(`${pass ? "PASS" : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`);
};

const opts = parseArgs(process.argv.slice(2));

/* 1) 오프라인 자기검증 ------------------------------------------------ */
{
  const r = runGuard(["--selftest"]);
  const m = /\[deploy-guard:selftest\]\s+(\d+)\/(\d+)\s+PASS\s+→\s+(PASS|FAIL)/.exec(r.stdout);
  record(
    "selftest (offline: missing rule-pack.js → exit 1, complete → exit 0, CSP, mock live)",
    r.status === 0 && !!m && m[3] === "PASS",
    r.status === 0 ? `${m ? `${m[1]}/${m[2]}` : "exit 0"}` : `exit=${r.status}`,
  );
  if (r.status !== 0) {
    console.log(r.stdout.slice(-2000));
    console.log(r.stderr.slice(-1000));
  }
}

if (!opts.offline) {
  /* 2) 실측 라이브 PASS ---------------------------------------------- */
  const liveDist = resolveLiveDist(opts.liveDist);
  if (!liveDist) {
    record("live dist 경로 결정", false, "index.html이 있는 dist/·public/·루트를 찾지 못함(--live-dist 필요)");
  } else {
    const dist = verifyDist(liveDist);
    const rulePack = dist.checks.find((c) => c.name === "rule-pack.js");
    record(
      "live dist: 필수 9개 파일 존재",
      dist.ok === true,
      `${dist.checks.filter((c) => c.ok).length}/${dist.checks.length} OK · dist=${liveDist}${
        rulePack && rulePack.ok ? ` · rule-pack.js ${rulePack.bytes}B ${rulePack.sha256.slice(0, 8)}…` : ""
      }`,
    );

    const live = runGuard(["--dist", liveDist, "--live", "--base", opts.base]);
    const summary = /\[deploy-guard:live\]\s+(\d+)\/(\d+)\s+PASS\s+→\s+(PASS|FAIL)/.exec(live.stdout);
    record(
      `live PASS: ${liveDist} ↔ ${opts.base} (HTTP 200 + SHA256 + CSP connect-src 'none' + CT)`,
      live.status === 0 && !!summary && summary[3] === "PASS",
      live.status === 0 ? `${summary[1]}/${summary[2]}` : `exit=${live.status}`,
    );
    if (live.status !== 0) console.log(live.stdout.slice(-3000));

    /* 3) 라이브 실패 케이스: rule-pack.js 변조 → exit 1 --------------- */
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sp-deploy-guard-tamper-"));
    try {
      for (const name of REQUIRED_FILES) {
        fs.copyFileSync(path.join(liveDist, name), path.join(tmp, name));
      }
      fs.appendFileSync(path.join(tmp, "rule-pack.js"), "\n/* tampered-by-test */\n");
      const tampered = runGuard(["--dist", tmp, "--live", "--base", opts.base]);
      const failedRulePack = /FAIL rule-pack\.js/.test(tampered.stdout) && /SHA256=MISMATCH/.test(tampered.stdout);
      record(
        "live FAIL case: rule-pack.js 변조 dist → exit 1 + SHA256=MISMATCH",
        tampered.status === 1 && failedRulePack,
        `exit=${tampered.status}`,
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }

    /* 4) 라이브 FAIL 케이스: rule-pack.js 누락 dist → exit 1 (dist 가드) */
    const tmpMissing = fs.mkdtempSync(path.join(os.tmpdir(), "sp-deploy-guard-missing-"));
    try {
      for (const name of REQUIRED_FILES) {
        if (name === "rule-pack.js") continue;
        fs.copyFileSync(path.join(liveDist, name), path.join(tmpMissing, name));
      }
      const missing = runGuard(["--dist", tmpMissing, "--live", "--base", opts.base]);
      record(
        "live FAIL case: rule-pack.js 없는 dist → exit 1 (배포 전 가드에서 차단)",
        missing.status === 1 && /dist 가드 실패:.*rule-pack\.js\(MISSING\)/.test(missing.stdout),
        `exit=${missing.status}`,
      );
    } finally {
      fs.rmSync(tmpMissing, { recursive: true, force: true });
    }
  }
}

const failed = results.filter((r) => !r.pass);
console.log(`[test-deploy-guard] ${failed.length ? "FAILED" : "ALL PASSED"}: ${results.length - failed.length}/${results.length}`);
process.exit(failed.length ? 1 : 0);
