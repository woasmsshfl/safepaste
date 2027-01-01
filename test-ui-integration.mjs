/**
 * SafePaste Q3 UI 연동 정적 검사 및 계약 테스트 (패치본 f8eb07a 기준)
 * 실행: node --test test-ui-integration.mjs
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { maskLocalFile } from "./file-masker.js";
import { scanHtmlIsolation, scanJsIsolation, extractMetaCsp, evaluateCsp } from "./test-csp-headers.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const indexHtml = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
const appJs = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
const workflowYml = fs.readFileSync(path.join(__dirname, ".github/workflows/deploy-pages.yml"), "utf8");

describe("SafePaste Q3 UI 연동 정적 검사", () => {
  it("index.html: 파일 입력·수식 중화 opt-in·안내·상태 요소 존재 및 격리 유지", () => {
    assert.match(indexHtml, /<input[^>]+type="file"[^>]+id="file-input"/);
    assert.match(indexHtml, /accept="\.txt,\.csv,\.log/);
    assert.match(indexHtml, /<input[^>]+type="checkbox"[^>]+id="file-neutralize-formulas"/);
    // 기본 체크(checked)가 아닌 opt-in 확인
    const cbTag = indexHtml.match(/<input[^>]+id="file-neutralize-formulas"[^>]*>/);
    assert.ok(cbTag && !/\bchecked\b/i.test(cbTag[0]), "수식 중화 체크박스는 기본 미선택(opt-in)이어야 함");
    assert.match(indexHtml, /id="file-status"[^>]*aria-live="polite"/);
    assert.match(indexHtml, /EUC-KR\/CP949/);
    assert.match(indexHtml, /U\+FFFD/);
    assert.match(indexHtml, /downloadAllowed=true/);

    const metaCsp = extractMetaCsp(indexHtml);
    assert.ok(metaCsp, "meta CSP 누락");
    assert.equal(evaluateCsp(metaCsp, { isHttpHeader: false }).ok, true);
    assert.equal(scanHtmlIsolation(indexHtml).ok, true);
  });

  it("app.js: maskLocalFile 연동·downloadAllowed 강제·EUC-KR 경고·수식 중화 opt-in 및 무전송 유지", () => {
    assert.match(appJs, /import\s+\{\s*maskLocalFile,\s*triggerLocalDownload\s*\}\s+from\s+"\.\/file-masker\.js";/);
    assert.match(appJs, /maskLocalFile\(/);
    assert.match(appJs, /triggerLocalDownload\(lastFileResult\)/);
    assert.match(appJs, /lastFileResult\.downloadAllowed\s*===\s*true/);
    assert.match(appJs, /lastFileResult\.downloadAllowed\s*!==\s*true/);
    assert.match(appJs, /hasReplacementChar/);
    assert.match(appJs, /EUC-KR\/CP949/);
    assert.match(appJs, /neutralizeFormulas:\s*Boolean\(els\.fileNeutralizeFormulas/);
    assert.match(appJs, /els\.fileInput\.addEventListener\("change",\s*handleFileSelect\)/);
    assert.match(appJs, /els\.fileNeutralizeFormulas\.addEventListener\("change"/);
    // unmask 시 파일 결과 상태를 해제해 원복 후 다운로드 우회 차단
    const unmaskBlock = appJs.slice(appJs.indexOf("function unmaskOutput()"), appJs.indexOf("function resetAll()"));
    assert.match(unmaskBlock, /lastFileResult\s*=\s*null;/);
    // 파일 모드에서 verifyOverrideWrap 숨김 유지
    assert.match(appJs, /els\.verifyOverrideWrap\.hidden\s*=\s*Boolean\(lastFileResult\)/);

    const iso = scanJsIsolation(appJs);
    assert.equal(iso.ok, true, `app.js 격리 위반: ${iso.violations.join(", ")}`);
  });

  it("deploy-pages.yml: dist 조립 단계에 file-masker.js 및 핵심 모듈 포함", () => {
    const distIdx = workflowYml.indexOf("Assemble dist");
    assert.ok(distIdx >= 0, "Assemble dist 단계 누락");
    const section = workflowYml.slice(distIdx, distIdx + 400);
    for (const file of [
      "index.html",
      "app.js",
      "mask-engine.js",
      "post-verify-gate.js",
      "file-masker.js",
      "local-stats.js",
      "rule-pack.js",
      "_headers",
    ]) {
      assert.ok(section.includes(file), `dist 복사 목록에 ${file} 누락`);
    }
  });
});

describe("SafePaste Q3 app.js 호출 계약 통합 검증", () => {
  it("EUC-KR 대체문자(U+FFFD) 감지 및 수식 중화 opt-in 동작", () => {
    const csv = "name,formula\n홍길동,=1+1\n깨짐\uFFFD,ok\n";
    const resOff = maskLocalFile({
      filename: "sample.csv",
      mimeType: "text/csv",
      sizeBytes: Buffer.byteLength(csv, "utf8"),
      content: csv,
      neutralizeFormulas: false,
      checkIpAsWarn: true,
    });
    assert.equal(resOff.ok, true);
    assert.equal(resOff.downloadAllowed, true);
    assert.equal(resOff.stats.hasReplacementChar, true);
    assert.match(resOff.output, /,=1\+1/);

    const resOn = maskLocalFile({
      filename: "sample.csv",
      mimeType: "text/csv",
      sizeBytes: Buffer.byteLength(csv, "utf8"),
      content: csv,
      neutralizeFormulas: true,
      checkIpAsWarn: true,
    });
    assert.equal(resOn.ok, true);
    assert.equal(resOn.downloadAllowed, true);
    assert.match(resOn.output, /,'=1\+1/);
  });

  it("사후 검증 실패 시 downloadAllowed=false (fail-closed)", () => {
    const res = maskLocalFile({
      filename: "err.txt",
      mimeType: "text/plain",
      sizeBytes: 12,
      content: "normal text!",
      faultInject: "throw",
      checkIpAsWarn: true,
    });
    assert.equal(res.ok, true);
    assert.equal(res.downloadAllowed, false);
    assert.equal(res.verify.verdict, "BLOCK");
  });
});
