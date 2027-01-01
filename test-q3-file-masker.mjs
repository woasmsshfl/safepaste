/**
 * SafePaste Q3 파일 마스킹 후보 단위·회귀 테스트 (기준본 f8eb07a)
 *
 * 실행:
 *   node --test test-q3-file-masker.mjs
 *
 * 원칙:
 * - 외부 패키지 0 · 외부 네트워크 0 · 동적 합성 Zero-PII 데이터 100%.
 * - 실제 f8eb07a mask-engine.js 및 post-verify-gate.js를 import해 통합 검증.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  FILE_MASKER_VERSION,
  validateLocalFile,
  parseCsvRfc4180,
  serializeCsvRfc4180,
  buildMaskedFilename,
  maskLocalFile,
} from "./file-masker.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/* 동적 합성 픽스처 (정적 시크릿 스캐너 오탐 방지) */
function makeSynthRrn() {
  return ["900101", "1234567"].join("-");
}
function makeSynthPhone(mid = "4321", last = "8765") {
  return `010-${mid}-${last}`;
}
function makeSynthEmail(user = "kim.dev", host = "example.test") {
  return `${user}@${host}`;
}
function makeSynthBizNo() {
  return ["123", "45", "67890"].join("-");
}
function makeSynthCardLuhn() {
  return ["4111", "1111", "1111", "1111"].join("-");
}
function makeSynthAwsKey() {
  return ["AKIA", "EXAMPLE", "123456789"].join("");
}

describe("Q3 file-masker — 버전 및 무전송 정적 검증", () => {
  it("모듈 버전과 네트워크 API 0건 확인", () => {
    assert.ok(FILE_MASKER_VERSION.startsWith("0.1.0"));
    const src = fs.readFileSync(path.join(__dirname, "file-masker.js"), "utf8");
    const forbidden = [
      /\bfetch\s*\(/,
      /\bXMLHttpRequest\b/,
      /\bsendBeacon\b/,
      /\bWebSocket\b/,
      /\bEventSource\b/,
      /\beval\s*\(/,
      /\bnew\s+Function\b/,
    ];
    for (const re of forbidden) {
      assert.equal(re.test(src), false, `금지 API 발견: ${re}`);
    }
  });
});

describe("Q3 file-masker — 파일 사전 검증 (양성/음성)", () => {
  it("양성: .txt / .csv / .log 허용", () => {
    assert.equal(validateLocalFile({ filename: "error.log", mimeType: "text/plain", content: "hello" }).allowed, true);
    assert.equal(validateLocalFile({ filename: "users.csv", mimeType: "text/csv; charset=utf-8", content: "a,b\n1,2" }).allowed, true);
    assert.equal(validateLocalFile({ filename: "memo.TXT", mimeType: "", content: "테스트" }).allowed, true);
    assert.equal(
      validateLocalFile({ filename: "excel.csv", mimeType: "application/vnd.ms-excel", content: "a,b\n1,2" }).allowed,
      true
    );
  });

  it("음성: 비허용 확장자 차단", () => {
    for (const name of ["doc.pdf", "sheet.xlsx", "page.html", "run.js", "bin.exe", "noext"]) {
      const r = validateLocalFile({ filename: name, mimeType: "text/plain", content: "ok" });
      assert.equal(r.allowed, false, `${name}은 차단되어야 함`);
      assert.equal(r.reasonCode, "DISALLOWED_EXTENSION");
    }
  });

  it("음성: 비허용 MIME 및 확장자 불일치 차단", () => {
    assert.equal(validateLocalFile({ filename: "x.txt", mimeType: "text/html", content: "hi" }).reasonCode, "DISALLOWED_MIME");
    assert.equal(
      validateLocalFile({ filename: "x.txt", mimeType: "application/vnd.ms-excel", content: "hi" }).reasonCode,
      "MIME_EXTENSION_MISMATCH"
    );
  });

  it("음성: 바이너리 NUL 바이트 · 빈 파일 · 크기 초과 차단", () => {
    assert.equal(validateLocalFile({ filename: "bad.txt", content: "abc\u0000def" }).reasonCode, "BINARY_CONTENT_DETECTED");
    assert.equal(validateLocalFile({ filename: "empty.txt", content: "" }).reasonCode, "EMPTY_FILE");
    assert.equal(
      validateLocalFile({ filename: "big.txt", content: "a".repeat(20), maxBytes: 10 }).reasonCode,
      "FILE_TOO_LARGE"
    );
  });

  it("UTF-8 대체문자(U+FFFD) 감지 시 경고 플래그 설정", () => {
    const r = validateLocalFile({ filename: "euckr.txt", content: "깨진문자\uFFFD" });
    assert.equal(r.allowed, true);
    assert.equal(r.hasReplacementChar, true);
  });
});

describe("Q3 file-masker — RFC 4180 CSV 파싱·직렬화", () => {
  it("양성: BOM·CRLF·따옴표 콤마·이스케이프 따옴표·멀티라인 필드 보존", () => {
    const raw = `\uFEFFname,memo,email\r\n"Kim, Dev","line1\r\n""quoted""",${makeSynthEmail()}\r\n`;
    const parsed = parseCsvRfc4180(raw);
    assert.equal(parsed.hasBom, true);
    assert.equal(parsed.lineEnding, "\r\n");
    assert.equal(parsed.trailingNewline, true);
    assert.equal(parsed.unclosedQuote, false);
    assert.equal(parsed.rows.length, 2);
    assert.equal(parsed.rows[1][0], "Kim, Dev");
    assert.equal(parsed.rows[1][1], 'line1\r\n"quoted"');

    const rebuilt = serializeCsvRfc4180(parsed.rows, {
      hasBom: parsed.hasBom,
      lineEnding: parsed.lineEnding,
      trailingNewline: parsed.trailingNewline,
    });
    assert.equal(rebuilt, raw);
  });

  it("음성: 닫히지 않은 따옴표 감지", () => {
    const bad = 'a,b\n"unclosed,value';
    assert.equal(parseCsvRfc4180(bad).unclosedQuote, true);
  });

  it("수식 주입 중화 옵션(opt-in)", () => {
    const rows = [["cmd", "safe"], ["=CMD|'/C calc'!A0", "ok"], ["+1+1", "ok"]];
    const out = serializeCsvRfc4180(rows, { neutralizeFormulas: true });
    assert.match(out, /'=CMD/);
    assert.match(out, /'\+1\+1/);
  });
});

describe("Q3 file-masker — 마스킹 + 사후 검증 게이트 통합", () => {
  it("양성: .txt 파일 마스킹 후 PASS 및 원문 비노출", () => {
    const rrn = makeSynthRrn();
    const phone = makeSynthPhone();
    const email = makeSynthEmail();
    const content = `문의자: 홍길동\n주민번호: ${rrn}\n연락처: ${phone}\n이메일: ${email}\n재등장: ${phone}\n`;
    const res = maskLocalFile({ filename: "inquiry.txt", mimeType: "text/plain", content });

    assert.equal(res.ok, true);
    assert.equal(res.downloadAllowed, true);
    assert.equal(res.verify.verdict, "PASS");
    assert.equal(res.stats.networkBytesSent, 0);
    assert.equal(res.output.includes(rrn), false);
    assert.equal(res.output.includes(phone), false);
    assert.equal(res.output.includes(email), false);
    // 동일 전화번호 일관 토큰 유지
    const phoneTokens = res.output.match(/\[PHONE_\d+\]/g) || [];
    assert.equal(phoneTokens.length, 2);
    assert.equal(phoneTokens[0], phoneTokens[1]);
    // Zero-PII verify 요약에는 원문 포함 없음
    const verifyJson = JSON.stringify(res.verify);
    assert.equal(verifyJson.includes(rrn), false);
    assert.equal(verifyJson.includes(phone), false);
    assert.equal(verifyJson.includes(email), false);
  });

  it("양성: .csv 파일 구조 보존 및 열/행 일치 + 토큰 일관성", () => {
    const email = makeSynthEmail("park.ops", "example.test");
    const phone = makeSynthPhone("9988", "7766");
    const biz = makeSynthBizNo();
    const card = makeSynthCardLuhn();
    const aws = makeSynthAwsKey();
    const content = [
      "id,contact,memo,biz_no,card_no,key",
      `1,"${email}","tel=${phone}",${biz},${card},${aws}`,
      `2,"${email}","repeat=${phone}",${biz},,${aws}`,
    ].join("\r\n");

    const res = maskLocalFile({
      filename: "settlement.csv",
      mimeType: "text/csv",
      content,
    });
    assert.equal(res.ok, true);
    assert.equal(res.downloadAllowed, true);
    assert.equal(res.csvMeta.rowCount, 3);
    assert.equal(res.csvMeta.structurePreserved, true);
    assert.equal(res.csvMeta.lineEnding, "CRLF");
    assert.equal(res.output.includes(email), false);
    assert.equal(res.output.includes(card), false);
    assert.equal(res.output.includes(aws), false);
    assert.equal(res.downloadMime, "text/csv;charset=utf-8");
    assert.ok(res.downloadFilename.endsWith(".csv"));
  });

  it("음성: 사후 검증 게이트 예외/타임아웃 주입 시 fail-closed BLOCK", () => {
    const content = `정상 로그 ${makeSynthEmail()}`;
    const thrown = maskLocalFile({ filename: "t.txt", content, faultInject: "throw" });
    assert.equal(thrown.ok, true);
    assert.equal(thrown.downloadAllowed, false);
    assert.equal(thrown.verify.verdict, "BLOCK");
    assert.equal(thrown.verify.reasonCode, "VERIFIER_INTERNAL_ERROR");

    const timedOut = maskLocalFile({ filename: "t.txt", content, faultInject: "timeout" });
    assert.equal(timedOut.ok, true);
    assert.equal(timedOut.downloadAllowed, false);
    assert.equal(timedOut.verify.verdict, "BLOCK");
    assert.equal(timedOut.verify.reasonCode, "VERIFIER_TIMEOUT");
  });

  it("양성: 200,000자 초과 대용량 로그 줄 경계 분할 검증 PASS", () => {
    const line = `2027-01-01 INFO batch ok email=${makeSynthEmail()}\n`;
    const big = line.repeat(4800); // ~240,000자
    assert.ok(big.length > 200_000);
    const res = maskLocalFile({ filename: "large.log", mimeType: "text/plain", content: big });
    assert.equal(res.ok, true);
    assert.equal(res.downloadAllowed, true);
    assert.ok(res.verify.chunkCount >= 2);
    assert.equal(res.output.includes(makeSynthEmail()), false);
  });
});

describe("Q3 file-masker — 다운로드 파일명 새니타이징", () => {
  it("경로 조작 및 특수문자 제거", () => {
    const fixed = new Date(2027, 0, 1, 11, 20, 30);
    assert.equal(buildMaskedFilename("../../secret:file?.csv", fixed), "secret-file-masked-20270101-112030.csv");
    assert.equal(buildMaskedFilename("운영 로그.log", fixed), "운영-로그-masked-20270101-112030.txt");
  });
});
