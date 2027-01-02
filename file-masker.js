/**
 * SafePaste Q3 브라우저 로컬 파일 마스킹 모듈 (후보 1 · 기준본 f8eb07a)
 *
 * 원칙:
 * - 100% 브라우저 로컬 처리 (네트워크 호출 0 · CSP connect-src 'none' 유지).
 * - 외부 라이브러리 0건 (순수 ESM, RFC 4180 명세 기반 자체 구현).
 * - Zero-PII: 반환되는 요약(stats/meta)에는 탐지된 원문 값을 포함하지 않는다.
 * - fail-closed: post-verify-gate.js 결과를 통과하지 못하면 downloadAllowed=false.
 *
 * 출처·라이선스:
 * - 자체 작성 (MIT 상당 SafePaste 프로젝트 동일 기준).
 * - CSV 파싱/직렬화 규칙은 IETF RFC 4180 명세 참조(코드 직접 구현).
 */

import { maskText } from "./mask-engine.js";
import { verifyMaskedOutput } from "./post-verify-gate.js";

export const FILE_MASKER_VERSION = "0.1.0-cand";

export const ALLOWED_FILE_EXTENSIONS = Object.freeze([".txt", ".csv", ".log"]);

export const ALLOWED_MIME_TYPES = Object.freeze([
  "text/plain",
  "text/csv",
  "application/csv",
  "text/x-log",
  "application/vnd.ms-excel", // Windows Chrome가 .csv에 종종 부여하는 MIME (확장자 검사 병행)
]);

export const DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB
export const DEFAULT_VERIFY_CHUNK_CHARS = 180_000; // post-verify-gate 기본 200,000자 미만 안전 여백

function getExtension(filename) {
  const name = String(filename || "").trim();
  const base = name.split(/[\\/]/).pop() || "";
  const dot = base.lastIndexOf(".");
  if (dot <= 0) return "";
  return base.slice(dot).toLowerCase();
}

function normalizeMime(mimeType) {
  return String(mimeType || "")
    .split(";")[0]
    .trim()
    .toLowerCase();
}

function utf8ByteLength(str) {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(str).byteLength;
  }
  if (typeof Buffer !== "undefined") {
    return Buffer.byteLength(str, "utf8");
  }
  return str.length;
}

/**
 * 로컬 파일 바이트를 UTF-8 우선(strict, BOM 보존)으로 디코딩하고,
 * UTF-8 바이트 시퀀스가 유효하지 않은 경우에만 EUC-KR/CP949(WHATWG "euc-kr", strict)로 폴백한다.
 *
 * - 정상 UTF-8(BOM, 이모지, 리터럴 U+FFFD 포함)은 fatal UTF-8 디코딩에 성공하므로
 *   절대 EUC-KR로 오디코딩되지 않는다.
 * - UTF-8과 EUC-KR/CP949 모두 실패하면 fail-closed(ok: false, UNSUPPORTED_ENCODING)를 반환한다.
 * - 출처: WHATWG Encoding Standard (https://encoding.spec.whatwg.org/) — "euc-kr" 라벨은 CP949/UHC 확장 포함.
 *
 * @param {ArrayBuffer | ArrayBufferView} inputBytes
 */
export function decodeLocalFileBytes(inputBytes) {
  if (!inputBytes) {
    return {
      ok: false,
      reasonCode: "INVALID_BYTES",
      encoding: "unknown",
      encodingLabel: "알 수 없음",
      usedFallback: false,
      hasReplacementChar: false,
      message: "파일 바이트를 읽을 수 없습니다.",
    };
  }
  const bytes =
    inputBytes instanceof Uint8Array
      ? inputBytes
      : ArrayBuffer.isView(inputBytes)
        ? new Uint8Array(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength)
        : new Uint8Array(inputBytes);

  if (typeof TextDecoder === "undefined") {
    return {
      ok: false,
      reasonCode: "DECODER_UNAVAILABLE",
      encoding: "unknown",
      encodingLabel: "알 수 없음",
      usedFallback: false,
      hasReplacementChar: false,
      message: "브라우저가 TextDecoder API를 지원하지 않습니다. UTF-8로 다시 저장 후 재시도하세요.",
    };
  }

  // 1) UTF-8 strict 디코딩 우선 (ignoreBOM: true로 기존 parseCsvRfc4180 BOM 보존 동작 유지)
  try {
    const utf8Text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    return {
      ok: true,
      text: utf8Text,
      encoding: "utf-8",
      encodingLabel: "UTF-8",
      usedFallback: false,
      hasReplacementChar: utf8Text.includes("\uFFFD"),
    };
  } catch {
    // 유효하지 않은 UTF-8 바이트 시퀀스 -> CP949/EUC-KR 폴백 시도
  }

  // 2) EUC-KR/CP949 strict 폴백 (WHATWG Encoding Standard상 "euc-kr"는 CP949/UHC 확장 포함)
  try {
    const eucKrText = new TextDecoder("euc-kr", { fatal: true }).decode(bytes);
    return {
      ok: true,
      text: eucKrText,
      encoding: "euc-kr",
      encodingLabel: "EUC-KR/CP949 (자동 폴백)",
      usedFallback: true,
      hasReplacementChar: eucKrText.includes("\uFFFD"),
    };
  } catch {
    // 양쪽 다 실패 -> fail-closed
  }

  return {
    ok: false,
    reasonCode: "UNSUPPORTED_ENCODING",
    encoding: "unknown",
    encodingLabel: "알 수 없음",
    usedFallback: false,
    hasReplacementChar: true,
    message:
      "UTF-8 및 EUC-KR/CP949 모두에서 디코딩에 실패했습니다(대체문자/손상 바이트 감지). UTF-8로 다시 저장 후 재시도하세요.",
  };
}

/**
 * 업로드(로컬 선택) 파일 메타 및 내용 사전 검증.
 *
 * @param {{
 *   filename?: string,
 *   mimeType?: string,
 *   sizeBytes?: number,
 *   content?: string,
 *   maxBytes?: number
 * }} input
 */
export function validateLocalFile(input = {}) {
  const maxBytes = input.maxBytes ?? DEFAULT_MAX_FILE_BYTES;
  const filename = String(input.filename || "");
  const ext = getExtension(filename);

  if (!ALLOWED_FILE_EXTENSIONS.includes(ext)) {
    return {
      allowed: false,
      reasonCode: "DISALLOWED_EXTENSION",
      ext,
      message: `허용되지 않는 확장자입니다 (${ext || "없음"}). .txt, .csv, .log 파일만 지원합니다.`,
    };
  }

  const mime = normalizeMime(input.mimeType);
  if (mime && !ALLOWED_MIME_TYPES.includes(mime)) {
    return {
      allowed: false,
      reasonCode: "DISALLOWED_MIME",
      ext,
      mime,
      message: `허용되지 않는 MIME 형식입니다 (${mime}).`,
    };
  }

  // Windows에서 text/plain이 아닌 application/vnd.ms-excel은 .csv 확장자일 때만 허용
  if (mime === "application/vnd.ms-excel" && ext !== ".csv") {
    return {
      allowed: false,
      reasonCode: "MIME_EXTENSION_MISMATCH",
      ext,
      mime,
      message: "application/vnd.ms-excel MIME은 .csv 확장자에서만 허용됩니다.",
    };
  }

  const declaredSize = typeof input.sizeBytes === "number" ? input.sizeBytes : null;
  if (declaredSize !== null && declaredSize > maxBytes) {
    return {
      allowed: false,
      reasonCode: "FILE_TOO_LARGE",
      ext,
      bytes: declaredSize,
      maxBytes,
      message: `파일 크기 한도(${maxBytes.toLocaleString("ko-KR")}B)를 초과했습니다.`,
    };
  }

  if (typeof input.content === "string") {
    const actualBytes = utf8ByteLength(input.content);
    if (actualBytes > maxBytes) {
      return {
        allowed: false,
        reasonCode: "FILE_TOO_LARGE",
        ext,
        bytes: actualBytes,
        maxBytes,
        message: `파일 크기 한도(${maxBytes.toLocaleString("ko-KR")}B)를 초과했습니다.`,
      };
    }
    if (input.content.includes("\u0000")) {
      return {
        allowed: false,
        reasonCode: "BINARY_CONTENT_DETECTED",
        ext,
        bytes: actualBytes,
        message: "바이너리 문자(NUL)가 포함된 파일은 처리할 수 없습니다.",
      };
    }
    if (input.content.length === 0) {
      return {
        allowed: false,
        reasonCode: "EMPTY_FILE",
        ext,
        bytes: 0,
        message: "빈 파일입니다.",
      };
    }
    return {
      allowed: true,
      reasonCode: "OK",
      ext,
      mime,
      bytes: actualBytes,
      hasReplacementChar: input.content.includes("\uFFFD"),
    };
  }

  return {
    allowed: true,
    reasonCode: "OK",
    ext,
    mime,
    bytes: declaredSize ?? 0,
    hasReplacementChar: false,
  };
}

/**
 * RFC 4180 호환 경량 CSV 파서 (BOM·CRLF·따옴표 이스케이프·멀티라인 필드 지원).
 */
export function parseCsvRfc4180(text) {
  let src = String(text ?? "");
  let hasBom = false;
  if (src.startsWith("\uFEFF")) {
    hasBom = true;
    src = src.slice(1);
  }
  const lineEnding = src.includes("\r\n") ? "\r\n" : "\n";
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  let unclosedQuote = false;

  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === "\"") {
        if (src[i + 1] === "\"") {
          field += "\"";
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === "\"") {
      if (field.length === 0) {
        inQuotes = true;
      } else {
        field += ch;
      }
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\r" && src[i + 1] === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
      i += 1;
    } else if (ch === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }

  if (inQuotes) {
    unclosedQuote = true;
  }
  if (field.length > 0 || row.length > 0 || inQuotes) {
    row.push(field);
    rows.push(row);
  }
  const trailingNewline = src.endsWith("\n");
  return { hasBom, lineEnding, trailingNewline, unclosedQuote, rows };
}

function neutralizeCsvFormula(val) {
  const s = String(val);
  if (!s) return s;
  if (/^[=+\-@\t\r]/.test(s)) {
    return `'${s}`;
  }
  return s;
}

/**
 * RFC 4180 호환 경량 CSV 직렬화기.
 */
export function serializeCsvRfc4180(
  rows,
  { hasBom = false, lineEnding = "\n", trailingNewline = false, neutralizeFormulas = false } = {}
) {
  const escapeCell = (raw) => {
    const s = neutralizeFormulas ? neutralizeCsvFormula(raw) : String(raw);
    if (s.includes(",") || s.includes("\"") || s.includes("\n") || s.includes("\r")) {
      return `"${s.replaceAll("\"", "\"\"")}"`;
    }
    return s;
  };
  let body = rows.map((r) => r.map(escapeCell).join(",")).join(lineEnding);
  if (trailingNewline && body.length > 0) {
    body += lineEnding;
  }
  return hasBom ? `\uFEFF${body}` : body;
}

/**
 * 안전한 다운로드 파일명 생성 (경로 조작·제어문자 제거, 원본 확장자 유지).
 */
export function buildMaskedFilename(originalFilename, now = new Date()) {
  const ext = getExtension(originalFilename);
  const safeExt = ext === ".csv" ? ".csv" : ".txt";
  const rawBase = String(originalFilename || "safepaste")
    .split(/[\\/]/)
    .pop() || "safepaste";
  const withoutExt = ext ? rawBase.slice(0, -ext.length) : rawBase;
  const cleaned = withoutExt
    .replace(/[\u0000-\u001f\u007f<>:"/\\|?*]+/g, "-")
    .replace(/\s+/g, "-")
    .replace(/^\.+|\.+$/g, "")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60) || "safepaste";
  const pad = (n) => String(n).padStart(2, "0");
  const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  return `${cleaned}-masked-${stamp}${safeExt}`;
}

/**
 * post-verify-gate의 maxInputLength(기본 200,000자)를 안전하게 지키기 위한 줄 경계 분할 검증.
 */
export function verifyOutputChunked(maskedOutput, options = {}) {
  const chunkChars = Math.min(options.chunkChars ?? DEFAULT_VERIFY_CHUNK_CHARS, 190_000);
  if (typeof maskedOutput !== "string" || maskedOutput.length <= chunkChars) {
    return verifyMaskedOutput(maskedOutput, options);
  }

  let offset = 0;
  let totalBlocking = 0;
  let totalWarning = 0;
  let totalScanMs = 0;
  let chunkCount = 0;
  const categories = new Set();
  let lastReason = "CLEAN_VERIFIED";

  while (offset < maskedOutput.length) {
    let end = Math.min(offset + chunkChars, maskedOutput.length);
    if (end < maskedOutput.length) {
      const nl = maskedOutput.lastIndexOf("\n", end);
      if (nl > offset) {
        end = nl + 1;
      }
    }
    const slice = maskedOutput.slice(offset, end);
    const res = verifyMaskedOutput(slice, {
      ...options,
      sourceInput: undefined,
      maxInputLength: 200_000,
    });
    chunkCount += 1;
    totalScanMs += res.scanMs || 0;
    totalBlocking += res.blockingCount || 0;
    totalWarning += res.warningCount || 0;
    for (const f of res.findings || []) {
      if (f.category) categories.add(f.category);
    }
    if (!res.allow) {
      lastReason = res.reasonCode;
      return {
        verdict: "BLOCK",
        allow: false,
        reasonCode: lastReason,
        blockingCount: totalBlocking,
        warningCount: totalWarning,
        categories: [...categories],
        findings: [],
        chunkCount,
        scanMs: Math.round(totalScanMs * 1000) / 1000,
      };
    }
    offset = end;
  }

  const verdict = totalWarning > 0 ? "WARN" : "PASS";
  return {
    verdict,
    allow: true,
    reasonCode: totalWarning > 0 ? "ADVISORY_WARNING" : "CLEAN_VERIFIED",
    blockingCount: 0,
    warningCount: totalWarning,
    categories: [...categories],
    findings: [],
    chunkCount,
    scanMs: Math.round(totalScanMs * 1000) / 1000,
  };
}

/**
 * 로컬 txt/csv/log 파일 내용을 마스킹하고 사후 검증 게이트까지 통과시킨다.
 *
 * @param {{
 *   filename: string,
 *   mimeType?: string,
 *   sizeBytes?: number,
 *   content: string,
 *   rules?: string[],
 *   neutralizeFormulas?: boolean,
 *   checkIpAsWarn?: boolean,
 *   maxBytes?: number,
 *   faultInject?: "throw" | "timeout" | null
 * }} input
 */
export function maskLocalFile(input = {}) {
  const validation = validateLocalFile(input);
  if (!validation.allowed) {
    return {
      ok: false,
      downloadAllowed: false,
      reasonCode: validation.reasonCode,
      message: validation.message,
      meta: {
        filename: String(input.filename || ""),
        ext: validation.ext || "",
        bytesIn: validation.bytes ?? 0,
      },
    };
  }

  const isCsv = validation.ext === ".csv";
  let maskedText = "";
  let maskResult = null;
  let csvMeta = null;

  if (isCsv) {
    const parsedBefore = parseCsvRfc4180(input.content);
    maskResult = maskText(input.content, { rules: input.rules });
    const parsedAfter = parseCsvRfc4180(maskResult.output);

    if (input.neutralizeFormulas) {
      maskedText = serializeCsvRfc4180(parsedAfter.rows, {
        hasBom: parsedBefore.hasBom,
        lineEnding: parsedBefore.lineEnding,
        trailingNewline: parsedBefore.trailingNewline,
        neutralizeFormulas: true,
      });
    } else {
      maskedText = maskResult.output;
    }

    const structurePreserved =
      parsedBefore.rows.length === parsedAfter.rows.length &&
      parsedBefore.rows.every((r, idx) => r.length === (parsedAfter.rows[idx] || []).length);

    csvMeta = {
      hasBom: parsedBefore.hasBom,
      lineEnding: parsedBefore.lineEnding === "\r\n" ? "CRLF" : "LF",
      unclosedQuote: parsedBefore.unclosedQuote,
      rowCount: parsedBefore.rows.length,
      structurePreserved,
    };
  } else {
    maskResult = maskText(input.content, { rules: input.rules });
    maskedText = maskResult.output;
  }

  const verify = verifyOutputChunked(maskedText, {
    sourceInput: input.content,
    knownFindings: maskResult.findings,
    checkIpAsWarn: input.checkIpAsWarn !== false,
    faultInject: input.faultInject ?? null,
  });

  const categories = [...new Set((verify.findings || []).map((f) => f.category).filter(Boolean))];
  const summaryCategories = categories.length ? categories : verify.categories || [];
  const bytesOut = utf8ByteLength(maskedText);
  const downloadFilename = buildMaskedFilename(input.filename);

  return {
    ok: true,
    downloadAllowed: Boolean(verify.allow),
    reasonCode: verify.reasonCode,
    output: maskedText,
    downloadFilename,
    downloadMime: isCsv ? "text/csv;charset=utf-8" : "text/plain;charset=utf-8",
    stats: {
      totalOccurrences: maskResult.stats.totalOccurrences,
      uniqueValues: maskResult.stats.uniqueValues,
      charsIn: maskResult.stats.charsIn,
      charsOut: maskResult.stats.charsOut,
      bytesIn: validation.bytes,
      bytesOut,
      durationMs: maskResult.stats.durationMs,
      hasReplacementChar: validation.hasReplacementChar,
      networkBytesSent: 0,
    },
    csvMeta,
    verify: {
      verdict: verify.verdict,
      allow: Boolean(verify.allow),
      reasonCode: verify.reasonCode,
      blockingCount: verify.blockingCount,
      warningCount: verify.warningCount,
      categories: summaryCategories,
      scanMs: verify.scanMs,
      chunkCount: verify.chunkCount ?? 1,
    },
    findings: maskResult.findings, // 탭 메모리 전용(원복/표시 용도), 로그·외부전송 금지
  };
}

/**
 * 브라우저 로컬 다운로드 트리거 (Blob + URL.createObjectURL, 서버 전송 0).
 * 호출 전 downloadAllowed 여부를 다시 강제한다.
 */
export function triggerLocalDownload(maskFileResult) {
  if (!maskFileResult || !maskFileResult.ok || !maskFileResult.downloadAllowed) {
    return { downloaded: false, reasonCode: maskFileResult?.reasonCode || "BLOCKED" };
  }
  const blob = new Blob([maskFileResult.output], { type: maskFileResult.downloadMime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = maskFileResult.downloadFilename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return { downloaded: true, filename: maskFileResult.downloadFilename };
}
