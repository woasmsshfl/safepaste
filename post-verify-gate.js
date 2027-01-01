/**
 * SafePaste 사후 검증 게이트 (Post-Mask Verification Gate) — 프로토타입 (로컬 전용)
 *
 * 설계 근거:
 * 1. dev.to 브라우저 로컬 PDF PII redactor — 내보내기 후 재열람 검증 게이트
 *    (마스킹 함수를 신뢰하지 않고, 실제 내보낼 출력 문자열을 독립 재스캔)
 * 2. PawsOff fail-closed 훅
 *    (잔존 패턴 탐지, 타임아웃, 예외, 입력 한도 초과 시 모두 기본 차단 BLOCK)
 *
 * 보안 원칙:
 * - Zero-PII: 검증 리포트에는 탐지 원문(value)을 절대 포함하지 않고 유형·위치·길이·코드만 기록한다.
 * - 네트워크 호출 0건, KV/Upstash/저장소 쓰기 0건.
 */

export const VERIFY_GATE_VERSION = "0.1.0-proto";

const TOKEN_SPAN_RE = /\[[A-Z][A-Z0-9_]*_\d+\]/g;

/**
 * 이미 치환된 [TYPE_n] 토큰을 동일 길이의 비공백 플레이스홀더(■)로 가린다.
 * 공백으로 치환하면 \s+가 줄바꿈까지 삼켜 다음 키와 결합되는 오탐이 발생하므로 비공백 센티널을 사용한다.
 */
function blankValidTokens(text) {
  return text.replace(TOKEN_SPAN_RE, (m) => "■".repeat(m.length));
}

function isValidLuhn(raw) {
  const digits = String(raw).replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19 || /^0+$/.test(digits)) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function isValidRrnDate(raw) {
  const digits = String(raw).replace(/\D/g, "");
  if (digits.length !== 13) return false;
  const yy = Number(digits.slice(0, 2));
  const mm = Number(digits.slice(2, 4));
  const dd = Number(digits.slice(4, 6));
  const g = Number(digits[6]);
  if (g < 1 || g > 8 || mm < 1 || mm > 12 || dd < 1 || dd > 31) return false;
  const year = (g === 1 || g === 2 || g === 5 || g === 6 ? 1900 : 2000) + yy;
  const dt = new Date(Date.UTC(year, mm - 1, dd));
  return dt.getUTCFullYear() === year && dt.getUTCMonth() === mm - 1 && dt.getUTCDate() === dd;
}

function isPlaceholderValue(val) {
  const v = String(val || "").trim();
  if (!v) return true;
  if (/^\[[A-Z][A-Z0-9_]*_\d+\]$/.test(v)) return true;
  if (/^■+$/.test(v)) return true;
  if (/^<[^>]+>$/.test(v)) return true;
  if (/^\$\{[^}]+\}$/.test(v)) return true;
  if (/^\{\{[^}]+\}\}$/.test(v)) return true;
  if (/^(?:REDACTED|MASKED|\*{3,}|x{4,}|X{4,}|null|undefined|true|false|none)$/i.test(v)) return true;
  if (/^process\.env\.[A-Z0-9_]+$/i.test(v)) return true;
  if (/^env\.[A-Z0-9_]+$/i.test(v)) return true;
  return false;
}

const NON_ACCOUNT_ID_KEY_RE =
  /(?:^|[\s,{;])(?:batch_seq|seq_no|trace_id|request_id|req_id|job_id)\s*[:=]\s*["']?$/i;
const ACCOUNT_CTX_BEFORE_RE = /(?:은행|뱅크|계좌|입금|이체|account)/i;

function isNonAccountTechnicalId(m) {
  if (!/^\d{4}-\d{4}-\d{4}-\d{4}$/.test(m[0])) return false;
  const idx = m.index ?? 0;
  if (idx <= 0) return false;
  const before = m.input.slice(Math.max(0, idx - 32), idx);
  if (ACCOUNT_CTX_BEFORE_RE.test(before)) return false;
  return NON_ACCOUNT_ID_KEY_RE.test(before);
}

/**
 * 독립 사후 검증 규칙 (기본 마스킹 규칙보다 보수적인 재스캔 + 변형 패턴 포함)
 * severity: "critical" | "high" | "medium" (BLOCK) / "low" (WARN)
 */
const RESIDUAL_RULES = [
  {
    id: "res_private_key",
    category: "PRIVATE_KEY",
    severity: "critical",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    id: "res_auth_header",
    category: "TOKEN",
    severity: "critical",
    regex: /\bAuthorization\s*[:=]\s*(?:Bearer|Basic)\s+(?!\[[A-Z][A-Z0-9_]*_\d+\])([A-Za-z0-9._~+/=-]{8,})/gi,
    filter: (m) => !isPlaceholderValue(m[1]),
  },
  {
    id: "res_jwt",
    category: "JWT",
    severity: "critical",
    regex: /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g,
  },
  {
    id: "res_cloud_keys",
    category: "API_KEY",
    severity: "critical",
    regex:
      /\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})\b/g,
  },
  {
    id: "res_kv_secret_en",
    category: "SECRET",
    severity: "high",
    regex:
      /(["']?\b(?:password|passwd|pwd|user[_-]?pw|db[_-]?pass|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|client[_-]?secret|private[_-]?key|session[_-]?id|sessionid)\b["']?\s*[:=]\s*)(["']?)([^\s"'&,;{}<>]{4,})\2/gi,
    filter: (m) => !isPlaceholderValue(m[3]),
  },
  {
    id: "res_kv_secret_ko",
    category: "SECRET",
    severity: "high",
    regex:
      /((?:비밀번호|비번|패스워드|암호|시크릿|인증키|접근\s*토큰|토큰)\s*[:=：]\s*)(["']?)([^\s"'&,;{}<>]{4,})\2/g,
    filter: (m) => !isPlaceholderValue(m[3]),
  },
  {
    id: "res_rrn_sep",
    category: "RRN",
    severity: "critical",
    regex: /\b\d{6}[- .][1-8]\d{6}\b/g,
    filter: (m) => isValidRrnDate(m[0]),
  },
  {
    id: "res_rrn_compact",
    category: "RRN",
    severity: "high",
    // 하이픈 없는 13자리 주민번호형 숫자 (앞뒤 숫자/영문자 경계 확인)
    regex: /(?<![0-9A-Za-z])\d{6}[1-8]\d{6}(?![0-9A-Za-z])/g,
    filter: (m) => isValidRrnDate(m[0]),
  },
  {
    id: "res_card",
    category: "CARD",
    severity: "critical",
    regex: /\b3[47]\d{2}[- ]?\d{6}[- ]?\d{5}\b|\b(?:\d{4}[- ]?){3}\d{4}\b/g,
    filter: (m) => isValidLuhn(m[0]),
  },
  {
    id: "res_biz_no",
    category: "BIZ_NO",
    severity: "high",
    regex: /\b\d{3}-\d{2}-\d{5}\b/g,
  },
  {
    id: "res_phone",
    category: "PHONE",
    severity: "high",
    regex:
      /(?:(?:\+82|\b0082)[- .]?(?:0?1[016789]|0?(?:2|[3-6][1-5]|70))[- .]?\d{3,4}[- .]?\d{4}\b|\b01[016789][- .]?\d{3,4}[- .]?\d{4}\b|\b0(?:2|[3-6][1-5]|70)[- .]?\d{3,4}[- .]?\d{4}\b)/g,
  },
  {
    id: "res_email",
    category: "EMAIL",
    severity: "high",
    regex: /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g,
  },
  {
    id: "res_account_ctx",
    category: "ACCOUNT",
    severity: "high",
    regex: /(?:은행|뱅크|계좌|입금|이체|account)\s*(?:번호)?\s*[:：]?\s*(\d[\d-]{8,}\d)/gi,
    filter: (m) => {
      const len = m[1].replace(/\D/g, "").length;
      return len >= 10 && len <= 16;
    },
  },
  {
    id: "res_account_hyphen",
    category: "ACCOUNT",
    severity: "high",
    regex: /\b\d{2,6}-\d{2,6}-\d{2,8}(?:-\d{2,4})?\b/g,
    filter: (m) => {
      const len = m[0].replace(/\D/g, "").length;
      if (len < 10 || len > 16) return false;
      if (isNonAccountTechnicalId(m)) return false;
      return true;
    },
  },
  {
    id: "res_ip_warn",
    category: "IP",
    severity: "low",
    regex: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
    filter: (m) => {
      // 버전 문자열(v1.2.3.4)이나 루프백/미지정(0.0.0.0, 127.0.0.1)은 경고 제외
      if (m[0] === "0.0.0.0" || m[0] === "127.0.0.1") return false;
      const idx = m.index ?? 0;
      const prev = idx > 0 ? m.input[idx - 1] : "";
      if (prev === "v" || prev === "V") return false;
      return true;
    },
  },
];

function nowMs() {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, (ch) => `\\${ch}`);
}

/**
 * 사후 검증 게이트 실행.
 *
 * @param {string} maskedOutput 마스킹 결과(또는 내보내기 직전 텍스트)
 * @param {{
 *   sourceInput?: string,
 *   knownFindings?: {type?: string, token?: string, value?: string}[],
 *   customKeywords?: string[],
 *   checkIpAsWarn?: boolean,
 *   maxInputLength?: number,
 *   maxScanMs?: number,
 *   faultInject?: "throw" | "timeout" | null
 * }} [options]
 * @returns {{
 *   verdict: "PASS" | "WARN" | "BLOCK",
 *   allow: boolean,
 *   reasonCode: string,
 *   blockingCount: number,
 *   warningCount: number,
 *   findings: {ruleId: string, category: string, severity: string, offset: number, length: number}[],
 *   scanMs: number,
 *   gateVersion: string
 * }}
 */
export function verifyMaskedOutput(maskedOutput, options = {}) {
  const t0 = nowMs();
  const maxInputLength = options.maxInputLength ?? 200_000;
  const maxScanMs = options.maxScanMs ?? 150;
  const checkIpAsWarn = options.checkIpAsWarn !== false;

  try {
    if (options.faultInject === "throw") {
      throw new Error("SIMULATED_VERIFIER_FAILURE");
    }
    if (typeof maskedOutput !== "string") {
      return {
        verdict: "BLOCK",
        allow: false,
        reasonCode: "INVALID_OUTPUT_TYPE",
        blockingCount: 1,
        warningCount: 0,
        findings: [],
        scanMs: Math.round((nowMs() - t0) * 1000) / 1000,
        gateVersion: VERIFY_GATE_VERSION,
      };
    }
    if (maskedOutput.length > maxInputLength) {
      return {
        verdict: "BLOCK",
        allow: false,
        reasonCode: "INPUT_LIMIT_EXCEEDED",
        blockingCount: 1,
        warningCount: 0,
        findings: [],
        scanMs: Math.round((nowMs() - t0) * 1000) / 1000,
        gateVersion: VERIFY_GATE_VERSION,
      };
    }
    if (
      typeof options.sourceInput === "string" &&
      options.sourceInput.trim().length > 0 &&
      maskedOutput.trim().length === 0
    ) {
      return {
        verdict: "BLOCK",
        allow: false,
        reasonCode: "UNEXPECTED_EMPTY_OUTPUT",
        blockingCount: 1,
        warningCount: 0,
        findings: [],
        scanMs: Math.round((nowMs() - t0) * 1000) / 1000,
        gateVersion: VERIFY_GATE_VERSION,
      };
    }

    const scanText = blankValidTokens(maskedOutput);
    /** @type {{ruleId: string, category: string, severity: string, offset: number, length: number}[]} */
    const findings = [];
    const seenSpan = new Set();

    const pushFinding = (ruleId, category, severity, offset, length) => {
      const key = `${offset}:${length}:${category}`;
      if (seenSpan.has(key)) return;
      seenSpan.add(key);
      findings.push({ ruleId, category, severity, offset, length });
    };

    const checkTimeout = () => {
      if (options.faultInject === "timeout" || nowMs() - t0 > maxScanMs) {
        return true;
      }
      return false;
    };

    // 1) 독립 잔존 패턴 재스캔
    for (const rule of RESIDUAL_RULES) {
      if (checkTimeout()) {
        return {
          verdict: "BLOCK",
          allow: false,
          reasonCode: "VERIFIER_TIMEOUT",
          blockingCount: 1,
          warningCount: 0,
          findings: [],
          scanMs: Math.round((nowMs() - t0) * 1000) / 1000,
          gateVersion: VERIFY_GATE_VERSION,
        };
      }
      if (rule.id === "res_ip_warn" && !checkIpAsWarn) continue;
      const re = new RegExp(rule.regex.source, rule.regex.flags);
      for (const m of scanText.matchAll(re)) {
        if (typeof rule.filter === "function" && !rule.filter(m)) continue;
        pushFinding(rule.id, rule.category, rule.severity, m.index ?? 0, m[0].length);
      }
    }

    // 2) 알려진 원문 값(세션 findings) 잔존 누출 검사
    if (Array.isArray(options.knownFindings)) {
      for (const kf of options.knownFindings) {
        if (checkTimeout()) {
          return {
            verdict: "BLOCK",
            allow: false,
            reasonCode: "VERIFIER_TIMEOUT",
            blockingCount: 1,
            warningCount: 0,
            findings: [],
            scanMs: Math.round((nowMs() - t0) * 1000) / 1000,
            gateVersion: VERIFY_GATE_VERSION,
          };
        }
        if (!kf || typeof kf.value !== "string" || kf.value.length < 4) continue;
        const idx = scanText.indexOf(kf.value);
        if (idx !== -1) {
          pushFinding("res_known_leak", kf.type || "KNOWN_LEAK", "critical", idx, kf.value.length);
        }
      }
    }

    // 3) 커스텀 키워드 잔존 검사
    if (Array.isArray(options.customKeywords) && options.customKeywords.length) {
      const kws = options.customKeywords
        .map((k) => String(k || "").trim())
        .filter((k) => k.length > 0);
      if (kws.length) {
        const kwRe = new RegExp(kws.map(escapeRegExp).join("|"), "g");
        for (const m of scanText.matchAll(kwRe)) {
          pushFinding("res_custom_keyword", "CUSTOM", "high", m.index ?? 0, m[0].length);
        }
      }
    }

    const blockingCount = findings.filter((f) => f.severity !== "low").length;
    const warningCount = findings.filter((f) => f.severity === "low").length;
    const verdict = blockingCount > 0 ? "BLOCK" : warningCount > 0 ? "WARN" : "PASS";
    const allow = verdict !== "BLOCK";
    const reasonCode =
      blockingCount > 0
        ? "RESIDUAL_PII_DETECTED"
        : warningCount > 0
          ? "ADVISORY_WARNING"
          : "CLEAN_VERIFIED";

    return {
      verdict,
      allow,
      reasonCode,
      blockingCount,
      warningCount,
      findings,
      scanMs: Math.round((nowMs() - t0) * 1000) / 1000,
      gateVersion: VERIFY_GATE_VERSION,
    };
  } catch {
    // PawsOff fail-closed 원칙: 어떤 예외도 통과(allow:true)시키지 않고 BLOCK.
    return {
      verdict: "BLOCK",
      allow: false,
      reasonCode: "VERIFIER_INTERNAL_ERROR",
      blockingCount: 1,
      warningCount: 0,
      findings: [],
      scanMs: Math.round((nowMs() - t0) * 1000) / 1000,
      gateVersion: VERIFY_GATE_VERSION,
    };
  }
}
