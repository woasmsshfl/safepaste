/**
 * SafePaste(세이프페이스트) 마스킹 엔진 — 100% 브라우저 로컬 순수 함수.
 *
 * - 네트워크 호출 없음: 이 모듈은 어떤 네트워크 요청 API도 사용하지 않는다.
 * - 입력 원문은 어디에도 저장/전송되지 않는다. 호출자가 메모리에서만 사용한다.
 * - 같은 원문 값은 같은 토큰([TYPE_n])으로 일관 치환한다.
 * - 모든 규칙은 멱등(idempotent): 마스킹 결과를 다시 마스킹해도 토큰이 변하지 않는다.
 *
 * 실험: 사업실험 A안 (seq 1752) · 브라우저 로컬 처리 · Zero-PII.
 */

export const MASK_ENGINE_VERSION = "0.1.0";

export const TOKEN_PATTERN_SOURCE = "\\[[A-Z][A-Z0-9_]*_\\d+\\]";

/**
 * 마스킹 규칙 목록.
 * replace(match, groups, ctx) → 치환 문자열.
 * ctx.token(type, originalValue) → `[TYPE_n]` (같은 값이면 같은 토큰, occurrences 증가).
 */
export const RULES = [
  {
    id: "private_key",
    type: "PRIVATE_KEY",
    label: "PEM 개인키 블록",
    hint: "-----BEGIN … PRIVATE KEY----- ~ -----END … 블록 전체",
    defaultOn: true,
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: (m, _g, ctx) => ctx.token("PRIVATE_KEY", m),
  },
  {
    id: "auth_header",
    type: "TOKEN",
    label: "Authorization 헤더 토큰",
    hint: "Authorization: Bearer … / Basic …",
    defaultOn: true,
    regex: /\b(Authorization\s*[:=]\s*)(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})/gi,
    replace: (_m, g, ctx) => `${g[0]}${g[1]} ${ctx.token("TOKEN", g[2])}`,
  },
  {
    id: "jwt",
    type: "JWT",
    label: "JWT 토큰",
    hint: "eyJ… . eyJ… . 서명 형식",
    defaultOn: true,
    regex: /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g,
    replace: (m, _g, ctx) => ctx.token("JWT", m),
  },
  {
    id: "cloud_keys",
    type: "API_KEY",
    label: "클라우드·API 키",
    hint: "AWS AKIA/ASIA · GitHub ghp_/github_pat_ · OpenAI sk- · Slack xox?- · Google AIza",
    defaultOn: true,
    regex:
      /\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})\b/g,
    replace: (m, _g, ctx) => ctx.token("API_KEY", m),
  },
  {
    id: "key_value_secret",
    type: "SECRET",
    label: "비밀번호·토큰 값 (영문 키)",
    hint: "password=… / token: … / api_key: … / client_secret=…",
    defaultOn: true,
    regex:
      /(["']?\b(?:password|passwd|pwd|user[_-]?pw|db[_-]?pass|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|client[_-]?secret|private[_-]?key|session[_-]?id|sessionid)\b["']?\s*[:=]\s*)(["']?)(?!\[[A-Z][A-Z0-9_]*_\d+\])([^\s"'&,;{}<>]{4,})\2/gi,
    replace: (_m, g, ctx) => `${g[0]}${g[1]}${ctx.token("SECRET", g[2])}${g[1]}`,
  },
  {
    id: "key_value_secret_ko",
    type: "SECRET",
    label: "비밀번호·토큰 값 (한글 키)",
    hint: "비밀번호=… / 비번: … / 토큰=… / 인증키: …",
    defaultOn: true,
    regex:
      /((?:비밀번호|비번|패스워드|암호|시크릿|인증키|접근\s*토큰|토큰)\s*[:=：]\s*)(["']?)(?!\[[A-Z][A-Z0-9_]*_\d+\])([^\s"'&,;{}<>]{4,})\2/g,
    replace: (_m, g, ctx) => `${g[0]}${g[1]}${ctx.token("SECRET", g[2])}${g[1]}`,
  },
  {
    id: "rrn",
    type: "RRN",
    label: "주민등록번호",
    hint: "YYMMDD-[1-8]XXXXXX (외국인 5~8 포함)",
    defaultOn: true,
    regex: /\b\d{6}[- ][1-8]\d{6}\b/g,
    replace: (m, _g, ctx) => ctx.token("RRN", m),
  },
  {
    id: "card",
    type: "CARD",
    label: "카드번호",
    hint: "16자리(4-4-4-4 또는 연속) · Amex 15자리",
    defaultOn: true,
    regex: /\b3[47]\d{2}[- ]?\d{6}[- ]?\d{5}\b|\b(?:\d{4}[- ]?){3}\d{4}\b/g,
    replace: (m, _g, ctx) => ctx.token("CARD", m),
  },
  {
    id: "biz_no",
    type: "BIZ_NO",
    label: "사업자등록번호",
    hint: "XXX-XX-XXXXX",
    defaultOn: true,
    regex: /\b\d{3}-\d{2}-\d{5}\b/g,
    replace: (m, _g, ctx) => ctx.token("BIZ_NO", m),
  },
  {
    id: "phone",
    type: "PHONE",
    label: "전화번호",
    hint: "휴대폰(010/011/016~019) · 유선(02~06x, 070, 연속숫자 포함) · +82/0082",
    defaultOn: true,
    regex:
      /(?:(?:\+82|\b0082)[- .]?(?:0?1[016789]|0?(?:2|[3-6][1-5]|70))[- .]?\d{3,4}[- .]?\d{4}\b|\b01[016789][- .]?\d{3,4}[- .]?\d{4}\b|\b0(?:2|[3-6][1-5]|70)[- .]?\d{3,4}[- .]?\d{4}\b)/g,
    replace: (m, _g, ctx) => ctx.token("PHONE", m),
  },
  {
    id: "email",
    type: "EMAIL",
    label: "이메일",
    hint: "id@domain.tld",
    defaultOn: true,
    regex: /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g,
    replace: (m, _g, ctx) => ctx.token("EMAIL", m),
  },
  {
    id: "account",
    type: "ACCOUNT",
    label: "계좌번호",
    hint: "은행명 뒤 번호 · 하이픈 3~4단(총 10~16자리 숫자)",
    defaultOn: true,
    // 1) 은행명·계좌 키워드 뒤 숫자  2) 하이픈 3~4단 구조(총 10~16자리 숫자만)
    apply(text, ctx) {
      const contextRe =
        /((?:은행|뱅크|계좌|입금|이체|account)\s*(?:번호)?\s*[:：]?\s*)(\d[\d-]{8,}\d)/gi;
      let out = text.replace(contextRe, (m, prefix, num) => {
        const digits = num.replace(/\D/g, "");
        if (digits.length < 10 || digits.length > 16) return m;
        return `${prefix}${ctx.token("ACCOUNT", num)}`;
      });
      const standaloneRe = /\b\d{2,6}-\d{2,6}-\d{2,8}(?:-\d{2,4})?\b/g;
      out = out.replace(standaloneRe, (num) => {
        const digits = num.replace(/\D/g, "");
        if (digits.length < 10 || digits.length > 16) return num;
        return ctx.token("ACCOUNT", num);
      });
      return out;
    },
  },
  {
    id: "ip",
    type: "IP",
    label: "IP 주소 (선택)",
    hint: "IPv4 — 기본 꺼짐, 켜면 서버·클라이언트 IP 모두 가림",
    defaultOn: false,
    regex:
      /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
    replace: (m, _g, ctx) => ctx.token("IP", m),
  },
];

export const DEFAULT_ENABLED_RULE_IDS = RULES.filter((r) => r.defaultOn).map((r) => r.id);

/** 규칙 적용 순서대로 표현식이 있으면 정규식 치환, 아니면 apply() 호출. */
function applyRule(text, rule, ctx) {
  if (typeof rule.apply === "function") return rule.apply(text, ctx);
  return text.replace(rule.regex, (match, ...rest) => {
    const groups = rest.slice(0, -2); // offset, string 제외
    return rule.replace(match, groups, ctx);
  });
}

function createCtx() {
  /** @type {Map<string, Map<string, string>>} */
  const maps = new Map();
  /** @type {Map<string, number>} */
  const counts = new Map();
  /** @type {{type: string, token: string, value: string}[]} */
  const findings = [];

  return {
    token(type, value) {
      let typeMap = maps.get(type);
      if (!typeMap) {
        typeMap = new Map();
        maps.set(type, typeMap);
      }
      counts.set(type, (counts.get(type) || 0) + 1);
      let token = typeMap.get(value);
      if (!token) {
        token = `[${type}_${typeMap.size + 1}]`;
        typeMap.set(value, token);
        findings.push({ type, token, value });
      }
      return token;
    },
    findings() {
      return findings.slice();
    },
    counts() {
      return Object.fromEntries(counts);
    },
  };
}

function nowMs() {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

/**
 * 여러 규칙이 같은 TYPE을 공유할 때(예: 영문/한글 비밀번호 키 → SECRET),
 * 토큰 번호를 본문에 처음 나타난 순서대로 다시 매긴다. 결과는 여전히 멱등이다.
 */
function renumberTokensByAppearance(text, findings) {
  /** @type {Map<string, string[]>} type -> old tokens in appearance order */
  const perType = new Map();
  /** @type {string[]} unique old tokens in appearance order */
  const appearance = [];
  text.replace(/\[([A-Z][A-Z0-9_]*)_\d+\]/g, (m, type) => {
    if (!perType.has(type)) perType.set(type, []);
    const arr = perType.get(type);
    if (!arr.includes(m)) {
      arr.push(m);
      appearance.push(m);
    }
    return m;
  });

  /** @type {Map<string, string>} old token -> new token */
  const remap = new Map();
  for (const [type, tokens] of perType) {
    tokens.forEach((oldToken, i) => remap.set(oldToken, `[${type}_${i + 1}]`));
  }

  const output = text.replace(/\[([A-Z][A-Z0-9_]*)_\d+\]/g, (m) =>
    remap.has(m) ? remap.get(m) : m
  );
  const position = new Map(appearance.map((t, i) => [t, i]));
  const nextFindings = findings
    .map((f) => ({
      type: f.type,
      token: remap.has(f.token) ? remap.get(f.token) : f.token,
      value: f.value,
      _old: f.token,
    }))
    .sort((a, b) => (position.get(a._old) ?? Number.MAX_SAFE_INTEGER) - (position.get(b._old) ?? Number.MAX_SAFE_INTEGER))
    .map(({ type, token, value }) => ({ type, token, value }));
  return { output, findings: nextFindings };
}

/**
 * 텍스트에서 개인정보·비밀값을 마스킹한다.
 *
 * @param {string} input 원문 텍스트 (브라우저 메모리에서만 처리)
 * @param {{ rules?: string[] | Set<string> }} [options] 켜고 끌 규칙 id 목록 (기본: 기본 ON 규칙)
 * @returns {{
 *   output: string,
 *   findings: {type: string, token: string, value: string}[],
 *   counts: Record<string, number>,
 *   stats: { totalOccurrences: number, uniqueValues: number, charsIn: number, charsOut: number, durationMs: number }
 * }}
 */
export function maskText(input, options = {}) {
  const source = String(input ?? "");
  const enabled = new Set(
    options.rules === undefined || options.rules === null
      ? DEFAULT_ENABLED_RULE_IDS
      : options.rules
  );
  const ctx = createCtx();
  const t0 = nowMs();
  let text = source;
  for (const rule of RULES) {
    if (!enabled.has(rule.id)) continue;
    text = applyRule(text, rule, ctx);
  }
  const durationMs = Math.round((nowMs() - t0) * 1000) / 1000;
  const renumbered = renumberTokensByAppearance(text, ctx.findings());
  const findings = renumbered.findings;
  const counts = ctx.counts();
  const totalOccurrences = Object.values(counts).reduce((a, b) => a + b, 0);
  return {
    output: renumbered.output,
    findings,
    counts,
    stats: {
      totalOccurrences,
      uniqueValues: findings.length,
      charsIn: source.length,
      charsOut: text.length,
      durationMs,
    },
  };
}

/**
 * 세션 메모리의 findings(mapping)로 마스킹 결과를 원문으로 되돌린다.
 * 매핑은 저장되지 않으며, 같은 세션의 메모리에만 존재한다.
 */
export function unmaskText(masked, findings) {
  const map = new Map();
  for (const f of findings || []) {
    if (f && typeof f.token === "string" && typeof f.value === "string") {
      map.set(f.token, f.value);
    }
  }
  if (map.size === 0) return String(masked ?? "");
  return String(masked ?? "").replace(/\[[A-Z][A-Z0-9_]*_\d+\]/g, (t) =>
    map.has(t) ? map.get(t) : t
  );
}

/**
 * 입력 전용 샘플 (전부 가상 데이터). 외부 URL·실제 개인정보 없음.
 */
export const SAMPLES = [
  {
    id: "spring_log",
    label: "스프링 부트 오류 로그",
    text: `2026-12-23 09:14:02 ERROR [http-nio-8080-exec-7] c.e.portal.AuthController - 로그인 실패
java.lang.IllegalArgumentException: invalid user
    at com.example.portal.AuthController.login(AuthController.java:142)
2026-12-23 09:14:02 WARN  c.e.portal.AuditLogger - failed login attempt for user kim.dev@example.com from 121.130.12.45
2026-12-23 09:14:03 INFO  c.e.portal.MemberService - lookup member=900101-1234567 phone=010-1234-5678
2026-12-23 09:14:05 DEBUG c.e.portal.TokenService - Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U`,
  },
  {
    id: "sql_batch",
    label: "SQL · 배치 쿼리",
    text: `-- 월간 정산 배치 (2026-12-23)
SELECT member_id, name, email, rrn_masked
  FROM tb_member
 WHERE phone = '010-9876-5432'
   AND email = 'park.admin@example.com'
   AND biz_no = '123-45-67890'
   AND card_no = '4111-1111-1111-1111';
-- 접속 정보: curl -H "Authorization: Bearer abcdef1234567890" api.example.com/v1/settlements?access_token=Zx9Qk2Lm8Pw3
-- DB: jdbc:mariadb://10.20.30.40:3306/settlement?user=admin&password=Spring!2026`,
  },
  {
    id: "customer_memo",
    label: "고객 문의 메모",
    text: `고객 문의 정리 (2026-12-23)
- 문의자: 김OO / 010-2222-3333 / kim.customer@example.com
- 주민등록번호: 850505-2345678
- 환불 계좌: 국민은행 123456-78-901234 (예금주 김OO)
- 결제 카드: 1234-5678-9012-3456
- 사업자등록번호: 234-56-78901
- 내부 메모: 비밀번호=admin1234! 임시 공유 링크 token=AbCdEf123456`,
  },
];
