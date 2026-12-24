/**
 * SafePaste 로컬 전용 익명 카운터 — localStorage에만 기록하고 네트워크로는 아무것도 보내지 않는다.
 *
 * 저장 항목: 방문 횟수, 마스킹 실행 횟수, 최초/마지막 방문·실행 시각(ISO 문자열)뿐.
 * 입력 원문·이메일·식별자·IP 등 개인정보는 저장하지 않는다.
 * 외부 집계(방문·실행·재사용 수)는 오너 승인 후 별도 Zero-PII 집계 수단을 붙일 때까지 로컬에만 남는다.
 */

export const STATS_KEY = "safepaste_local_stats_v1";

function defaultStats() {
  return {
    visits: 0,
    runs: 0,
    returning: false,
    firstVisitAt: null,
    lastVisitAt: null,
    lastRunAt: null,
  };
}

function safeStorage(storage) {
  return storage || (typeof localStorage !== "undefined" ? localStorage : null);
}

export function readStats(storage) {
  const s = safeStorage(storage);
  const base = defaultStats();
  if (!s) return base;
  try {
    const raw = s.getItem(STATS_KEY);
    if (!raw) return base;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return base;
    return {
      ...base,
      visits: Number.isFinite(parsed.visits) ? parsed.visits : 0,
      runs: Number.isFinite(parsed.runs) ? parsed.runs : 0,
      returning: Boolean(parsed.returning),
      firstVisitAt: typeof parsed.firstVisitAt === "string" ? parsed.firstVisitAt : null,
      lastVisitAt: typeof parsed.lastVisitAt === "string" ? parsed.lastVisitAt : null,
      lastRunAt: typeof parsed.lastRunAt === "string" ? parsed.lastRunAt : null,
    };
  } catch {
    return base;
  }
}

function writeStats(storage, stats) {
  const s = safeStorage(storage);
  if (!s) return;
  try {
    s.setItem(STATS_KEY, JSON.stringify(stats));
  } catch {
    /* 저장소가 꺼져 있어도 도구 동작에는 영향 없음 */
  }
}

/** 페이지 방문 1회 기록. 이미 방문한 적이 있으면 returning=true(=재방문/재사용 신호). */
export function recordVisit(storage, nowIso) {
  const now = nowIso || new Date().toISOString();
  const prev = readStats(storage);
  const next = {
    ...prev,
    visits: prev.visits + 1,
    returning: prev.visits > 0,
    firstVisitAt: prev.firstVisitAt || now,
    lastVisitAt: now,
  };
  writeStats(storage, next);
  return next;
}

/** 마스킹 실행 1회 기록. */
export function recordRun(storage, nowIso) {
  const now = nowIso || new Date().toISOString();
  const prev = readStats(storage);
  const next = { ...prev, runs: prev.runs + 1, lastRunAt: now };
  writeStats(storage, next);
  return next;
}

/** 로컬 기록 전체 삭제(사용자가 직접 누를 때만). */
export function clearStats(storage) {
  const s = safeStorage(storage);
  if (!s) return;
  try {
    s.removeItem(STATS_KEY);
  } catch {
    /* noop */
  }
}
