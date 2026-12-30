/**
 * SafePaste RulePack verification, ReDoS gate, and merge engine.
 *
 * - 100% local pure JS + WebCrypto (zero network calls, browser & Node 22 compatible).
 * - Zero external imports so it stays portable for both standalone & bundled builds.
 * - Security defaults (seq 2630·2635 M1~M3 hardening):
 *   1. RFC 8785-style canonical JSON (UTF-16 code-unit key sort, `__proto__` preserved)
 *      + Ed25519 verification via WebCrypto.
 *      Missing/failed signature => `unverified` (official packs blocked;
 *      unverified custom packs have allowlist IGNORED and rules HELD by default).
 *   2. Built-in rules (mask-engine.js) live in a separate trusted registry and bypass
 *      the untrusted RulePack ReDoS gate; only verified official packs signed with an
 *      official key may override built-in IDs (custom packs, even if signed, cannot).
 *   3. Duplicate `rule.id`: higher SemVer 2.0.0 `packVersion` wins (prerelease-aware);
 *      tie favors later-loaded custom pack (when verified or explicitly opted in).
 *   4. Execution order: `priority` ascending, then specificity/length descending.
 *   5. `allowlist` takes precedence unless `rule.forceMask === true`.
 *      Empty `prefix`/`value` entries are rejected everywhere.
 *   6. `reversible` conflict always resolves to `false`.
 *   7. ReDoS gate: blocks nested variable quantifiers, nullable branches in repeats,
 *      backreferences, nested variable lookarounds; quarantines overlapping alternations
 *      (including first-char set overlaps); enforces flags whitelist, length & exec budget.
 */

export const RULE_PACK_SCHEMA_VERSION = "1.0.0";

export const ALLOWED_REGEX_FLAGS = Object.freeze(["g", "i", "m", "s", "u"]);
const ALLOWED_REGEX_FLAG_SET = new Set(ALLOWED_REGEX_FLAGS);

export const DEFAULT_REDOS_LIMITS = Object.freeze({
  maxPatternLength: 512,
  maxExecMs: 50,
  maxInputLength: 100_000,
});

function getHighResTimeMs() {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

function compareCodeUnits(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Recursively canonicalize a value using a null-prototype object so `__proto__`
 * is preserved as an own enumerable data property (never mutating prototype).
 * Matches JSON.stringify semantics for `undefined` object properties.
 */
export function canonicalizeValue(value) {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : canonicalizeValue(item)));
  }
  const sorted = Object.create(null);
  const keys = Object.keys(value).sort(compareCodeUnits);
  for (const key of keys) {
    const v = value[key];
    if (v === undefined) continue;
    sorted[key] = canonicalizeValue(v);
  }
  return sorted;
}

/**
 * Serialize a value as canonical JSON (UTF-16 code-unit key order, RFC 8785-compatible).
 * Unlike plain `JSON.stringify`, this does NOT reorder integer keys (`"2"` vs `"10"`)
 * and preserves own `"__proto__"` keys.
 */
export function canonicalJsonStringify(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "number") return Number.isFinite(value) ? JSON.stringify(value) : "null";
  if (t === "boolean" || t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined || typeof item === "function" || typeof item === "symbol"
        ? "null"
        : canonicalJsonStringify(item)
    );
    return `[${items.join(",")}]`;
  }
  if (t === "object") {
    const keys = Object.keys(value).sort(compareCodeUnits);
    const parts = [];
    for (const key of keys) {
      const v = value[key];
      if (v === undefined || typeof v === "function" || typeof v === "symbol") continue;
      parts.push(`${JSON.stringify(key)}:${canonicalJsonStringify(v)}`);
    }
    return `{${parts.join(",")}}`;
  }
  return "null";
}

/**
 * Serialize a RulePack payload (excluding `signature`) as canonical JSON.
 */
export function canonicalizePackPayload(pack) {
  const payload = Object.create(null);
  for (const key of Object.keys(pack || {})) {
    if (key === "signature") continue;
    if (pack[key] === undefined) continue;
    payload[key] = pack[key];
  }
  return canonicalJsonStringify(canonicalizeValue(payload));
}

function base64ToBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (typeof input !== "string") {
    throw new TypeError("Signature/key must be a string, Uint8Array, or ArrayBuffer");
  }
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), "=");
  if (typeof atob === "function") {
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }
  // Fallback for older environments
  throw new Error("Base64 decoder unavailable in runtime");
}

function pemToBytes(pem) {
  const body = pem
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  return base64ToBytes(body);
}

function getSubtleCrypto() {
  if (typeof globalThis !== "undefined" && globalThis.crypto && globalThis.crypto.subtle) {
    return globalThis.crypto.subtle;
  }
  throw new Error("WebCrypto subtle API is unavailable");
}

function lookupPublicKey(publicKeyMap, kid) {
  if (!publicKeyMap || !kid) return undefined;
  if (publicKeyMap instanceof Map) return publicKeyMap.get(kid);
  if (Object.prototype.hasOwnProperty.call(publicKeyMap, kid)) return publicKeyMap[kid];
  return undefined;
}

async function importEd25519PublicKey(keyEntry) {
  const subtle = getSubtleCrypto();
  if (typeof CryptoKey !== "undefined" && keyEntry instanceof CryptoKey) {
    return keyEntry;
  }
  if (keyEntry && typeof keyEntry === "object" && keyEntry.kty === "OKP" && keyEntry.crv === "Ed25519") {
    return subtle.importKey("jwk", keyEntry, { name: "Ed25519" }, false, ["verify"]);
  }
  if (keyEntry instanceof Uint8Array || keyEntry instanceof ArrayBuffer) {
    const bytes = keyEntry instanceof Uint8Array ? keyEntry : new Uint8Array(keyEntry);
    const format = bytes.byteLength === 32 ? "raw" : "spki";
    return subtle.importKey(format, bytes, { name: "Ed25519" }, false, ["verify"]);
  }
  if (typeof keyEntry === "string") {
    const trimmed = keyEntry.trim();
    const bytes = trimmed.includes("-----BEGIN") ? pemToBytes(trimmed) : base64ToBytes(trimmed);
    const format = bytes.byteLength === 32 ? "raw" : "spki";
    return subtle.importKey(format, bytes, { name: "Ed25519" }, false, ["verify"]);
  }
  throw new TypeError("Unsupported Ed25519 public key format");
}

export function isOfficialPack(pack) {
  if (!pack || typeof pack !== "object") return false;
  if (pack.isOfficial === true || pack.official === true || pack.source === "official") {
    return true;
  }
  if (pack.isOfficial === false || pack.official === false || pack.source === "custom") {
    return false;
  }
  return typeof pack.packId === "string" && pack.packId.startsWith("official");
}

/**
 * Verify a RulePack's Ed25519 signature over canonical JSON payload (excluding `signature`).
 */
export async function verifyPackSignature(pack, publicKeyMap) {
  const sig = pack && pack.signature;
  if (!sig || typeof sig !== "object") {
    return { status: "unverified", verified: false, reason: "missing_signature" };
  }
  if (sig.alg !== "Ed25519") {
    return { status: "unverified", verified: false, reason: "unsupported_algorithm" };
  }
  if (!sig.kid || !sig.value) {
    return { status: "unverified", verified: false, reason: "incomplete_signature" };
  }
  const keyEntry = lookupPublicKey(publicKeyMap, sig.kid);
  if (!keyEntry) {
    return { status: "unverified", verified: false, reason: `unknown_kid:${sig.kid}` };
  }
  try {
    const subtle = getSubtleCrypto();
    const cryptoKey = await importEd25519PublicKey(keyEntry);
    const sigBytes = base64ToBytes(sig.value);
    const payload = canonicalizePackPayload(pack);
    const encoded = new TextEncoder().encode(payload);
    const ok = await subtle.verify({ name: "Ed25519" }, cryptoKey, sigBytes, encoded);
    return ok
      ? { status: "verified", verified: true, reason: null, kid: sig.kid }
      : { status: "unverified", verified: false, reason: "invalid_signature", kid: sig.kid };
  } catch (err) {
    return {
      status: "unverified",
      verified: false,
      reason: `verify_error:${err && err.message ? err.message : String(err)}`,
      kid: sig.kid,
    };
  }
}

/**
 * Parse a lightweight regex AST to inspect quantifiers, groups, lookarounds,
 * alternations, and backreferences.
 */
function parseRegexStructure(pattern) {
  let pos = 0;
  const len = pattern.length;
  const backreferences = [];
  const lookarounds = [];
  const allGroups = [];

  function readCharClass() {
    pos++; // skip '['
    let negated = false;
    if (pos < len && pattern[pos] === "^") {
      negated = true;
      pos++;
    }
    let content = "";
    while (pos < len) {
      const ch = pattern[pos++];
      if (ch === "\\") {
        if (pos < len) content += ch + pattern[pos++];
        continue;
      }
      if (ch === "]") break;
      content += ch;
    }
    return { type: "charClass", negated, raw: `[${content}]` };
  }

  function readQuantifier() {
    if (pos >= len) return null;
    const ch = pattern[pos];
    if (ch === "*" || ch === "+" || ch === "?") {
      pos++;
      if (pos < len && (pattern[pos] === "?" || pattern[pos] === "+")) pos++;
      return {
        min: ch === "+" ? 1 : 0,
        max: ch === "?" ? 1 : Infinity,
        raw: ch,
      };
    }
    if (ch === "{") {
      const m = /^\{(\d+)(?:,(\d*))?\}/.exec(pattern.slice(pos));
      if (m) {
        pos += m[0].length;
        if (pos < len && (pattern[pos] === "?" || pattern[pos] === "+")) pos++;
        const min = Number(m[1]);
        const max = m[2] === undefined ? min : m[2] === "" ? Infinity : Number(m[2]);
        return { min, max, raw: m[0] };
      }
    }
    return null;
  }

  function parseBranches(lookaroundDepth, insideGroup) {
    const branches = [];
    let current = [];

    while (pos < len) {
      const ch = pattern[pos];
      if (ch === ")") {
        if (insideGroup) break;
        pos++;
        continue;
      }
      if (ch === "|") {
        pos++;
        branches.push(current);
        current = [];
        continue;
      }
      if (ch === "[") {
        const cc = readCharClass();
        const q = readQuantifier();
        current.push({ ...cc, quantifier: q });
        continue;
      }
      if (ch === "\\") {
        pos++;
        if (pos >= len) break;
        const next = pattern[pos++];
        let node;
        if (/[1-9]/.test(next)) {
          backreferences.push(`\\${next}`);
          node = { type: "backref", raw: `\\${next}` };
        } else if (next === "k" && pattern[pos] === "<") {
          const end = pattern.indexOf(">", pos);
          if (end !== -1) {
            const raw = `\\k${pattern.slice(pos, end + 1)}`;
            backreferences.push(raw);
            pos = end + 1;
            node = { type: "backref", raw };
          } else {
            node = { type: "escape", raw: `\\${next}` };
          }
        } else {
          node = { type: "escape", raw: `\\${next}` };
        }
        const q = readQuantifier();
        current.push({ ...node, quantifier: q });
        continue;
      }
      if (ch === "(") {
        pos++;
        let kind = "capture";
        if (pattern[pos] === "?") {
          if (pattern.startsWith("?:", pos)) {
            kind = "nonCapture";
            pos += 2;
          } else if (pattern.startsWith("?=", pos) || pattern.startsWith("?!", pos)) {
            kind = "lookahead";
            pos += 2;
          } else if (pattern.startsWith("?<=", pos) || pattern.startsWith("?<!", pos)) {
            kind = "lookbehind";
            pos += 3;
          } else if (pattern[pos + 1] === "<") {
            const end = pattern.indexOf(">", pos + 2);
            if (end !== -1) {
              kind = "namedCapture";
              pos = end + 1;
            }
          }
        }
        const isLookaround = kind === "lookahead" || kind === "lookbehind";
        const subBranches = parseBranches(
          isLookaround ? lookaroundDepth + 1 : lookaroundDepth,
          true
        );
        if (pos < len && pattern[pos] === ")") pos++;
        const q = readQuantifier();
        const groupNode = {
          type: "group",
          kind,
          isLookaround,
          lookaroundDepth: isLookaround ? lookaroundDepth + 1 : lookaroundDepth,
          branches: subBranches,
          quantifier: q,
        };
        allGroups.push(groupNode);
        if (isLookaround) lookarounds.push(groupNode);
        current.push(groupNode);
        continue;
      }
      pos++;
      const q = readQuantifier();
      current.push({ type: "atom", raw: ch, quantifier: q });
    }

    branches.push(current);
    return branches;
  }

  const root = parseBranches(0, false);
  return { root, allGroups, lookarounds, backreferences };
}

function isRepeatingQuantifier(q) {
  return Boolean(q && q.max > 1);
}

function isVariableQuantifier(q) {
  return Boolean(q && q.min !== q.max);
}

function branchContainsRepeatingQuantifier(branch) {
  for (const node of branch) {
    if (isRepeatingQuantifier(node.quantifier)) return true;
    if (node.type === "group") {
      if (node.branches.some(branchContainsRepeatingQuantifier)) return true;
    }
  }
  return false;
}

function branchContainsVariableQuantifier(branch) {
  for (const node of branch) {
    if (isVariableQuantifier(node.quantifier)) return true;
    if (node.type === "group") {
      if (node.branches.some(branchContainsVariableQuantifier)) return true;
    }
  }
  return false;
}

function branchContainsLookaround(branch) {
  for (const node of branch) {
    if (node.type === "group") {
      if (node.isLookaround) return true;
      if (node.branches.some(branchContainsLookaround)) return true;
    }
  }
  return false;
}

/**
 * Extract a simple literal string from a branch if all nodes are plain atoms
 * without quantifiers. Returns null for dynamic/quantified branches.
 */
function extractSimpleLiteral(branch) {
  let out = "";
  for (const node of branch) {
    if (node.quantifier) return null;
    if (node.type === "atom" && !/[.^$]/.test(node.raw)) {
      out += node.raw;
    } else {
      return null;
    }
  }
  return out.length > 0 ? out : null;
}

function branchCanonicalKey(branch) {
  return branch
    .map((n) => {
      const q = n.quantifier ? n.quantifier.raw : "";
      if (n.type === "group") {
        return `(${n.branches.map(branchCanonicalKey).join("|")})${q}`;
      }
      return `${n.raw || n.type}${q}`;
    })
    .join("");
}

function isNullableNode(node) {
  if (!node) return true;
  if (node.type === "atom" && (node.raw === "^" || node.raw === "$")) return true;
  if (node.type === "group" && node.isLookaround) return true;
  if (node.quantifier && node.quantifier.min === 0) return true;
  if (node.type === "group") {
    return node.branches.some(isNullableBranch);
  }
  return false;
}

function isNullableBranch(branch) {
  if (!branch || branch.length === 0) return true;
  return branch.every(isNullableNode);
}

function branchContainsNestedRepeatingRisk(branch, outerQuantifier) {
  const outerIsVariable = isVariableQuantifier(outerQuantifier);
  for (const node of branch) {
    if (isRepeatingQuantifier(node.quantifier)) {
      // Allow strictly fixed-length inner inside strictly fixed-length outer (e.g. `(?:\d{4}){3}`)
      if (outerIsVariable || isVariableQuantifier(node.quantifier)) {
        return true;
      }
    }
    if (node.type === "group" && !node.isLookaround) {
      if (branchContainsNestedRepeatingRisk(node.branches.flat(), outerQuantifier)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Approximate the conservative first-character set of a node for overlap checks.
 * Returns { wildcard: boolean, chars: Set<string>, classes: Set<string> }.
 */
function makeCharSet(wildcard = false) {
  return { wildcard, chars: new Set(), classes: new Set() };
}

function mergeCharSet(target, src) {
  if (!src) return target;
  if (src.wildcard) {
    target.wildcard = true;
    return target;
  }
  for (const c of src.chars) target.chars.add(c);
  for (const cls of src.classes) target.classes.add(cls);
  return target;
}

function addCharClassToSet(raw, target) {
  // raw is `[...]` (readCharClass already stripped leading `^` only by skipping? Re-parse safely)
  const inner = raw.slice(1, -1);
  if (inner.length === 0) {
    target.wildcard = true;
    return;
  }
  // Treat complex/negated escapes conservatively as wildcard if ambiguous
  if (inner.includes("\\D") || inner.includes("\\W") || inner.includes("\\S")) {
    target.wildcard = true;
    return;
  }
  for (let i = 0; i < inner.length; i++) {
    if (inner[i] === "\\" && i + 1 < inner.length) {
      const esc = inner[i + 1];
      if (esc === "d") {
        target.classes.add("digit");
      } else if (esc === "w") {
        target.classes.add("word");
      } else if (esc === "s") {
        target.classes.add("space");
      } else {
        target.chars.add(esc);
      }
      i++;
      continue;
    }
    if (i + 2 < inner.length && inner[i + 1] === "-") {
      const start = inner.charCodeAt(i);
      const end = inner.charCodeAt(i + 2);
      if (end >= start && end - start <= 128) {
        for (let c = start; c <= end; c++) target.chars.add(String.fromCharCode(c));
        i += 2;
        continue;
      }
    }
    target.chars.add(inner[i]);
  }
}

function isDigitChar(ch) {
  return ch >= "0" && ch <= "9";
}

function isWordChar(ch) {
  return /[A-Za-z0-9_]/.test(ch);
}

function isSpaceChar(ch) {
  return /\s/.test(ch);
}

function charSetsOverlap(a, b) {
  if (a.wildcard || b.wildcard) return true;
  for (const ch of a.chars) {
    if (b.chars.has(ch)) return true;
    if (b.classes.has("digit") && isDigitChar(ch)) return true;
    if (b.classes.has("word") && isWordChar(ch)) return true;
    if (b.classes.has("space") && isSpaceChar(ch)) return true;
  }
  for (const ch of b.chars) {
    if (a.classes.has("digit") && isDigitChar(ch)) return true;
    if (a.classes.has("word") && isWordChar(ch)) return true;
    if (a.classes.has("space") && isSpaceChar(ch)) return true;
  }
  for (const cls of a.classes) {
    if (b.classes.has(cls)) return true;
    if (cls === "digit" && b.classes.has("word")) return true;
    if (cls === "word" && b.classes.has("digit")) return true;
  }
  return false;
}

function extractNodeFirstCharSet(node) {
  const cs = makeCharSet(false);
  if (!node) return cs;
  if (node.type === "atom") {
    if (node.raw === ".") return makeCharSet(true);
    if (node.raw === "^" || node.raw === "$") return cs;
    cs.chars.add(node.raw);
    return cs;
  }
  if (node.type === "escape") {
    if (node.raw === "\\d") cs.classes.add("digit");
    else if (node.raw === "\\w") cs.classes.add("word");
    else if (node.raw === "\\s") cs.classes.add("space");
    else if (node.raw === "\\D" || node.raw === "\\W" || node.raw === "\\S") return makeCharSet(true);
    else if (node.raw.length === 2) cs.chars.add(node.raw[1]);
    else return makeCharSet(true);
    return cs;
  }
  if (node.type === "charClass") {
    if (node.negated) return makeCharSet(true);
    addCharClassToSet(node.raw, cs);
    return cs;
  }
  if (node.type === "group") {
    if (node.isLookaround) return cs;
    for (const br of node.branches) {
      mergeCharSet(cs, extractBranchFirstCharSet(br));
    }
    return cs;
  }
  return makeCharSet(true);
}

function extractBranchFirstCharSet(branch) {
  const cs = makeCharSet(false);
  for (const node of branch) {
    if (node.type === "atom" && (node.raw === "^" || node.raw === "$")) continue;
    if (node.type === "group" && node.isLookaround) continue;
    mergeCharSet(cs, extractNodeFirstCharSet(node));
    if (!isNullableNode(node)) break;
  }
  return cs;
}

function hasOverlappingAlternation(groupNode, checkSelf = true) {
  if (checkSelf && groupNode.branches.length >= 2) {
    const literals = [];
    const firstSets = [];
    const keys = new Set();
    for (const branch of groupNode.branches) {
      const key = branchCanonicalKey(branch);
      if (key && keys.has(key)) return true;
      keys.add(key);

      const lit = extractSimpleLiteral(branch);
      if (lit !== null) literals.push(lit);
      firstSets.push(extractBranchFirstCharSet(branch));
    }

    for (let i = 0; i < literals.length; i++) {
      for (let j = i + 1; j < literals.length; j++) {
        const a = literals[i];
        const b = literals[j];
        if (a === b || a.startsWith(b) || b.startsWith(a)) {
          return true;
        }
      }
    }

    for (let i = 0; i < firstSets.length; i++) {
      for (let j = i + 1; j < firstSets.length; j++) {
        if (charSetsOverlap(firstSets[i], firstSets[j])) {
          return true;
        }
      }
    }
  }

  // Recurse into nested non-lookaround groups inside a repeating group
  // (catches e.g. `(?:(?:a|aa))+$`)
  for (const branch of groupNode.branches) {
    for (const node of branch) {
      if (node.type === "group" && !node.isLookaround) {
        if (hasOverlappingAlternation(node, true)) {
          return true;
        }
      }
    }
  }
  return false;
}

function isMultiVariableQuantifier(q) {
  return Boolean(q && q.min !== q.max && q.max > 1);
}

/**
 * Extract the conservative character set of atoms inside a node (used for
 * trailing/leading variable quantifier overlap checks).
 */
function extractNodeAllCharSet(node) {
  const cs = makeCharSet(false);
  if (!node) return cs;
  if (node.type === "group") {
    if (node.isLookaround) return cs;
    for (const br of node.branches) {
      for (const child of br) {
        mergeCharSet(cs, extractNodeAllCharSet(child));
      }
    }
    return cs;
  }
  return extractNodeFirstCharSet(node);
}

/**
 * Return the charSet of a node's leading variable-repeating portion (if it can
 * trade characters with a preceding variable-repeating node).
 */
function getLeadingVariableCharSet(node) {
  if (!node) return null;
  if (node.type === "atom" && (node.raw === "^" || node.raw === "$")) return null;
  if (node.type === "group" && node.isLookaround) return null;
  if (isMultiVariableQuantifier(node.quantifier)) {
    return node.type === "group" ? extractNodeAllCharSet(node) : extractNodeFirstCharSet(node);
  }
  if (node.type === "group") {
    const cs = makeCharSet(false);
    let found = false;
    for (const br of node.branches) {
      for (const child of br) {
        if (child.type === "atom" && (child.raw === "^" || child.raw === "$")) continue;
        if (child.type === "group" && child.isLookaround) continue;
        const childLeading = getLeadingVariableCharSet(child);
        if (childLeading) {
          mergeCharSet(cs, childLeading);
          found = true;
        }
        if (!isNullableNode(child)) break;
      }
    }
    return found ? cs : null;
  }
  return null;
}

/**
 * Return the charSet of a node's trailing variable-repeating portion (if it can
 * trade characters with a following variable-repeating node).
 */
function getTrailingVariableCharSet(node) {
  if (!node) return null;
  if (node.type === "atom" && (node.raw === "^" || node.raw === "$")) return null;
  if (node.type === "group" && node.isLookaround) return null;
  if (isMultiVariableQuantifier(node.quantifier)) {
    return node.type === "group" ? extractNodeAllCharSet(node) : extractNodeFirstCharSet(node);
  }
  if (node.type === "group") {
    const cs = makeCharSet(false);
    let found = false;
    for (const br of node.branches) {
      for (let i = br.length - 1; i >= 0; i--) {
        const child = br[i];
        if (child.type === "atom" && (child.raw === "^" || child.raw === "$")) continue;
        if (child.type === "group" && child.isLookaround) continue;
        const childTrailing = getTrailingVariableCharSet(child);
        if (childTrailing) {
          mergeCharSet(cs, childTrailing);
          found = true;
        }
        if (!isNullableNode(child)) break;
      }
    }
    return found ? cs : null;
  }
  return null;
}

/**
 * Detect adjacent/consecutive overlapping multi-variable quantifiers in a branch
 * (allowing nullable nodes in between), e.g. `\s+.*\s+$`, `(a+)(a+)(a+)$`, `a*a*...b`.
 */
function branchHasAdjacentQuantifierOverlap(branch) {
  if (!branch || branch.length < 2) return false;
  for (let i = 0; i < branch.length; i++) {
    const left = branch[i];
    const leftTrailing = getTrailingVariableCharSet(left);
    if (!leftTrailing) continue;
    for (let j = i + 1; j < branch.length; j++) {
      const right = branch[j];
      if (right.type === "atom" && (right.raw === "^" || right.raw === "$")) continue;
      if (right.type === "group" && right.isLookaround) continue;
      const rightLeading = getLeadingVariableCharSet(right);
      if (rightLeading && charSetsOverlap(leftTrailing, rightLeading)) {
        return true;
      }
      if (!isNullableNode(right)) break;
    }
  }
  return false;
}

/**
 * Check a regex pattern against the ReDoS gate.
 *
 * Returns:
 *   { status: "ok" | "blocked" | "quarantined", allowed: boolean, reasons: string[] }
 */
export function checkReDoS(pattern, _flags = "", limits = {}) {
  const maxPatternLength = limits.maxPatternLength ?? DEFAULT_REDOS_LIMITS.maxPatternLength;
  if (typeof pattern !== "string") {
    return { status: "quarantined", allowed: false, reasons: ["invalid_pattern_type"] };
  }
  if (pattern.length === 0) {
    return { status: "quarantined", allowed: false, reasons: ["empty_pattern"] };
  }
  if (pattern.length > maxPatternLength) {
    return {
      status: "blocked",
      allowed: false,
      reasons: [`pattern_length_exceeded:${pattern.length}>${maxPatternLength}`],
    };
  }

  const ast = parseRegexStructure(pattern);
  const blockReasons = [];
  const quarantineReasons = [];

  if (ast.backreferences.length > 0) {
    blockReasons.push(`backreference:${ast.backreferences.join(",")}`);
  }

  if (ast.root.some(branchHasAdjacentQuantifierOverlap)) {
    blockReasons.push("adjacent_quantifier_overlap");
  }

  for (const group of ast.allGroups) {
    if (!group.isLookaround && group.branches.some(branchHasAdjacentQuantifierOverlap)) {
      blockReasons.push("adjacent_quantifier_overlap");
    }
    if (!group.isLookaround && isRepeatingQuantifier(group.quantifier)) {
      if (group.branches.some((br) => branchContainsNestedRepeatingRisk(br, group.quantifier))) {
        blockReasons.push("nested_quantifier");
      }
      if (group.branches.some(isNullableBranch)) {
        blockReasons.push("nullable_branch_in_repeat");
      }
      if (hasOverlappingAlternation(group)) {
        quarantineReasons.push("alternation_overlap");
      }
    }
  }

  for (const la of ast.lookarounds) {
    const hasNestedLookaround = la.branches.some(branchContainsLookaround);
    const hasVarQuant = la.branches.some(branchContainsVariableQuantifier);
    if (hasNestedLookaround) {
      blockReasons.push(hasVarQuant ? "variable_nested_lookaround" : "nested_lookaround");
    } else if (isRepeatingQuantifier(la.quantifier) && hasVarQuant) {
      blockReasons.push("quantified_variable_lookaround");
    }
  }

  if (blockReasons.length > 0) {
    return {
      status: "blocked",
      allowed: false,
      reasons: [...new Set(blockReasons)],
    };
  }
  if (quarantineReasons.length > 0) {
    return {
      status: "quarantined",
      allowed: false,
      reasons: [...new Set(quarantineReasons)],
    };
  }
  return { status: "ok", allowed: true, reasons: [] };
}

function validateRegexFlags(flags) {
  const seen = new Set();
  for (const ch of flags) {
    if (!ALLOWED_REGEX_FLAG_SET.has(ch) || seen.has(ch)) {
      return { ok: false, reason: `disallowed_regex_flags:${flags}` };
    }
    seen.add(ch);
  }
  return { ok: true, flags };
}

/**
 * Compile a rule's regex safely, checking flags whitelist, syntax, and ReDoS gate.
 */
function compileRuleRegex(rule, limits) {
  let source;
  let flags;
  if (rule.regex instanceof RegExp) {
    source = rule.regex.source;
    flags = rule.flags !== undefined ? String(rule.flags) : rule.regex.flags;
  } else if (typeof rule.regex === "string") {
    source = rule.regex;
    flags = rule.flags !== undefined ? String(rule.flags) : "g";
  } else {
    return { status: "quarantined", reason: "invalid_regex_type" };
  }

  const flagCheck = validateRegexFlags(flags);
  if (!flagCheck.ok) {
    return { status: "quarantined", reason: flagCheck.reason };
  }

  // Validate syntax first
  let compiled;
  try {
    compiled = new RegExp(source, flags);
  } catch (err) {
    return {
      status: "quarantined",
      reason: `invalid_regex_syntax:${err && err.message ? err.message : String(err)}`,
    };
  }

  // Run ReDoS gate
  const redos = checkReDoS(source, flags, limits);
  if (!redos.allowed) {
    return {
      status: redos.status,
      reason: redos.reasons.join(";"),
    };
  }

  return { status: "ok", source, flags, regex: compiled };
}

function parseSemver(version) {
  const clean = String(version ?? "0").trim().split("+")[0];
  const dashIdx = clean.indexOf("-");
  const coreStr = dashIdx === -1 ? clean : clean.slice(0, dashIdx);
  const preStr = dashIdx === -1 ? "" : clean.slice(dashIdx + 1);
  const core = coreStr.split(".").map((p) => (/^\d+$/.test(p) ? Number(p) : p));
  const prerelease = preStr
    ? preStr.split(".").map((p) => (/^\d+$/.test(p) ? Number(p) : p))
    : [];
  return { core, prerelease };
}

/**
 * Compare two SemVer 2.0.0 version strings (prerelease-aware).
 * Per SemVer 2.0.0: `1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-beta < 1.0.0`.
 * Returns >0 if a > b, <0 if a < b, 0 if equal.
 */
export function comparePackVersions(a, b) {
  const va = parseSemver(a);
  const vb = parseSemver(b);
  const maxCore = Math.max(va.core.length, vb.core.length);
  for (let i = 0; i < maxCore; i++) {
    const xa = va.core[i] ?? 0;
    const xb = vb.core[i] ?? 0;
    if (typeof xa === "number" && typeof xb === "number") {
      if (xa !== xb) return xa - xb;
    } else {
      const cmp = compareCodeUnits(String(xa), String(xb));
      if (cmp !== 0) return cmp;
    }
  }
  const pa = va.prerelease;
  const pb = vb.prerelease;
  if (pa.length === 0 && pb.length === 0) return 0;
  if (pa.length === 0) return 1; // release > prerelease
  if (pb.length === 0) return -1;
  const maxPre = Math.max(pa.length, pb.length);
  for (let i = 0; i < maxPre; i++) {
    if (i >= pa.length) return -1;
    if (i >= pb.length) return 1;
    const xa = pa[i];
    const xb = pb[i];
    const na = typeof xa === "number";
    const nb = typeof xb === "number";
    if (na && nb) {
      if (xa !== xb) return xa - xb;
    } else if (na !== nb) {
      return na ? -1 : 1; // numeric < alphanumeric
    } else {
      const cmp = compareCodeUnits(String(xa), String(xb));
      if (cmp !== 0) return cmp;
    }
  }
  return 0;
}

/**
 * Compute specificity score for execution ordering tie-break.
 * Higher score = more specific / longer pattern.
 */
export function computeRuleSpecificity(rule) {
  const src =
    rule.regex instanceof RegExp ? rule.regex.source : String(rule.regex ?? "");
  // Favor literal length and total pattern length
  const literalCount = src
    .replace(/\\./g, "X")
    .replace(/\[[^\]]*\]/g, "C")
    .replace(/[.*+?^${}()|]/g, "").length;
  return { literalCount, length: src.length };
}

function normalizeAllowlistEntry(entry) {
  let obj;
  if (typeof entry === "string") {
    if (entry.length === 0) return null;
    obj = { value: entry };
  } else if (entry && typeof entry === "object") {
    obj = { ...entry };
  } else {
    return null;
  }

  let hasValidMatcher = false;
  if (obj.value !== undefined) {
    if (typeof obj.value !== "string" || obj.value.length === 0) return null;
    hasValidMatcher = true;
  }
  if (obj.prefix !== undefined) {
    if (typeof obj.prefix !== "string" || obj.prefix.length === 0) return null;
    hasValidMatcher = true;
  }
  if (obj.pattern !== undefined) {
    if (!(obj.pattern instanceof RegExp)) return null;
    // Reject empty/catch-all patterns that match empty string
    if (obj.pattern.test("")) return null;
    hasValidMatcher = true;
  }
  return hasValidMatcher ? obj : null;
}

/**
 * Decide whether a matched value should be masked given allowlist and rule.forceMask.
 * Rule: allowlist wins EXCEPT when `rule.forceMask === true`.
 * Empty `value`/`prefix` entries are strictly ignored (M2 hardening).
 */
export function shouldMaskMatch(value, rule, allowlist = []) {
  if (rule && rule.forceMask === true) return true;
  const text = String(value ?? "");
  for (const rawEntry of allowlist || []) {
    const entry = normalizeAllowlistEntry(rawEntry);
    if (!entry) continue;
    if (entry.type && rule && rule.type && entry.type !== rule.type) continue;
    if (entry.ruleId && rule && rule.id && entry.ruleId !== rule.id) continue;
    if (entry.value !== undefined && entry.value.length > 0 && text === entry.value) return false;
    if (entry.prefix !== undefined && entry.prefix.length > 0 && text.startsWith(entry.prefix)) return false;
    if (entry.pattern instanceof RegExp && entry.pattern.test(text)) return false;
  }
  return true;
}

/**
 * Wrap built-in rules (e.g. `mask-engine.js` `RULES`) into a trusted registry
 * so they bypass the untrusted RulePack ReDoS gate (M3).
 */
export function createTrustedRuleRegistry(builtinRules = [], version = "0.0.0") {
  const list = Array.isArray(builtinRules) ? builtinRules : [];
  return list
    .filter((r) => r && typeof r === "object" && typeof r.id === "string" && r.id.length > 0)
    .map((r, idx) => ({
      ...r,
      priority: typeof r.priority === "number" ? r.priority : idx * 10,
      reversible: r.reversible !== undefined ? Boolean(r.reversible) : true,
      forceMask: Boolean(r.forceMask),
      _meta: {
        source: "builtin",
        trusted: true,
        packId: "builtin:core",
        packVersion: String(version),
        isOfficial: true,
        verificationStatus: "builtin",
        loadIndex: -1,
      },
    }));
}

/**
 * Execute a compiled rule regex against input with an execution budget guard.
 */
export function runRuleWithBudget(rule, input, limits = {}) {
  const maxInputLength = limits.maxInputLength ?? DEFAULT_REDOS_LIMITS.maxInputLength;
  const maxExecMs = limits.maxExecMs ?? DEFAULT_REDOS_LIMITS.maxExecMs;
  const text = String(input ?? "");
  if (text.length > maxInputLength) {
    return {
      ok: false,
      reason: `input_length_exceeded:${text.length}>${maxInputLength}`,
      message: `입력 길이(${text.length.toLocaleString()}자)가 룰팩 안전 실행 한도(${maxInputLength.toLocaleString()}자)를 초과해 검사를 건너뛰었습니다. 텍스트를 나누어 붙여넣어 주세요.`,
      matches: [],
      durationMs: 0,
    };
  }
  const base = rule.compiledRegex || (rule.regex instanceof RegExp ? rule.regex : new RegExp(rule.regex, rule.flags || "g"));
  const flags = base.flags.includes("g") ? base.flags : `${base.flags}g`;
  const re = new RegExp(base.source, flags);
  const t0 = getHighResTimeMs();
  const matches = [];
  let m;
  while ((m = re.exec(text)) !== null) {
    matches.push({ match: m[0], index: m.index });
    if (m[0].length === 0) re.lastIndex++;
    if (getHighResTimeMs() - t0 > maxExecMs) {
      return {
        ok: false,
        reason: `exec_budget_exceeded:${maxExecMs}ms`,
        message: `규칙 실행 시간이 안전 예산(${maxExecMs}ms)을 초과해 중단했습니다.`,
        matches,
        durationMs: getHighResTimeMs() - t0,
      };
    }
  }
  const durationMs = getHighResTimeMs() - t0;
  if (durationMs > maxExecMs) {
    return {
      ok: false,
      reason: `exec_budget_exceeded:${maxExecMs}ms`,
      message: `규칙 실행 시간이 안전 예산(${maxExecMs}ms)을 초과해 중단했습니다.`,
      matches,
      durationMs,
    };
  }
  return { ok: true, reason: null, message: null, matches, durationMs };
}

function isOfficialSigningKey(kid, officialKeyIdSet, officialPublicKeys) {
  if (!kid) return false;
  if (officialKeyIdSet) return officialKeyIdSet.has(kid);
  if (officialPublicKeys) return lookupPublicKey(officialPublicKeys, kid) !== undefined;
  // M3 fail-closed default: without an explicit official key allowlist/map, no key is trusted as official
  return false;
}

/**
 * Verify, filter, and merge an array of RulePacks (optionally on top of trusted built-in rules).
 *
 * @param {Array<object>} packs
 * @param {Record<string, any> | Map<string, any>} publicKeyMap
 * @param {object} [options]
 * @param {object} [options.limits]
 * @param {Array<object>} [options.builtinRules] Trusted built-in rules (bypass ReDoS gate)
 * @param {string} [options.builtinVersion]
 * @param {Array<string> | Set<string>} [options.officialKeyIds] Official signing key IDs allowed to override built-ins
 * @param {Record<string, any> | Map<string, any>} [options.officialPublicKeys] Official public key map allowed to override built-ins
 * @param {boolean} [options.allowUnverifiedCustomRules=false] Opt-in execution for unverified custom packs
 */
export async function verifyAndMergePacks(packs, publicKeyMap = {}, options = {}) {
  const limits = { ...DEFAULT_REDOS_LIMITS, ...(options.limits || {}) };
  const allowUnverifiedCustomRules = Boolean(options.allowUnverifiedCustomRules);
  const officialKeyIdSet = options.officialKeyIds ? new Set(options.officialKeyIds) : null;
  const officialPublicKeys = options.officialPublicKeys || null;
  const warnings = [];
  const blockedPacks = [];
  const quarantinedRules = [];
  const blockedRules = [];
  const heldRules = [];
  const packStatuses = [];
  const allowlist = [];
  const seenAllowlistKeys = new Set();
  const builtinRuleIds = new Set();

  /** @type {Map<string, { rule: object, packId: string, packVersion: string, isOfficial: boolean, isBuiltin: boolean, loadIndex: number }>} */
  const mergedById = new Map();

  // M3: Seed trusted built-in rules directly without feeding them through the untrusted ReDoS gate
  if (Array.isArray(options.builtinRules) && options.builtinRules.length > 0) {
    const trustedRules = createTrustedRuleRegistry(options.builtinRules, options.builtinVersion || "0.0.0");
    for (const rule of trustedRules) {
      builtinRuleIds.add(rule.id);
      mergedById.set(rule.id, {
        rule,
        packId: rule._meta.packId,
        packVersion: rule._meta.packVersion,
        isOfficial: true,
        isBuiltin: true,
        loadIndex: -1,
      });
    }
  }

  const packList = Array.isArray(packs) ? packs : [];

  for (let loadIndex = 0; loadIndex < packList.length; loadIndex++) {
    const pack = packList[loadIndex];
    if (!pack || typeof pack !== "object") {
      warnings.push({ level: "warn", code: "invalid_pack", loadIndex, message: "RulePack must be an object" });
      continue;
    }
    const official = isOfficialPack(pack);
    const packId = String(pack.packId ?? `pack_${loadIndex}`);
    const packVersion = String(pack.packVersion ?? "0.0.0");
    const verification = await verifyPackSignature(pack, publicKeyMap);
    const hasOfficialKey =
      verification.verified &&
      isOfficialSigningKey(verification.kid, officialKeyIdSet, officialPublicKeys);

    const statusEntry = {
      packId,
      packVersion,
      isOfficial: official,
      verificationStatus: verification.status,
      verified: verification.verified,
      reason: verification.reason,
      action: !verification.verified && official
        ? "blocked"
        : verification.verified
          ? "accepted"
          : allowUnverifiedCustomRules
            ? "warned"
            : "held",
    };
    packStatuses.push(statusEntry);

    if (!verification.verified) {
      if (official) {
        blockedPacks.push({ packId, packVersion, reason: verification.reason });
        warnings.push({
          level: "error",
          code: "official_pack_unverified_blocked",
          packId,
          packVersion,
          reason: verification.reason,
        });
        continue;
      }

      // M2: Always ignore allowlist from unverified packs
      if (Array.isArray(pack.allowlist) && pack.allowlist.length > 0) {
        warnings.push({
          level: "warn",
          code: "unverified_pack_allowlist_ignored",
          packId,
          packVersion,
          count: pack.allowlist.length,
        });
      }

      // M1: Hold unverified custom pack rules by default (do not execute regex)
      if (!allowUnverifiedCustomRules) {
        const rawRules = Array.isArray(pack.rules) ? pack.rules : [];
        for (const r of rawRules) {
          heldRules.push({
            packId,
            packVersion,
            ruleId: r && r.id ? r.id : null,
            reason: "unverified_pack_execution_held",
          });
        }
        warnings.push({
          level: "warn",
          code: "custom_pack_unverified_held",
          packId,
          packVersion,
          reason: verification.reason,
          count: rawRules.length,
        });
        continue;
      }

      warnings.push({
        level: "warn",
        code: "custom_pack_unverified",
        packId,
        packVersion,
        reason: verification.reason,
      });
    } else if (Array.isArray(pack.allowlist)) {
      // Collect validated allowlist entries from verified packs only (M2)
      for (const rawEntry of pack.allowlist) {
        const entry = normalizeAllowlistEntry(rawEntry);
        if (!entry) {
          warnings.push({
            level: "warn",
            code: "invalid_allowlist_entry_ignored",
            packId,
            packVersion,
            reason: "empty_or_invalid_allowlist_entry",
          });
          continue;
        }
        const key = canonicalJsonStringify(canonicalizeValue(entry));
        if (!seenAllowlistKeys.has(key)) {
          seenAllowlistKeys.add(key);
          allowlist.push(entry);
        }
      }
    }

    // Validate & merge rules
    const rules = Array.isArray(pack.rules) ? pack.rules : [];
    for (const rawRule of rules) {
      if (!rawRule || typeof rawRule !== "object" || !rawRule.id) {
        quarantinedRules.push({
          packId,
          packVersion,
          ruleId: rawRule && rawRule.id ? rawRule.id : null,
          reason: "missing_rule_id",
        });
        warnings.push({
          level: "warn",
          code: "invalid_rule_quarantined",
          packId,
          reason: "missing_rule_id",
        });
        continue;
      }

      // M3: Only verified official packs signed with an official key may override built-in rules
      if (builtinRuleIds.has(rawRule.id)) {
        if (!verification.verified) {
          warnings.push({
            level: "warn",
            code: "unverified_cannot_override_builtin",
            packId,
            ruleId: rawRule.id,
          });
          continue;
        }
        if (!official || !hasOfficialKey) {
          warnings.push({
            level: "warn",
            code: !official
              ? "custom_cannot_override_builtin"
              : "non_official_key_cannot_override_builtin",
            packId,
            ruleId: rawRule.id,
            kid: verification.kid || null,
          });
          continue;
        }
      }

      const compiled = compileRuleRegex(rawRule, limits);
      if (compiled.status === "blocked") {
        blockedRules.push({
          packId,
          packVersion,
          ruleId: rawRule.id,
          regex: String(rawRule.regex),
          reason: compiled.reason,
        });
        warnings.push({
          level: "error",
          code: "rule_redos_blocked",
          packId,
          ruleId: rawRule.id,
          reason: compiled.reason,
        });
        continue;
      }
      if (compiled.status === "quarantined") {
        quarantinedRules.push({
          packId,
          packVersion,
          ruleId: rawRule.id,
          regex: String(rawRule.regex),
          reason: compiled.reason,
        });
        warnings.push({
          level: "warn",
          code: "rule_quarantined",
          packId,
          ruleId: rawRule.id,
          reason: compiled.reason,
        });
        continue;
      }

      const candidateRule = {
        ...rawRule,
        regex: compiled.source,
        flags: compiled.flags,
        compiledRegex: compiled.regex,
        priority: typeof rawRule.priority === "number" ? rawRule.priority : (typeof pack.priority === "number" ? pack.priority : 100),
        reversible: Boolean(rawRule.reversible),
        forceMask: Boolean(rawRule.forceMask),
        _meta: {
          source: official ? "official" : "custom",
          trusted: verification.verified,
          packId,
          packVersion,
          isOfficial: official,
          verificationStatus: verification.status,
          loadIndex,
        },
      };

      const existing = mergedById.get(rawRule.id);
      if (!existing) {
        mergedById.set(rawRule.id, {
          rule: candidateRule,
          packId,
          packVersion,
          isOfficial: official,
          isBuiltin: false,
          loadIndex,
        });
        continue;
      }

      // Rule 5: reversible conflict ALWAYS resolves to false
      const mergedReversible = existing.rule.reversible && candidateRule.reversible;
      const cmp = comparePackVersions(packVersion, existing.packVersion);

      let takeCandidate = false;
      if (cmp > 0) {
        // Higher packVersion wins
        takeCandidate = true;
      } else if (cmp === 0) {
        // Tie: later-loaded custom pack takes precedence
        const existingIsCustom = !existing.isOfficial;
        const candidateIsCustom = !official;
        if (candidateIsCustom && !existingIsCustom) {
          takeCandidate = true;
        } else if (candidateIsCustom && existingIsCustom && loadIndex > existing.loadIndex) {
          takeCandidate = true;
        } else if (!candidateIsCustom && !existingIsCustom && loadIndex > existing.loadIndex) {
          takeCandidate = true;
        }
      }

      const winner = takeCandidate ? candidateRule : existing.rule;
      winner.reversible = mergedReversible;
      if (takeCandidate) {
        mergedById.set(rawRule.id, {
          rule: winner,
          packId,
          packVersion,
          isOfficial: official,
          isBuiltin: false,
          loadIndex,
        });
      }
    }
  }

  // Rule 3: Execution order = priority asc, specificity/length desc, id asc
  const rules = Array.from(mergedById.values())
    .map((entry) => entry.rule)
    .sort((a, b) => {
      if (a.priority !== b.priority) return a.priority - b.priority;
      const sa = computeRuleSpecificity(a);
      const sb = computeRuleSpecificity(b);
      if (sb.length !== sa.length) return sb.length - sa.length;
      if (sb.literalCount !== sa.literalCount) return sb.literalCount - sa.literalCount;
      return String(a.id).localeCompare(String(b.id));
    });

  return {
    rules,
    builtinRuleIds: Array.from(builtinRuleIds),
    allowlist,
    packStatuses,
    blockedPacks,
    blockedRules,
    quarantinedRules,
    heldRules,
    warnings,
    limits,
    shouldMaskMatch: (value, rule) => shouldMaskMatch(value, rule, allowlist),
  };
}
