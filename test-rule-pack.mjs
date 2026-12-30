import assert from "node:assert/strict";
import { RULES as BUILTIN_RULES } from "./mask-engine.js";
import {
  canonicalJsonStringify,
  canonicalizePackPayload,
  checkReDoS,
  comparePackVersions,
  runRuleWithBudget,
  shouldMaskMatch,
  verifyAndMergePacks,
} from "./rule-pack.js";

function bytesToBase64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

async function generateEd25519KeyPair() {
  return crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
}

async function signPack(pack, privateKey, kid = "key-1") {
  const payload = canonicalizePackPayload(pack);
  const sig = await crypto.subtle.sign(
    { name: "Ed25519" },
    privateKey,
    new TextEncoder().encode(payload)
  );
  return {
    ...pack,
    signature: {
      alg: "Ed25519",
      kid,
      value: bytesToBase64(new Uint8Array(sig)),
    },
  };
}

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`PASS  ${name}`);
}

// --- ReDoS Gate Tests (R-01 ~ R-05) ---

await test("R-01: (a+)+$ blocked", () => {
  const res = checkReDoS("(a+)+$");
  assert.equal(res.status, "blocked");
  assert.equal(res.allowed, false);
  assert.ok(res.reasons.includes("nested_quantifier"));
});

await test("R-02: (\\d+\\s*)+ blocked", () => {
  const res = checkReDoS("(\\d+\\s*)+");
  assert.equal(res.status, "blocked");
  assert.equal(res.allowed, false);
  assert.ok(res.reasons.includes("nested_quantifier"));
});

await test("R-03: (foo|foobar)+ quarantined", () => {
  const res = checkReDoS("(foo|foobar)+");
  assert.equal(res.status, "quarantined");
  assert.equal(res.allowed, false);
  assert.ok(res.reasons.includes("alternation_overlap"));
});

await test("R-04: sk- pattern on 5000-char input passes & executes within budget", () => {
  const pattern = "\\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\\b";
  const gate = checkReDoS(pattern, "g");
  assert.equal(gate.status, "ok");
  assert.equal(gate.allowed, true);

  const input = `${"a".repeat(2500)} sk-proj-AbCdEf0123456789_xyzXYZ ${"b".repeat(2500)}`;
  assert.ok(input.length >= 5000);
  const res = runRuleWithBudget({ regex: pattern, flags: "g" }, input);
  assert.equal(res.ok, true);
  assert.equal(res.matches.length, 1);
  assert.equal(res.matches[0].match, "sk-proj-AbCdEf0123456789_xyzXYZ");
  assert.ok(res.durationMs < 50, `Expected <50ms, got ${res.durationMs}ms`);
});

await test("R-05: phone lookbehind passes & matches normally", () => {
  const pattern = "(?<!\\d)01[016789]-\\d{3,4}-\\d{4}(?!\\d)";
  const gate = checkReDoS(pattern, "g");
  assert.equal(gate.status, "ok");
  assert.equal(gate.allowed, true);

  const input = "연락처 010-1234-5678, 무시 9010-1234-56780";
  const res = runRuleWithBudget({ regex: pattern, flags: "g" }, input);
  assert.equal(res.ok, true);
  assert.equal(res.matches.length, 1);
  assert.equal(res.matches[0].match, "010-1234-5678");
});

// --- Additional ReDoS checks (backref, nested lookaround, length limit) ---

await test("ReDoS extra: backreference & nested variable lookaround & length limit blocked", () => {
  assert.equal(checkReDoS("(\\w+)=\\1").status, "blocked");
  assert.equal(checkReDoS("(?=.*(?<=a+b))foo").status, "blocked");
  assert.equal(checkReDoS("a".repeat(600)).status, "blocked");
});

// --- Ed25519 Signature Verification ---

await test("Signature verification: valid official accepted, tampered official blocked, unverified custom warned", async () => {
  const kp = await generateEd25519KeyPair();
  const publicKeyMap = { "official-key-1": kp.publicKey };

  // Build pack with intentionally unsorted keys to verify canonical JSON ordering
  const officialValidRaw = {
    rules: [
      { id: "r_ok", type: "TEST", regex: "SECRET_[0-9]+", priority: 10, reversible: true },
      { id: "r_bad_redos", type: "BAD", regex: "(a+)+$", priority: 20, reversible: false },
      { id: "r_dup_alt", type: "BAD", regex: "(foo|foobar)+", priority: 30, reversible: false },
      { id: "r_bad_syntax", type: "BAD", regex: "[unclosed", priority: 40, reversible: false },
    ],
    packVersion: "1.0.0",
    priority: 10,
    packId: "official:core",
    schemaVersion: "1.0.0",
  };
  const officialValid = await signPack(officialValidRaw, kp.privateKey, "official-key-1");

  const officialTampered = {
    ...officialValid,
    packId: "official:tampered",
    packVersion: "1.0.1",
  };

  const customUnsigned = {
    schemaVersion: "1.0.0",
    packId: "custom:team",
    packVersion: "1.0.0",
    priority: 50,
    source: "custom",
    rules: [
      { id: "r_custom", type: "CUSTOM", regex: "INTERNAL-[0-9]{4}", priority: 5, reversible: true },
    ],
  };

  const result = await verifyAndMergePacks(
    [officialValid, officialTampered, customUnsigned],
    publicKeyMap
  );

  // Official valid accepted
  const sValid = result.packStatuses.find((p) => p.packId === "official:core");
  assert.equal(sValid.verificationStatus, "verified");
  assert.equal(sValid.action, "accepted");

  // Tampered official blocked
  assert.equal(result.blockedPacks.length, 1);
  assert.equal(result.blockedPacks[0].packId, "official:tampered");

  // Unsigned custom warned & HELD by default (M1 security default)
  const sCustom = result.packStatuses.find((p) => p.packId === "custom:team");
  assert.equal(sCustom.verificationStatus, "unverified");
  assert.equal(sCustom.action, "held");
  assert.equal(result.heldRules.length, 1);
  assert.equal(result.heldRules[0].ruleId, "r_custom");
  assert.ok(result.warnings.some((w) => w.code === "custom_pack_unverified_held"));

  // Rule outcomes inside valid official pack (r_custom is NOT executed by default)
  assert.deepEqual(
    result.rules.map((r) => r.id),
    ["r_ok"]
  );
  assert.ok(result.blockedRules.some((r) => r.ruleId === "r_bad_redos"));
  assert.ok(result.quarantinedRules.some((r) => r.ruleId === "r_dup_alt"));
  assert.ok(result.quarantinedRules.some((r) => r.ruleId === "r_bad_syntax"));

  // Explicit opt-in allows unverified custom pack merge with warning
  const optedIn = await verifyAndMergePacks(
    [officialValid, officialTampered, customUnsigned],
    publicKeyMap,
    { allowUnverifiedCustomRules: true }
  );
  assert.deepEqual(
    optedIn.rules.map((r) => r.id),
    ["r_custom", "r_ok"]
  );
  assert.equal(
    optedIn.packStatuses.find((p) => p.packId === "custom:team").action,
    "warned"
  );
});

// --- Merge Conflicts, Ordering, Allowlist & forceMask ---

await test("Merge conflicts: version wins, tie favors later custom, reversible=false wins, priority/specificity order, allowlist vs forceMask", async () => {
  const kp = await generateEd25519KeyPair();
  const publicKeyMap = { "k1": kp.publicKey };

  const packV1 = await signPack(
    {
      schemaVersion: "1.0.0",
      packId: "official:base",
      packVersion: "1.9.0",
      priority: 10,
      rules: [
        { id: "shared_ver", type: "TOKEN", regex: "V1_[0-9]+", priority: 10, reversible: true },
        { id: "shared_tie", type: "TOKEN", regex: "OFF_[0-9]+", priority: 20, reversible: true },
        { id: "short_rule", type: "TOKEN", regex: "TOK_[0-9]+", priority: 30, reversible: false },
        { id: "long_rule", type: "TOKEN", regex: "TOK_LONG_SPEC_[0-9]{4}", priority: 30, reversible: false },
      ],
      allowlist: ["ALLOW_ME", { value: "FORCE_ME", type: "SECRET" }],
    },
    kp.privateKey,
    "k1"
  );

  // Higher semver (1.10.0 > 1.9.0) & reversible=false conflict
  const packV10 = await signPack(
    {
      schemaVersion: "1.0.0",
      packId: "official:patch",
      packVersion: "1.10.0",
      priority: 10,
      rules: [
        { id: "shared_ver", type: "TOKEN", regex: "V10_[0-9]+", priority: 10, reversible: false },
        { id: "shared_tie", type: "TOKEN", regex: "OFF_TIE_[0-9]+", priority: 20, reversible: true },
        { id: "normal_allow", type: "SECRET", regex: "ALLOW_ME", priority: 40, reversible: true, forceMask: false },
        { id: "forced_mask", type: "SECRET", regex: "FORCE_ME", priority: 40, reversible: true, forceMask: true },
      ],
    },
    kp.privateKey,
    "k1"
  );

  // Same packVersion as packV10 (1.10.0), loaded later, signed custom -> wins tie for shared_tie
  const customTie = await signPack(
    {
      schemaVersion: "1.0.0",
      packId: "custom:override",
      packVersion: "1.10.0",
      priority: 10,
      source: "custom",
      rules: [
        { id: "shared_tie", type: "TOKEN", regex: "CUSTOM_TIE_[0-9]+", priority: 20, reversible: false },
      ],
    },
    kp.privateKey,
    "k1"
  );

  const merged = await verifyAndMergePacks([packV1, packV10, customTie], publicKeyMap);

  const sharedVer = merged.rules.find((r) => r.id === "shared_ver");
  assert.equal(sharedVer.regex, "V10_[0-9]+");
  assert.equal(sharedVer.reversible, false);

  const sharedTie = merged.rules.find((r) => r.id === "shared_tie");
  assert.equal(sharedTie.regex, "CUSTOM_TIE_[0-9]+");
  assert.equal(sharedTie.reversible, false);

  // Priority asc, then specificity/length desc: long_rule must precede short_rule
  const idxLong = merged.rules.findIndex((r) => r.id === "long_rule");
  const idxShort = merged.rules.findIndex((r) => r.id === "short_rule");
  assert.ok(idxLong !== -1 && idxShort !== -1 && idxLong < idxShort);

  // Allowlist vs forceMask
  const normalAllowRule = merged.rules.find((r) => r.id === "normal_allow");
  const forcedMaskRule = merged.rules.find((r) => r.id === "forced_mask");
  assert.equal(merged.shouldMaskMatch("ALLOW_ME", normalAllowRule), false);
  assert.equal(shouldMaskMatch("FORCE_ME", forcedMaskRule, merged.allowlist), true);
});

// --- M1 Regression: ReDoS bypasses & unverified pack regex hold ---

await test("M1: (?:a|a?)+$, (?:|a)+, (?:a|aa)+$, (\\w|[a-z])+ rejected & unverified held", () => {
  const bypass1 = checkReDoS("(?:a|a?)+$");
  assert.equal(bypass1.allowed, false);
  assert.equal(bypass1.status, "blocked");
  assert.ok(bypass1.reasons.includes("nullable_branch_in_repeat"));

  const bypass2 = checkReDoS("(?:|a)+");
  assert.equal(bypass2.allowed, false);
  assert.equal(bypass2.status, "blocked");

  const bypass3 = checkReDoS("(?:a|aa)+$");
  assert.equal(bypass3.allowed, false);
  assert.equal(bypass3.status, "quarantined");
  assert.ok(bypass3.reasons.includes("alternation_overlap"));

  const bypass4 = checkReDoS("(\\w|[a-z])+");
  assert.equal(bypass4.allowed, false);
  assert.equal(bypass4.status, "quarantined");
  assert.ok(bypass4.reasons.includes("alternation_overlap"));

  // Disjoint alternation under repeat should still pass
  assert.equal(checkReDoS("(?:ab|cd)+").allowed, true);
});

await test("M1 v2: adjacent overlapping quantifiers & nested group alternation overlap rejected", () => {
  const adj1 = checkReDoS("\\s+.*\\s+$");
  assert.equal(adj1.allowed, false);
  assert.equal(adj1.status, "blocked");
  assert.ok(adj1.reasons.includes("adjacent_quantifier_overlap"));

  const adj2 = checkReDoS("(a+)(a+)(a+)$");
  assert.equal(adj2.allowed, false);
  assert.equal(adj2.status, "blocked");
  assert.ok(adj2.reasons.includes("adjacent_quantifier_overlap"));

  const nestedAlt = checkReDoS("(?:(?:a|aa))+$");
  assert.equal(nestedAlt.allowed, false);
  assert.equal(nestedAlt.status, "quarantined");
  assert.ok(nestedAlt.reasons.includes("alternation_overlap"));

  const adj3 = checkReDoS("a*a*a*a*a*a*a*a*a*a*b");
  assert.equal(adj3.allowed, false);
  assert.equal(adj3.status, "blocked");
  assert.ok(adj3.reasons.includes("adjacent_quantifier_overlap"));

  // Disjoint adjacent variable quantifiers should still pass
  assert.equal(checkReDoS("\\w+\\s+\\w+").allowed, true);
  assert.equal(checkReDoS("a+\\s*b+").allowed, true);
});

// --- M2 Regression: allowlist bypass prevention ---

await test("M2: unverified pack allowlist ignored & empty prefix/value/pattern rejected", async () => {
  const kp = await generateEd25519KeyPair();
  const publicKeyMap = { k1: kp.publicKey };

  const unsignedBypass = {
    schemaVersion: "1.0.0",
    packId: "custom:evil",
    packVersion: "1.0.0",
    source: "custom",
    allowlist: [{ prefix: "" }, { value: "" }, "VALID_LOOKING"],
    rules: [{ id: "r_evil", type: "TEST", regex: "(?:a|a?)+$", priority: 10 }],
  };

  const signedWithEmptyPrefix = await signPack(
    {
      schemaVersion: "1.0.0",
      packId: "official:allow",
      packVersion: "1.0.0",
      allowlist: [{ prefix: "" }, { value: "" }, { prefix: "SAFE_" }],
      rules: [],
    },
    kp.privateKey,
    "k1"
  );

  const res = await verifyAndMergePacks([unsignedBypass, signedWithEmptyPrefix], publicKeyMap);
  assert.ok(res.warnings.some((w) => w.code === "unverified_pack_allowlist_ignored"));
  assert.ok(res.warnings.some((w) => w.code === "invalid_allowlist_entry_ignored"));
  assert.equal(res.allowlist.length, 1);
  assert.equal(res.allowlist[0].prefix, "SAFE_");

  // Unverified evil regex must be held, not executed
  assert.equal(res.heldRules.length, 1);
  assert.equal(res.rules.length, 0);

  // Direct shouldMaskMatch guard against empty prefix/value/empty regex
  const dummyRule = { id: "r1", type: "SECRET", forceMask: false };
  assert.equal(shouldMaskMatch("my-secret", dummyRule, [{ prefix: "" }]), true);
  assert.equal(shouldMaskMatch("my-secret", dummyRule, [{ value: "" }]), true);
  assert.equal(shouldMaskMatch("my-secret", dummyRule, [{ pattern: /(?:)/ }]), true);
  assert.equal(shouldMaskMatch("SAFE_demo", dummyRule, res.allowlist), false);
});

// --- M3 Regression: Built-in trusted registry separation ---

await test("M3: built-in 13 rules bypass untrusted ReDoS gate & unverified cannot override", async () => {
  const unsignedOverride = {
    schemaVersion: "1.0.0",
    packId: "custom:spoof",
    packVersion: "9.9.9",
    source: "custom",
    rules: [
      { id: "key_value_secret", type: "SECRET", regex: "NEVER_MATCH", priority: 1 },
    ],
  };

  const res = await verifyAndMergePacks([unsignedOverride], {}, {
    builtinRules: BUILTIN_RULES,
    builtinVersion: "0.2.0",
    allowUnverifiedCustomRules: true,
  });

  assert.equal(res.builtinRuleIds.length, BUILTIN_RULES.length);
  assert.ok(res.builtinRuleIds.includes("key_value_secret"));
  assert.ok(res.builtinRuleIds.includes("key_value_secret_ko"));
  assert.ok(res.builtinRuleIds.includes("card"));
  assert.ok(res.builtinRuleIds.includes("email"));
  assert.equal(res.blockedRules.length, 0);
  assert.ok(res.warnings.some((w) => w.code === "unverified_cannot_override_builtin"));
  assert.equal(
    res.rules.find((r) => r.id === "key_value_secret")._meta.source,
    "builtin"
  );

  // Fixed-length repetition (card-style) passes checkReDoS
  assert.equal(checkReDoS("\\b(?:\\d{4}[- ]?){3}\\d{4}\\b").allowed, true);
});

await test("M3 strict: signed custom pack & non-official-key pack cannot override built-in IDs; official key can", async () => {
  const officialKp = await generateEd25519KeyPair();
  const customKp = await generateEd25519KeyPair();
  const publicKeyMap = {
    "official-k1": officialKp.publicKey,
    "custom-k1": customKp.publicKey,
  };

  // 1) Verified custom pack (even signed with official key) MUST NOT override built-in IDs,
  //    but may still add new custom rules.
  const signedCustom = await signPack(
    {
      schemaVersion: "1.0.0",
      packId: "custom:verified-override",
      packVersion: "9.9.9",
      source: "custom",
      rules: [
        { id: "key_value_secret", type: "SECRET", regex: "NEVER_MATCH_CUSTOM", priority: 1 },
        { id: "email", type: "EMAIL", regex: "NEVER_MATCH_EMAIL", priority: 1 },
        { id: "custom_extra", type: "CUSTOM", regex: "CUST_[0-9]{4}", priority: 50 },
      ],
    },
    officialKp.privateKey,
    "official-k1"
  );

  // 2) Pack claiming to be official, signed with a non-official key MUST NOT override built-in IDs
  const fakeOfficial = await signPack(
    {
      schemaVersion: "1.0.0",
      packId: "official:spoof-key",
      packVersion: "9.9.9",
      source: "official",
      rules: [
        { id: "card", type: "CARD", regex: "NEVER_MATCH_CARD", priority: 1 },
      ],
    },
    customKp.privateKey,
    "custom-k1"
  );

  const resBlocked = await verifyAndMergePacks([signedCustom, fakeOfficial], publicKeyMap, {
    builtinRules: BUILTIN_RULES,
    builtinVersion: "0.2.0",
    officialKeyIds: ["official-k1"],
  });

  // Built-in rules remain completely untouched
  assert.equal(
    resBlocked.rules.find((r) => r.id === "key_value_secret")._meta.source,
    "builtin"
  );
  assert.equal(
    resBlocked.rules.find((r) => r.id === "email")._meta.source,
    "builtin"
  );
  assert.equal(
    resBlocked.rules.find((r) => r.id === "card")._meta.source,
    "builtin"
  );
  // New non-builtin rule from verified custom pack is still allowed
  assert.equal(
    resBlocked.rules.find((r) => r.id === "custom_extra")._meta.source,
    "custom"
  );
  // Proper warning codes recorded
  assert.ok(
    resBlocked.warnings.some(
      (w) => w.code === "custom_cannot_override_builtin" && w.ruleId === "key_value_secret"
    )
  );
  assert.ok(
    resBlocked.warnings.some(
      (w) => w.code === "custom_cannot_override_builtin" && w.ruleId === "email"
    )
  );
  assert.ok(
    resBlocked.warnings.some(
      (w) => w.code === "non_official_key_cannot_override_builtin" && w.ruleId === "card"
    )
  );

  // 3) Verified official pack signed with an official key CAN override built-in ID
  const validOfficialUpdate = await signPack(
    {
      schemaVersion: "1.0.0",
      packId: "official:core-patch",
      packVersion: "1.0.0",
      source: "official",
      rules: [
        { id: "email", type: "EMAIL", regex: "OFFICIAL_EMAIL_[a-z]+", priority: 10 },
      ],
    },
    officialKp.privateKey,
    "official-k1"
  );

  const resAllowed = await verifyAndMergePacks([signedCustom, validOfficialUpdate], publicKeyMap, {
    builtinRules: BUILTIN_RULES,
    builtinVersion: "0.2.0",
    officialKeyIds: ["official-k1"],
  });

  const emailRule = resAllowed.rules.find((r) => r.id === "email");
  assert.equal(emailRule._meta.source, "official");
  assert.equal(emailRule.regex, "OFFICIAL_EMAIL_[a-z]+");
  // key_value_secret is still builtin (custom pack still blocked)
  assert.equal(
    resAllowed.rules.find((r) => r.id === "key_value_secret")._meta.source,
    "builtin"
  );

  // 4) Fail-closed default: when officialKeyIds & officialPublicKeys are omitted,
  //    even a valid signed pack claiming source="official" MUST NOT override built-in IDs
  const resFailClosed = await verifyAndMergePacks([fakeOfficial], publicKeyMap, {
    builtinRules: BUILTIN_RULES,
    builtinVersion: "0.2.0",
  });
  assert.equal(
    resFailClosed.rules.find((r) => r.id === "card")._meta.source,
    "builtin"
  );
  assert.ok(
    resFailClosed.warnings.some(
      (w) => w.code === "non_official_key_cannot_override_builtin" && w.ruleId === "card"
    )
  );
});

// --- Minor Regression: __proto__, JCS integer key order, semver prerelease, flags whitelist, 100k UX ---

await test("Minor: __proto__ preserved, JCS integer keys, semver prerelease, flags whitelist, 100k UX", async () => {
  // 1) __proto__ preserved
  const objWithProto = JSON.parse('{"b":1,"__proto__":{"polluted":false},"a":2}');
  const canon = canonicalizePackPayload(objWithProto);
  assert.equal(canon, '{"__proto__":{"polluted":false},"a":2,"b":1}');

  // 2) JCS UTF-16 code-unit sorting for integer keys ("10" < "2")
  assert.equal(canonicalJsonStringify({ 2: "two", 10: "ten", a: "a" }), '{"10":"ten","2":"two","a":"a"}');

  // 3) SemVer 2.0.0 prerelease ordering
  assert.ok(comparePackVersions("1.0.0-alpha", "1.0.0") < 0);
  assert.ok(comparePackVersions("1.0.0-alpha", "1.0.0-alpha.1") < 0);
  assert.ok(comparePackVersions("1.0.0-alpha.1", "1.0.0-beta") < 0);
  assert.ok(comparePackVersions("1.0.0-beta.2", "1.0.0-beta.11") < 0);
  assert.ok(comparePackVersions("1.0.0-rc.1", "1.0.0") < 0);
  assert.equal(comparePackVersions("1.0.0+build.1", "1.0.0+build.2"), 0);

  // 4) flags whitelist
  const kp = await generateEd25519KeyPair();
  const packBadFlags = await signPack(
    {
      schemaVersion: "1.0.0",
      packId: "official:flags",
      packVersion: "1.0.0",
      rules: [
        { id: "r_flag_y", type: "TEST", regex: "abc", flags: "gy" },
        { id: "r_flag_dup", type: "TEST", regex: "abc", flags: "gg" },
        { id: "r_flag_ok", type: "TEST", regex: "abc", flags: "gim" },
      ],
    },
    kp.privateKey,
    "k1"
  );
  const flagRes = await verifyAndMergePacks([packBadFlags], { k1: kp.publicKey });
  assert.deepEqual(flagRes.rules.map((r) => r.id), ["r_flag_ok"]);
  assert.equal(flagRes.quarantinedRules.length, 2);
  assert.ok(flagRes.quarantinedRules.every((r) => r.reason.startsWith("disallowed_regex_flags:")));

  // 5) 100k+ input UX message
  const overRes = runRuleWithBudget({ regex: "abc", flags: "g" }, "x".repeat(100_001));
  assert.equal(overRes.ok, false);
  assert.ok(overRes.reason.startsWith("input_length_exceeded:"));
  assert.ok(overRes.message && overRes.message.includes("100,000"));
});

console.log(`\nALL PASSED: ${passed}/${passed}`);
