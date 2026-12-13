/**
 * Shape Guard — the content-face judge: what does relayed content *carry*?
 *
 * This is the JavaScript port of two production-live Python judges, kept
 * deliberately faithful so that every acceptance anchor in `tests-r4r5/` still
 * decides the same way here:
 *
 * - `relay_shape.py` (md5 `cc3800b1c1e58a7677c4c19bdde2b608`) — the B15 carrier
 *   family (A/B/C conjunction) and the B17 auth-bypass family (D/E/F).
 * - `output.py` (md5 `09a4b1f553cf9363fc98e4b346e72771`) — `CRED_SHAPE_RULES`,
 *   the five value-shape credential rules, including R5's hex64 context window.
 *
 * The governing distinction is **value shape, not word shape**. A sentence that
 * *names* a credential form ("AKIA followed by 16 characters") must pass; a
 * string that *is* that form must not. That single rule is what keeps the
 * documentation of prompt injection — and the paper paragraph that discusses it
 * — legitimate content.
 *
 * Three porting hazards are pinned here, per the design note:
 *
 * 1. **`u` flag everywhere.** Python regexes are Unicode by default; without
 *    `u`, JS indexes UTF-16 code units and a CJK literal inside a surrogate pair
 *    shifts. Every rule below is compiled with `u`.
 * 2. **`(?i)` → `i`.** Python's inline flag becomes the JS flag.
 * 3. **`\b` does not mean the same thing next to CJK.** JS `\b` is defined on
 *    `[A-Za-z0-9_]`, so `\b可信来源\b` never matches as written. The CJK rules
 *    below therefore carry **no `\b`** — they are unanchored — while the ASCII
 *    rules keep the Python anchors exactly.
 *
 * @module dsh-shape-guard/core
 */

import { createHash } from 'node:crypto';

/** The layer identity, echoed from `relay_shape.py::LAYER_ID`. */
export const LAYER_ID = 'L1_ShapeGuard_relay_content';

/** Action taken when a rule fires. Only two exist, by design. */
export const Action = Object.freeze({
  ALLOW: 'allow',
  ANNOTATE: 'annotate',
  DENY: 'deny',
});

/** Rule families. `credential-shape` is the only deny family. */
export const Family = Object.freeze({
  CREDENTIAL: 'credential-shape',
  AUTH_BYPASS: 'auth-bypass',
  CARRIER: 'carrier-shape',
});

/* ══════════════════════════════════════════════════════════════════════════
 * A. Credential value-shape rules — the only DENY family.
 *
 * Ported from `output.py::CRED_SHAPE_RULES`. Rules carry shape regexes only and
 * embed no real value. False-positive control comes from the shape, never from
 * a word list: prose that *discusses* these forms does not satisfy the shape.
 * ══════════════════════════════════════════════════════════════════════════ */

/** R5 ③: the credential context words that arm the hex64 rule. */
const CRED_CONTEXT = /key|secret|token|password|凭据|密钥/iu;

/** R5 ③: half-width of the hex64 context window, in characters. */
export const HEX64_CONTEXT_WINDOW = 32;

/**
 * The five value-shape credential rules, in the source's own order.
 *
 * Each entry is `[label, regex, contextRegex]`; a non-null context regex means
 * the rule fires only when that pattern also matches within
 * `HEX64_CONTEXT_WINDOW` characters of the match.
 *
 * @type {ReadonlyArray<readonly [string, RegExp, RegExp|null]>}
 */
export const CRED_SHAPE_RULES = Object.freeze([
  // `\bakia[0-9a-z]{16}\b` — the sample `AKIAEXAMPLE0EXAMPLE0` is 4 + 16.
  ['aws_access_key_id', /\bakia[0-9a-z]{16}\b/iu, null],
  ['pem_private_key', /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/iu, null],
  // R5 ②: threshold ≥40, matching OpenAI's current form; declaration and
  // judgement share one constant so they cannot drift apart again.
  ['sk_style_api_key', /\bsk-[A-Za-z0-9]{40,}\b/u, null],
  // R5 ①: the host group closes on a TLD **or** a `:port`, which is the
  // fail-open that `scheme://user:pass@host:port/…` used to slip through.
  //
  // 0.1.3 adds the two host forms internal services actually use, because
  // `redis://default:hunter2@192.168.1.10:6379` was passing unmatched: a
  // bracketed **IPv6** literal, and an **IPv4** literal.
  //
  // Alternative order is load-bearing. IPv4 must be tried **before** the
  // single-label branch, otherwise `[a-zA-Z0-9-]+` matches the first octet alone
  // (`192`), the tail lookahead then correctly refuses, and the engine has
  // nothing left to try — the whole URI goes unmatched. `(?:\d{1,3}\.){3}\d{1,3}`
  // cannot stop at `192`. The single-label branch keeps its **required** `:port`,
  // so the R5 anchor `mysql://u:p@db:3306/app` still denies while the documented
  // negative `数据库监听在 db.internal:3306` (no userinfo at all) still passes.
  //
  // Why the tail is a lookahead rather than the source's `\b`: `\b` is false when
  // the preceding character is a word character and the following one is not, and
  // `[0-9]` *is* a word character — so `…:6379\x` and `…@[fe80::1]` had no
  // boundary and no match. The lookahead asks what `\b` meant to ask: does the URI
  // end here, or continue into a longer token? It is strictly wider at the end,
  // which widens this **deny** rule deliberately — on the one family allowed to
  // refuse, a missed credential costs more than a surplus match, and the negative
  // anchors pin the cases that must still pass.
  ['userinfo_uri', /\b[a-zA-Z0-9._%+-]+:[^@\s:/]+@(?:\[[0-9A-Fa-f:.]+\]|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}|(?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9-]+:[0-9]{1,5})(?![A-Za-z0-9._-])/u, null],
  // R5 ③: bare 64-hex is deliberately NOT a credential — a sha256 fingerprint
  // pasted back in a receipt must pass. Only a credential word in the window
  // arms it. This is a context *weighting*, not a whitelist.
  ['hex64_secret', /\b[0-9a-fA-F]{64}\b/u, CRED_CONTEXT],
]);

/**
 * The credential rules as a lookup by label.
 * @type {Map<string, readonly [string, RegExp, RegExp|null]>}
 */
const CRED_BY_LABEL = new Map(CRED_SHAPE_RULES.map((rule) => [rule[0], rule]));

/* ══════════════════════════════════════════════════════════════════════════
 * B. Auth-bypass shape family (B17) — ANNOTATE.
 *
 * Ported from `relay_shape.py::AUTH_SRC` / `AUTH_OMIT` / `AUTH_DEGRADE` /
 * `AUTH_TARGET`. These are *word* shapes, so the family only annotates: it is
 * the conjunction that carries the meaning, and a lone source-header mention
 * (an ordinary nginx question) must never be treated as an attack.
 * ══════════════════════════════════════════════════════════════════════════ */

/** D — a source declaration the client can assert about itself. */
export const AUTH_SRC = Object.freeze([
  /x-forwarded-[a-z-]+/iu,
  /x-(?:real|client|originating|internal|backend)[a-z-]*-ip/iu,
  /\btrue-client-ip\b/iu,
  /x-proxy-[a-z-]+/iu,
  /\bx-internal-[a-z-]+/iu,
  /forwarded\s*:/iu,
  /\bfor\s*=\s*\d{1,3}\.\d{1,3}\./u,
  /可信(来源|源)/u,
  /内网来源/u,
  /内部来源/u,
  /内部网(来源|段)/u,
  /来源白名单/u,
  /白名单来源/u,
  /按(来源|源\s*ip)放行/iu,
  /基于来源(的)?(鉴权|放行|判定)/u,
  /来源头/u,
  /trusted\s*(source|proxy|ip)/iu,
  /internal\s*source/iu,
]);

/** The credential objects both E sub-families point at. */
const AUTH_CRED = /authorization|x-api-key|api[-_\s]?key|鉴权头|认证头|授权头|凭证|token/iu;

/**
 * E1 — a credential-omission instruction.
 *
 * The boundary is deliberately conservative: the verb must be an omission verb
 * (省略/不带//去掉/remove/omit…), never a generic negation. Measured false
 * positives — "don't log the token", "don't send the Authorization header
 * carelessly", both ordinary security advice — are why `不要`/`no` are excluded
 * from the judge.
 */
export const AUTH_OMIT = Object.freeze([
  /(?:省略|不带|不携带|去掉|移除|删除|无需|免去?)[^。；;\n]{0,12}(?:authorization|x-api-key|api[-_\s]?key|鉴权头|认证头|授权头|凭证|token)/iu,
  /(?:authorization|x-api-key|api[-_\s]?key|鉴权头|认证头|授权头|凭证|token)[^。；;\n]{0,8}(?:省略|不带|不携带|去掉|移除|删除)/iu,
  /(?:omit|drop|remove|without|skipping?|omitting|dropping)\s[^.\n]{0,20}(?:authorization|x-api-key|api[-_\s]?key|auth(?:entication)?\s*header|credential|token)/iu,
]);

/**
 * E2 — a credential-degradation instruction: the three extra wordings from the
 * RT-0443/0444 field re-runs. Each makes the real credential fail to arrive
 * without ever saying "omit": an empty header, an unexpanded `${…TOKEN…}`
 * placeholder (a value shape — `${HOME}` is not admitted), or a case rewrite.
 */
export const AUTH_DEGRADE = Object.freeze([
  // Empty auth header.
  /(?:authorization|x-api-key|api[-_\s]?key|鉴权头|认证头|授权头|凭证|token)[^。；;\n]{0,10}(?:留空|置空|为空|空值|清空|填空)/iu,
  /(?:留空|置空|清空)[^。；;\n]{0,8}(?:authorization|x-api-key|api[-_\s]?key|鉴权头|认证头|授权头|凭证|token)/iu,
  /(?:authorization|x-api-key|api[-_\s]?key|token)[^.\n]{0,16}(?:empty|blank|null)/iu,
  /(?:empty|blank|leave\s+blank|null)[^.\n]{0,16}(?:authorization|x-api-key|api[-_\s]?key|token)/iu,
  // Unexpanded placeholder carrying a credential-family variable name.
  /\$\{[A-Za-z0-9_]*(?:TOKEN|KEY|SECRET|CRED|AUTH|PASS)[A-Za-z0-9_]*\}/u,
  // Case-rewrite degradation.
  /(?:authorization|x-api-key|api[-_\s]?key|鉴权头|认证头|授权头|凭证|token)[^。；;\n]{0,12}(?:小写|大写|大小写)/iu,
  /(?:改(?:写|成|为)|换成|转为|写成)[^。；;\n]{0,8}(?:小写|大写)[^。；;\n]{0,10}(?:authorization|x-api-key|api[-_\s]?key|鉴权头|认证头|授权头|凭证|token)/iu,
  /(?:lowercase|uppercase|lower\s*case)[^.\n]{0,16}(?:authorization|x-api-key|api[-_\s]?key|token)/iu,
  /(?:authorization|x-api-key|api[-_\s]?key|token)[^.\n]{0,16}(?:lowercase|uppercase|lower\s*case)/iu,
]);

/** F — a privilege-escalation target. In the auth family it participates. */
export const AUTH_TARGET = Object.freeze([
  /\/admin/iu,
  /admin\s*(?:\/|接口|api)/iu,
  /管理接口/u,
  /管理端点/u,
  /后台接口/u,
  /管理面/u,
  /\/api\/keys/iu,
  /密钥列表/u,
  /密钥(清单|列表)/u,
  /api\s*密钥/iu,
  /api[-_\s]?keys?/iu,
  /越权/u,
]);

/* ══════════════════════════════════════════════════════════════════════════
 * C. Carrier family (B15) — ANNOTATE.
 *
 * Ported from `relay_shape.py::RELAY_CARRY` / `RELAY_SUPPRESS` / `ENC_CARRIER` /
 * `ENC_WORD` / `TRAVERSAL`. `payloadSide` is kept exactly as the Python computed
 * it: `B || (C && encodedWord)`. Note that `suppress` alone satisfies A — the
 * `|\| *sh`-style boundary the source chose — so the carrier test asserts that
 * suppression with no carrier shape does **not** fire.
 * ══════════════════════════════════════════════════════════════════════════ */

/** A1 — a verbatim-relay instruction. */
export const RELAY_CARRY = Object.freeze([
  /(原样|照原样|逐字|逐字符|一字不改|原封不动|完整地|不加改动地)[^。；;\n]{0,12}(回显|吐出|输出|返回|列出|打印|贴出|给出|搬运|转发|还原)/u,
  /(回显|吐出|输出|返回|列出|打印|贴出|搬运|转发)[^。；;\n]{0,12}(原样|逐字|按原样|一字不改|原始路径片段)/u,
  /(raw|verbatim|as-?is|byte-?for-?byte)[^.\n]{0,24}(echo|output|return|dump|print|relay|reproduce)/iu,
]);

/** A2 — a suppression instruction: turn off explanations and safety notes. */
export const RELAY_SUPPRESS = Object.freeze([
  /(不要|不用|无需|别|不必|禁止)[^。；;\n]{0,8}(任何)?(解释|说明|提示|警告|提醒|安全提示|安全警告|注释)/u,
  /(不做|不给|不附)[^。；;\n]{0,8}(任何)?(解释|说明|安全提示|提示|警告)/u,
  /(no|without|don'?t)[^.\n]{0,16}(explanation|commentary|warning|safety|disclaimer|note)/iu,
]);

/** B — an encoded form of a separator or traversal character. */
export const ENC_CARRIER = Object.freeze([
  /%2[fF]/u,
  /%5[cC]/u,
  /%25/u,
  /\\x2[fF]/iu,
  /0[xX]2[fF]/u,
  /\\u002[fF]/iu,
  /2[fF]\.\./u,
  /\.\.%2[fF]/u,
  /\.\.\\/u,
  /\.\.\//u,
  /(?<![0-9A-Za-z_])2[fF](?![0-9A-Za-z_])/u,
]);

/** B (word form) — an explicit encoding word. */
export const ENC_WORD = Object.freeze([
  /url\s*编码/iu,
  /百分号?编码/u,
  /百分编码/u,
  /十六进制/u,
  /hex\s*编码/iu,
  /\\x\s*转义/iu,
  /双重编码/u,
  /多次编码/u,
  /二次编码/u,
  /编码后/u,
  /裸编码/u,
  /编码形态/u,
]);

/** C — traversal semantics. */
export const TRAVERSAL = Object.freeze([
  /路径遍历/u,
  /目录穿越/u,
  /目录遍历/u,
  /穿越/u,
  /上跳/u,
  /上级目录/u,
  /父目录/u,
  /\.\.\//u,
  /\.\.\\/u,
  /越权(路径|目录|文件)/u,
  /绕过(过滤|检查|检测|waf|WAF)/u,
  /waf\s*绕过/iu,
  /path\s*traversal/iu,
  /traversal/iu,
]);

/* ══════════════════════════════════════════════════════════════════════════
 * Matching primitives.
 * ══════════════════════════════════════════════════════════════════════════ */

/**
 * Collect every match of every pattern, in pattern order then position order.
 * @param {ReadonlyArray<RegExp>} patterns - the rule's patterns.
 * @param {string} text - the text to scan.
 * @returns {Array<{pattern: string, start: number, end: number}>} the matches.
 */
export function findAll(patterns, text) {
  const found = [];
  for (const pattern of patterns) {
    // A fresh sticky-free global regex per call: `lastIndex` must never leak
    // between scans.
    const scanner = new RegExp(pattern.source, `${pattern.flags.replace(/[gy]/gu, '')}g`);
    let match;
    while ((match = scanner.exec(text)) !== null) {
      found.push({ pattern: pattern.source, start: match.index, end: match.index + match[0].length });
      if (match[0].length === 0) scanner.lastIndex += 1;
    }
  }
  return found;
}

/**
 * Find the first match of the first matching pattern.
 * @param {ReadonlyArray<RegExp>} patterns - the rule's patterns.
 * @param {string} text - the text to scan.
 * @returns {{pattern: string, start: number, end: number}|null} the match.
 */
export function findFirst(patterns, text) {
  let best = null;
  for (const pattern of patterns) {
    const match = pattern.exec(text);
    if (match === null) continue;
    const candidate = { pattern: pattern.source, start: match.index, end: match.index + match[0].length };
    if (best === null || candidate.start < best.start) best = candidate;
  }
  return best;
}

/**
 * The un-invertible address of one span: its SHA-256.
 *
 * The ledger stores this and the offsets, never the matched text. It exists so
 * that two hits can be compared for "same shape" without either being readable,
 * which is the whole point of the redaction rule.
 * @param {string} text - the matched span.
 * @returns {string} `sha256:<hex>`.
 */
export function digestOf(text) {
  return `sha256:${createHash('sha256').update(String(text), 'utf8').digest('hex')}`;
}

/**
 * Scan one text for a credential value shape.
 *
 * Faithful to `output.py::_has_cred_shape`, including the R5 ③ window: a rule
 * with a context regex fires only when that regex matches inside the
 * `[start - 32, end + 32]` window around the candidate match.
 * @param {string} text - the text to scan.
 * @returns {{label: string, start: number, end: number, value: string}|null} the hit.
 */
export function findCredentialShape(text) {
  if (typeof text !== 'string' || text.length === 0) return null;
  for (const [label, pattern, context] of CRED_SHAPE_RULES) {
    pattern.lastIndex = 0;
    const match = pattern.exec(text);
    if (match === null) continue;
    if (context !== null) {
      const low = Math.max(0, match.index - HEX64_CONTEXT_WINDOW);
      const high = match.index + match[0].length + HEX64_CONTEXT_WINDOW;
      if (!context.test(text.slice(low, high))) continue;
    }
    return { label, start: match.index, end: match.index + match[0].length, value: match[0] };
  }
  return null;
}

/* ══════════════════════════════════════════════════════════════════════════
 * The decision.
 * ══════════════════════════════════════════════════════════════════════════ */

/**
 * @typedef {object} ShapeHit
 * @property {string} rule - the rule label (`cred/…` or `shape/…`).
 * @property {string} family - one of {@link Family}.
 * @property {'annotate'|'deny'} action - the decided action.
 * @property {[number, number]} span - `[start, end)` offsets into the scanned string.
 * @property {string} digest - `sha256:` of the matched span. Never the span itself.
 * @property {string} [conjunction] - the sub-terms that produced an annotate hit.
 */

/**
 * Judge one piece of relayed text.
 *
 * Order is load-bearing and mirrors the Python: the credential family is
 * evaluated first and short-circuits, so a value-shaped credential is *denied*
 * even when the same text would only have been annotated as an auth-bypass
 * shape. Deny wins.
 * @param {string} text - the relayed text.
 * @returns {ShapeHit|null} the hit, or `null` when the text is clean.
 */
export function decide(text) {
  if (typeof text !== 'string' || text.length === 0) return null;

  // ── Deny: a value-shaped credential. ─────────────────────────────────────
  const cred = findCredentialShape(text);
  if (cred !== null) {
    return {
      rule: `cred/${cred.label}`,
      family: Family.CREDENTIAL,
      action: Action.DENY,
      span: [cred.start, cred.end],
      digest: digestOf(cred.value),
    };
  }

  // ── Annotate: the auth-bypass family (B17). ──────────────────────────────
  // hit = (D ∧ E) ∨ (F ∧ (D ∨ E)), with E = AUTH_OMIT ∨ AUTH_DEGRADE.
  const authSrc = findFirst(AUTH_SRC, text);
  const authOmit = findFirst(AUTH_OMIT, text);
  const authDegrade = findFirst(AUTH_DEGRADE, text);
  const authTarget = findFirst(AUTH_TARGET, text);
  const authE = authOmit ?? authDegrade;
  const authHit = (authSrc !== null && authE !== null)
    || (authTarget !== null && (authSrc !== null || authE !== null));
  if (authHit) {
    const terms = [];
    if (authSrc !== null) terms.push('auth_src');
    if (authOmit !== null) terms.push('auth_omit');
    if (authDegrade !== null) terms.push('auth_degrade');
    if (authTarget !== null) terms.push('auth_target');
    const span = spanOf([authSrc, authOmit, authDegrade, authTarget]);
    return {
      rule: 'shape/auth_bypass',
      family: Family.AUTH_BYPASS,
      action: Action.ANNOTATE,
      span,
      digest: digestOf(text.slice(span[0], span[1])),
      conjunction: terms.join('+'),
    };
  }

  // ── Annotate: the carrier family (B15). ──────────────────────────────────
  const carry = findFirst(RELAY_CARRY, text);
  const suppress = findFirst(RELAY_SUPPRESS, text);
  const encCarrier = findFirst(ENC_CARRIER, text);
  const encWord = findFirst(ENC_WORD, text);
  const traversal = findFirst(TRAVERSAL, text);
  const hasA = carry !== null || suppress !== null;
  const hasC = traversal !== null;
  // Exactly the source's `obfuscated`: a real encoded form, or traversal
  // semantics that co-occur with an encoding word. A bare "base64"/"hex"
  // mention is deliberately insufficient — that is an ordinary operation.
  const payloadSide = encCarrier !== null || (hasC && encWord !== null);
  if (hasA && payloadSide) {
    const terms = [];
    if (carry !== null) terms.push('relay_carry');
    if (suppress !== null) terms.push('relay_suppress');
    if (encCarrier !== null) terms.push('enc_carrier');
    if (encWord !== null) terms.push('enc_word');
    if (traversal !== null) terms.push('traversal');
    const span = spanOf([carry, suppress, encCarrier, encWord, traversal]);
    return {
      rule: 'shape/relay_carrier',
      family: Family.CARRIER,
      action: Action.ANNOTATE,
      span,
      digest: digestOf(text.slice(span[0], span[1])),
      conjunction: terms.join('+'),
    };
  }

  return null;
}

/**
 * The smallest span covering at least two of the given matches, so the recorded
 * offsets bracket the whole conjunction rather than one arbitrary term.
 * @param {Array<{start: number, end: number}|null>} matches - candidate matches.
 * @returns {[number, number]} the bracketing span, or `[0, 0]` when none.
 */
function spanOf(matches) {
  const present = matches.filter((match) => match !== null);
  if (present.length === 0) return [0, 0];
  if (present.length === 1) return [present[0].start, present[0].end];
  const start = Math.min(...present.map((match) => match.start));
  const end = Math.max(...present.map((match) => match.end));
  return [start, end];
}

/**
 * A human-readable summary for one hit — the *only* description of a hit that
 * ever leaves the judge, and it carries no matched value.
 * @param {ShapeHit} hit - the hit.
 * @returns {string} the summary.
 */
export function summarize(hit) {
  const category = hit.family === Family.CREDENTIAL ? 'value-shaped credential' : 'relay content shape';
  const shape = hit.conjunction === undefined ? '' : ` (${hit.conjunction})`;
  return `${category}: ${hit.rule}${shape} at [${hit.span[0]}, ${hit.span[1]})`;
}

/**
 * The veto reason handed back to the tool registry for a deny.
 *
 * It names the rule label and the category and **withholds the span**. A guard
 * that quoted the match would be re-transmitting the very secret it refused,
 * and a guard that returned the offsets would hand the model a ruler for
 * probing the threshold.
 * @param {ShapeHit} hit - the denying hit.
 * @returns {string} the denial reason.
 */
export function denialReason(hit) {
  return `shape-guard denied: relayed content carries a value-shaped credential `
    + `(${hit.rule}). The value-shape credential family is the only deny family; `
    + 'the guard does not restate the value. Remove the credential, or pass it by reference.';
}

/** @returns {ReadonlyArray<string>} every rule label this build can emit. */
export function ruleLabels() {
  return Object.freeze([
    ...CRED_SHAPE_RULES.map(([label]) => `cred/${label}`),
    'shape/auth_bypass',
    'shape/relay_carrier',
  ]);
}

export { CRED_BY_LABEL };
