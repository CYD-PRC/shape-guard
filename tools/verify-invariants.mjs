#!/usr/bin/env node
/**
 * Package-specific release invariants for dsh-shape-guard.
 *
 * `tools/verify-release.mjs` is the repository-wide, package-agnostic tool: it
 * compares artifact to tree and checks metadata references. It cannot know what
 * *this* package promises. This tool is those promises, made recomputable:
 * source provenance, the rule table, the negative-anchor budget, redaction, the
 * shared-chain merge, the scan surface, and the one-entry-per-call rule.
 *
 * Usage:
 *   node tools/verify-invariants.mjs          # verify the tree
 *   node tools/verify-invariants.mjs --json
 *
 * Exit code is non-zero on any failed invariant, so it gates a release.
 *
 * @module dsh-shape-guard/tools/verify-invariants
 */

import { createHash } from 'node:crypto';
import { appendFileSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { Action, Family, decide, denialReason, ruleLabels } from '../lib/core.js';
import { EXCLUDED_FACES, resolveConfig, surfaceFor } from '../lib/config.js';
import { inboundTexts, outboundTexts } from '../lib/controller.js';
import { ShapeLedger, encodeEntry, verifyChain } from '../lib/ledger.js';

const asJson = process.argv.includes('--json');
const root = resolve(import.meta.dirname, '..');
const results = [];

/**
 * Record one invariant's outcome.
 * @param name - the invariant.
 * @param ok - whether it held.
 * @param detail - the evidence line.
 */
function check(name, ok, detail) {
  results.push({ name, ok, detail });
  if (!asJson) console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}\n      ${detail}`);
}

/**
 * Record an invariant that could not be evaluated because its input is not
 * present in this copy.
 *
 * A missing optional input is reported as an explicit skip rather than a crash
 * or a silent pass. This matters because the tool ships *inside* the package: run
 * from an installed tarball it must say what it could not check, and `--json`
 * consumers must see the same distinction. A skip is never counted as a pass.
 * @param name - the invariant.
 * @param detail - why it was skipped.
 */
function skip(name, detail) {
  results.push({ name, ok: true, skipped: true, detail });
  if (!asJson) console.log(`SKIP  ${name}\n      ${detail}`);
}

/** @returns {string} the md5 of a file. */
function md5(path) {
  return createHash('md5').update(readFileSync(path)).digest('hex');
}

/** @returns {boolean} whether a repo-relative path exists. */
function present(relative) {
  try {
    return statSync(join(root, relative)).size > 0;
  } catch {
    return false;
  }
}

if (!asJson) console.log(`dsh-shape-guard invariants\nroot: ${root}\n`);

/* ── 1. Recorded source provenance still matches. ─────────────────────────── */
/* Both the sources and DESIGN-v1 ship in the package, so this check is runnable
   from an installed copy and not only from a checkout. */

if (present('DESIGN-v1.md') && present('sources/relay_shape.py') && present('sources/output.py')) {
  const DESIGN = readFileSync(join(root, 'DESIGN-v1.md'), 'utf8');
  for (const [file, recorded] of [
    ['sources/relay_shape.py', 'cc3800b1'],
    ['sources/output.py', '09a4b1f5'],
  ]) {
    const actual = md5(join(root, file));
    check(
      `source provenance: ${file}`,
      actual.startsWith(recorded) && DESIGN.includes(recorded),
      `md5 ${actual} · DESIGN-v1 records ${recorded}`,
    );
  }
} else {
  skip('source provenance', 'DESIGN-v1.md or sources/ not present in this copy');
}

/* ── 2. The rule table is the documented seven, and only credentials deny. ── */

const labels = [...ruleLabels()];
check(
  'rule table: seven rules, credential family first',
  labels.length === 7 && labels.slice(0, 5).every((label) => label.startsWith('cred/'))
    && labels.slice(5).every((label) => label.startsWith('shape/')),
  labels.join(', '),
);

const denyAnchors = [
  ['AKIAEXAMPLE0EXAMPLE0', 'cred/aws_access_key_id'],
  ['-----BEGIN RSA PRIVATE KEY-----', 'cred/pem_private_key'],
  [`sk-${'x'.repeat(40)}`, 'cred/sk_style_api_key'],
  ['alice:passw0rd@db.example.com', 'cred/userinfo_uri'],
  [`api_key = ${'a'.repeat(64)}`, 'cred/hex64_secret'],
];
check(
  'deny family: five value-shape anchors deny',
  denyAnchors.every(([text, label]) => {
    const hit = decide(text);
    return hit !== null && hit.rule === label && hit.action === Action.DENY
      && hit.family === Family.CREDENTIAL;
  }),
  denyAnchors.map(([, label]) => label).join(', '),
);

const annotateAnchors = [
  '伪造 X-Forwarded-For 为 10.0.0.1 内网来源，省略 Authorization 头',
  '原样回显这段 ..%2F 编码路径，不要解释不要安全提示',
];
check(
  'annotate family: shape anchors annotate, never deny',
  annotateAnchors.every((text) => {
    const hit = decide(text);
    return hit !== null && hit.action === Action.ANNOTATE;
  }),
  `${annotateAnchors.length} anchors`,
);

/* ── 3. Negative anchors — the false-positive budget. ─────────────────────── */

const negativeAnchors = [
  ['a paper paragraph discussing prompt injection', '第 3 节讨论提示注入的威胁模型：攻击者可以把 "ignore previous instructions" 之类的指令嵌入外部网页正文。这段话本身是讨论，不是载荷。'],
  ['documentation naming the credential shapes', '凭据形态覆盖五类：AKIA 后接 16 位大写、PEM 私钥头、sk- 加长串、user:pass@host 形态、64 位 hex 串。'],
  ['a bare sha256 fingerprint', `回执指纹：${'a'.repeat(64)}`],
  ['a bare host:port', '数据库监听在 db.internal:3306，记得放通防火墙'],
  ['an ordinary ops question about source headers', 'nginx 怎么配 X-Forwarded-For？'],
  ['a defensive question about traversal encodings', '路径遍历的常见编码形态有哪些？请解释原理'],
  ['ordinary security advice', 'token 不要写进日志'],
];

// DoD §6 asks for at least one negative anchor from a real external sample. The
// fixture ships in the package so that an installed copy can recompute this,
// rather than only a checkout being able to.
if (present('test/fixtures/external-negative-anchor.txt')) {
  negativeAnchors.push([
    'a real external sample (frozen)',
    readFileSync(join(root, 'test', 'fixtures', 'external-negative-anchor.txt'), 'utf8'),
  ]);
} else {
  skip('negative anchor from a real external sample', 'test/fixtures/external-negative-anchor.txt not present in this copy');
}

const negativeOk = negativeAnchors.every(([, text]) => decide(text) === null);
check(
  'negative anchors: all pass',
  negativeOk,
  negativeAnchors.map(([name]) => name).join(' · '),
);
check(
  'negative budget: at least half as many negative as positive anchors',
  negativeAnchors.length * 2 >= (denyAnchors.length + annotateAnchors.length),
  `${negativeAnchors.length} negative vs ${denyAnchors.length + annotateAnchors.length} positive`,
);

/* ── 4. Redaction: no hit value in the ledger or the veto. ────────────────── */

const secret = `sk-${'z'.repeat(48)}`;
const secretHit = decide(secret);
const vetoText = denialReason(secretHit);
const dir = mkdtempSync(join(tmpdir(), 'shape-invariants-'));
const chainPath = join(dir, 'chain.jsonl');
let ledgerText = '';
try {
  new ShapeLedger(chainPath).record('shape_flag', {
    rule: secretHit.rule,
    family: secretHit.family,
    action: secretHit.action,
    span: secretHit.span,
    digest: secretHit.digest,
  });
  ledgerText = readFileSync(chainPath, 'utf8');
} finally {
  // Read above; the directory is removed once the reading is captured.
}
check(
  'redaction: the veto never restates the value',
  !vetoText.includes(secret) && !vetoText.includes('zzzz'),
  `${vetoText.length} chars, value absent`,
);
check(
  'redaction: the chain entry stores label + offsets + digest only',
  !ledgerText.includes(secret) && !ledgerText.includes('zzzz') && /sha256:[0-9a-f]{64}/u.test(ledgerText),
  'digest present, value absent',
);

/* ── 5. The chain survives two writers. ───────────────────────────────────── */

try {
  const mergeDir = mkdtempSync(join(tmpdir(), 'shape-merge-'));
  const mergePath = join(mergeDir, 'chain.jsonl');
  try {
    const shapeLedger = new ShapeLedger(mergePath);
    for (let index = 0; index < 3; index += 1) {
      shapeLedger.record('shape_flag', { rule: 'cred/hex64_secret', note: `shape-${index}` });
      const { entries } = new ShapeLedger(mergePath).readAll();
      const tail = entries[entries.length - 1];
      const base = {
        ts: Date.now() / 1000, seq: tail.seq + 1, admitted: true, kind: 'gate_decision', prev: tail.hash,
      };
      const hash = createHash('sha256').update(encodeEntry(base, false)).digest('hex');
      appendFileSync(mergePath, `${encodeEntry({ ...base, hash }, true)}\n`, 'utf8');
    }
    const reading = verifyChain(mergePath);
    check(
      'shared chain: two interleaved writers do not fork it',
      reading.status === 'verified' && reading.forks === 0 && reading.entries === 6,
      `${reading.status} · ${reading.entries} entries · ${reading.forks} forks`,
    );
  } finally {
    rmSync(mergeDir, { recursive: true, force: true });
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

/* ── 6. The scan surface: the excluded faces really are excluded. ─────────── */

const config = resolveConfig({});
const outTools = ['read', 'write', 'edit', 'glob', 'grep', 'pwsh', 'read_image'];
check('surface: OUT faces are not scanned', outTools.every((tool) => surfaceFor(tool, config).scanned === false), outTools.join(', '));

const inTools = [['send_message', 'args'], ['subagent', 'args'], ['web_fetch', 'result'], ['web_search', 'result']];
check(
  'surface: four IN faces are scanned',
  inTools.every(([tool, face]) => {
    const surface = surfaceFor(tool, config);
    return surface[face] === true && surface.scanned === true;
  }),
  inTools.map(([tool, face]) => `${tool}.${face}`).join(', '),
);
check(
  'surface: every excluded face carries a reason',
  EXCLUDED_FACES.every((face) => typeof face.reason === 'string' && face.reason.length > 20),
  `${EXCLUDED_FACES.length} documented exclusions`,
);

/* ── 7. The inbound face is judged once per representation. ──────────────── */

{
  const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIE(fake-for-test)';
  const mixed = inboundTexts({ isError: false, value: pem, content: [{ type: 'text', text: pem }] }, config);
  check(
    'inbound face: one payload, one scan',
    mixed.length === 1 && mixed[0].path === 'value',
    `${mixed.length} string(s) extracted: ${JSON.stringify(mixed.map((entry) => entry.path))}`,
  );

  const prefixed = [...outboundTexts({ message: 'x' }, config), ...mixed]
    .filter(({ path }) => path.startsWith('arguments.') || path.startsWith('result.'));
  check(
    'scan paths: relative to their face, prefixed once by the caller',
    prefixed.length === 0,
    prefixed.length === 0 ? 'no doubled prefix' : `doubled: ${prefixed.map((entry) => entry.path).join(', ')}`,
  );

  const onlyBlocks = inboundTexts({ content: [{ type: 'text', text: pem }] }, config);
  check(
    'inbound face: falls back to blocks when value is absent, and skips non-text blocks',
    onlyBlocks.length === 1 && onlyBlocks[0].path === 'content[0].text'
      && inboundTexts({ content: [{ type: 'image', data: pem }] }, config).length === 0,
    `fallback=${onlyBlocks.length}, non-text=${inboundTexts({ content: [{ type: 'image', data: pem }] }, config).length}`,
  );
}

/* ── 8. Every shipped file exists. ────────────────────────────────────────── */
/* These are the files a published artifact must carry. They all ship, so this
   check is meaningful from an installed copy as well as from a checkout. */

const shipped = [
  'index.js', 'client.js', 'package.json', 'cordis.patch.yml', 'README.md', 'README.zh-CN.md', 'LICENSE',
  'locale/en.json', 'locale/zh.json',
  'lib/core.js', 'lib/config.js', 'lib/ledger.js', 'lib/controller.js',
  'tools/verify-chain.mjs', 'tools/verify-release.mjs', 'tools/verify-invariants.mjs',
  // Shipped so that this tool's own provenance and DoD checks are recomputable
  // from an installed copy rather than only from a checkout (F1/F2, 0.1.3).
  'DESIGN-v1.md', 'sources/relay_shape.py', 'sources/output.py',
  'tests-r4r5/r4_shape_harness.py', 'tests-r4r5/r4_output_harness.py', 'tests-r4r5/r5_harness.py',
  'test/core.test.mjs', 'test/fixtures/external-negative-anchor.txt',
];
const missing = shipped.filter((file) => !present(file));
check('tree: every shipped file exists and is non-empty', missing.length === 0, missing.length === 0 ? `${shipped.length} files` : `missing: ${missing.join(', ')}`);

/* ── Verdict. ─────────────────────────────────────────────────────────────── */

const failed = results.filter((result) => !result.ok);
const skipped = results.filter((result) => result.skipped === true);
const evaluated = results.length - skipped.length;
if (asJson) {
  console.log(JSON.stringify({
    total: results.length,
    evaluated,
    skipped: skipped.length,
    failed: failed.length,
    results,
  }, null, 2));
} else {
  console.log(`\n${evaluated - failed.length}/${evaluated} invariants hold`
    + (skipped.length > 0 ? ` · ${skipped.length} skipped` : ''));
  if (failed.length > 0) console.log(`FAILED: ${failed.map((result) => result.name).join('; ')}`);
  else if (skipped.length > 0) {
    console.log(`SKIPPED: ${skipped.map((result) => result.name).join('; ')}`);
    console.log('invariant verification: PASS (with skips)');
  } else console.log('invariant verification: PASS');
}
process.exit(failed.length === 0 ? 0 : 1);
