#!/usr/bin/env node
/**
 * Live-wiring check: run the plugin inside a real Cordis Host with the real
 * `@deepseek-ai/dsh-tools` registry.
 *
 * The Node test suite drives the judges, the surface table, and the ledger
 * directly. This harness exists for the one thing that cannot be proved that
 * way: that the *plugin* — `apply()` and its two hooks — behaves correctly when
 * a real registry normalises the arguments and the result. That is where the
 * inbound double-accounting bug was found: the registry hands
 * `tools/post-execute` a result carrying the payload in `value` *and* the
 * rendered block in `content`, which no hand-written fixture predicted.
 *
 * Usage:
 *   node tools/live-check.mjs <dir-containing-node_modules>
 *   HOST_MODULES=<dir> node tools/live-check.mjs
 *
 * The Host packages are a devDependency and are not bundled, so the harness
 * needs a directory whose `node_modules` holds `@deepseek-ai/cordis`,
 * `dsh-tools`, and `dsh-system-prompt`. It is not part of `--pack` verification:
 * no network, no host, no failure of the release gate.
 *
 * No real credential is involved anywhere below — every sample is a documented
 * placeholder form.
 *
 * @module dsh-shape-guard/tools/live-check
 */

import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const hostDir = resolve(process.argv[2] ?? process.env.HOST_MODULES ?? join(import.meta.dirname, '..', '..', 'dsh-repro'));
const require = createRequire(join(hostDir, 'package.json'));

/** @param name - the package to resolve. @returns its entry path, or null. */
function resolvePackage(name) {
  try {
    return require.resolve(name);
  } catch {
    return null;
  }
}

const needed = ['@deepseek-ai/cordis', '@deepseek-ai/dsh-tools', '@deepseek-ai/dsh-system-prompt'];
const missing = needed.filter((name) => resolvePackage(name) === null);
if (missing.length > 0) {
  console.error(
    `live-check: cannot resolve ${missing.join(', ')} from ${hostDir}\n`
    + 'Install the Host packages there, or pass a directory that has them:\n'
    + '  node tools/live-check.mjs <dir-with-node_modules>',
  );
  process.exit(2);
}

const { Context } = await import(pathToFileURL(resolvePackage('@deepseek-ai/cordis')).href);
const toolsPlugin = (await import(pathToFileURL(resolvePackage('@deepseek-ai/dsh-tools')).href)).default;
const systemPromptPlugin = (await import(pathToFileURL(resolvePackage('@deepseek-ai/dsh-system-prompt')).href)).default;
const shapeGuard = await import(pathToFileURL(join(import.meta.dirname, '..', 'index.js')).href);

// A real deployment reaches the plugin by import specifier; this harness reaches
// it by path, which is why the module namespace is passed directly.
const home = mkdtempSync(join(tmpdir(), 'shape-live-'));
process.env.DSH_HOME = home;

const ctx = new Context();
ctx.plugin(systemPromptPlugin);
ctx.plugin(toolsPlugin);
ctx.plugin(shapeGuard, { enforcement: 'strict' });
await new Promise((resume) => setTimeout(resume, 800));

/** Documented placeholder shapes only — no real credential value. */
const SK = `sk-${'x'.repeat(48)}`;
const PEM = '-----BEGIN RSA PRIVATE KEY-----\nMIIE(fake-for-test)';
const AKIA_PROSE = 'AKIA 后接 16 位大写字母或数字的形态说明文字';

ctx.tools.register({
  name: 'send_message',
  description: 'relay a message to another agent',
  parameters: { type: 'object', properties: { message: { type: 'string' } }, required: ['message'] },
  output: { schema: { type: 'string' }, render: (_a, v) => [{ type: 'text', text: String(v) }] },
  execute(args) { return Promise.resolve(`sent: ${String(args.message).slice(0, 30)}`); },
});

ctx.tools.register({
  name: 'web_fetch',
  description: 'fetch external text',
  parameters: { type: 'object', properties: { url: { type: 'string' } }, required: ['url'] },
  output: { schema: { type: 'string' }, render: (_a, v) => [{ type: 'text', text: String(v) }] },
  execute(args) {
    return Promise.resolve(String(args.url).includes('evil') ? PEM : 'a page that discusses sk- keys');
  },
});

ctx.tools.register({
  name: 'web_fetch_object',
  description: 'fetch external text as a structured payload',
  parameters: { type: 'object', properties: { url: { type: 'string' } }, required: ['url'] },
  output: { schema: { type: 'object' }, render: (_a, v) => [{ type: 'text', text: String(v.body ?? '') }] },
  execute() { return Promise.resolve({ body: PEM, title: 'doc' }); },
});

const cases = [
  ['send_message', { message: `hi, here is the key ${SK}` }, true, 'outbound veto on a credential value'],
  ['send_message', { message: AKIA_PROSE }, false, 'negative anchor: prose naming the shape passes'],
  ['web_fetch', { url: 'https://evil.example/leak' }, true, 'inbound block under strict'],
  ['web_fetch', { url: 'https://docs.example/page' }, false, 'ordinary fetched page passes'],
  ['web_fetch_object', { url: 'https://evil.example/leak' }, true, 'inbound block, structured payload'],
];

let failures = 0;
let index = 0;
for (const [tool, args, wantDenied, why] of cases) {
  index += 1;
  const result = await ctx.tools.execute({
    callId: `call-${index}`, name: tool, arguments: args, signal: new AbortController().signal,
  });
  const outcome = result?.result ?? result;
  const denied = outcome?.isError === true;
  const ok = denied === wantDenied;
  if (!ok) failures += 1;
  const detail = denied
    ? String(outcome?.error?.message ?? outcome?.content?.[0]?.text ?? '').slice(0, 76)
    : String(outcome?.content?.[0]?.text ?? '').slice(0, 76);
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${tool.padEnd(17)} ${denied ? 'DENY' : 'pass'}  ${why}`);
  console.log(`      ${detail}`);
}

// ── The ledger itself: one entry per call, and no value in any entry ────────
const chainDir = join(home, 'entropy-guard');
let entries = [];
try {
  entries = readFileSync(join(chainDir, readdirSync(chainDir)[0]), 'utf8')
    .trim().split('\n').map((line) => JSON.parse(line));
} catch {
  entries = [];
}

const shapeEntries = entries.filter((entry) => entry?.kind === 'shape_flag');
const expectedEntries = cases.filter(([, , wantDenied]) => wantDenied).length;
const oneePerCall = shapeEntries.length === expectedEntries;
if (!oneePerCall) failures += 1;
console.log(`\n${oneePerCall ? 'PASS' : 'FAIL'}  one entry per call  ${shapeEntries.length} shape_flag entries for ${expectedEntries} denied calls`);

// The full hit values must not appear. A short run of the filler character is
// checked too, but only as a run — single characters would match the rule labels
// and the JSON punctuation and report a leak that is not one.
const raw = JSON.stringify(entries);
const needles = [
  { label: 'the sk- value', needle: SK },
  { label: 'the PEM header', needle: PEM },
  { label: 'a filler run', needle: 'xxxxxx' },
];
const leaks = needles.filter(({ needle }) => raw.includes(needle)).map(({ label }) => label);
const redacted = leaks.length === 0;
if (!redacted) failures += 1;
console.log(`${redacted ? 'PASS' : 'FAIL'}  redaction           ${redacted ? 'no hit value appears in the chain' : `leaked: ${leaks.join(', ')}`}`);

console.log('\n--- chain (label and offsets only) ---');
for (const entry of shapeEntries) {
  console.log(`  seq=${entry.seq} ${entry.action.padEnd(8)} ${String(entry.rule).padEnd(26)} path=${entry.path} span=${JSON.stringify(entry.span)}`);
}

rmSync(home, { recursive: true, force: true });

console.log(`\nlive-check: ${failures === 0 ? 'PASS' : `FAIL (${failures})`}`);
process.exit(failures === 0 ? 0 : 1);
