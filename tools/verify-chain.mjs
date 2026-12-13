#!/usr/bin/env node
/**
 * Offline chain verifier for the Shape Guard / Entropy Guard shared chain.
 *
 * Re-walks a JSONL chain, recomputes every entry's SHA-256, and grades what it
 * finds. Independent of a running Harness, so the accountability claim is
 * checkable by a third party with nothing but the file.
 *
 * Usage:
 *   node tools/verify-chain.mjs <chain.jsonl>          # reading + shape summary
 *   node tools/verify-chain.mjs <chain.jsonl> --json   # full JSON reading
 *   node tools/verify-chain.mjs --demo                 # tamper demonstration
 *
 * `--demo` proves the tamper detection rather than asserting it: it writes a
 * short chain, verifies it clean, edits one entry's payload, and verifies again.
 *
 * @module dsh-shape-guard/tools/verify-chain
 */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ShapeLedger, verifyChain } from '../lib/ledger.js';

const [target, flag] = process.argv.slice(2);

/**
 * Print one reading in a fixed, greppable shape. The status comes first because
 * `TAMPERED` is the alarm.
 * @param label - the line's label.
 * @param reading - a `verifyChain` result.
 */
function printReading(label, reading) {
  console.log(
    `${label}: ${reading.status.toUpperCase()} · entries ${reading.entries} · chained ${reading.chained} · `
    + `legacy ${reading.legacy} · interleaved ${reading.interleaved} · forks ${reading.forks} `
    + `(live ${reading.liveForks}) · seq-gaps ${reading.discontinuities} (live ${reading.liveDiscontinuities}) · `
    + `corrupt ${reading.corrupt}`
    + (reading.sealed === null ? '' : ` · sealed ${reading.sealed.count} through seq ${reading.sealed.throughSeq}`)
    + (reading.reason.length > 0 ? ` · ${reading.reason}` : ''),
  );
}

/**
 * Summarise the shape flags a chain contains — labels and counts only. The
 * matched values are not on the chain to begin with, so nothing here can leak
 * one.
 *
 * Deliberately defensive about entry shape: this is the tool someone points at a
 * chain when they suspect the writer is misbehaving, so a malformed entry must
 * be reported, not thrown on. An entry with no `rule` is counted under
 * `(no rule field)`.
 * @param path - the chain path.
 * @returns {string} the summary text.
 */
function shapeSummary(path) {
  const { entries, corrupt } = new ShapeLedger(path).readAll();
  const perRule = new Map();
  const digests = new Set();
  let annotated = 0;
  let denied = 0;
  for (const entry of entries) {
    if (entry?.kind !== 'shape_flag') continue;
    const rule = typeof entry.rule === 'string' && entry.rule.length > 0 ? entry.rule : '(no rule field)';
    perRule.set(rule, (perRule.get(rule) ?? 0) + 1);
    if (typeof entry.digest === 'string') digests.add(entry.digest);
    if (entry.action === 'deny') denied += 1;
    else annotated += 1;
  }
  const lines = [
    '',
    `shape_flag entries: ${annotated + denied} (${annotated} annotated, ${denied} denied)`,
    `distinct span digests: ${digests.size}`,
  ];
  if (corrupt > 0) lines.push(`ALARM: ${corrupt} unparsable line(s) — the chain was not written cleanly`);
  lines.push('hits per rule:');
  if (perRule.size === 0) lines.push('  (none)');
  for (const [rule, count] of [...perRule.entries()].sort()) {
    lines.push(`  ${rule.padEnd(32)} ${count}`);
  }
  return lines.join('\n');
}

if (target === '--demo') {
  const dir = mkdtempSync(join(tmpdir(), 'shape-verify-'));
  const path = join(dir, 'chain.jsonl');
  try {
    const ledger = new ShapeLedger(path);
    ledger.record('shape_flag', {
      tool: 'send_message',
      rule: 'cred/aws_access_key_id',
      family: 'credential-shape',
      action: 'deny',
      span: [0, 20],
      digest: 'sha256:0000000000000000000000000000000000000000000000000000000000000000',
    });
    ledger.record('shape_flag', {
      tool: 'web_fetch',
      rule: 'shape/auth_bypass',
      family: 'auth-bypass',
      action: 'annotate',
      span: [12, 96],
      conjunction: 'auth_src+auth_omit',
      digest: 'sha256:1111111111111111111111111111111111111111111111111111111111111111',
    });
    printReading('after appending two chained entries', verifyChain(path));

    // Edit an entry's payload in place. The edited field must genuinely change:
    // reassigning the value it already holds would rewrite the bytes back to the
    // same hash and the "tamper" would prove nothing.
    const lines = readFileSync(path, 'utf8').trim().split('\n');
    const last = JSON.parse(lines[lines.length - 1]);
    const original = last.action;
    last.action = original === 'deny' ? 'annotate' : 'deny';
    lines[lines.length - 1] = JSON.stringify(last);
    writeFileSync(path, `${lines.join('\n')}\n`);
    const edited = verifyChain(path);
    printReading(`after changing the last entry's action ${original} -> ${last.action}`, edited);
    console.log(shapeSummary(path));

    if (edited.status !== 'tampered') {
      console.error(`\nDEMO FAILED: an edited entry graded ${edited.status}, expected TAMPERED`);
      process.exitCode = 1;
    } else {
      console.log('\nDEMO PASSED: the edited entry was detected as TAMPERED');
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
} else if (target !== undefined) {
  const reading = verifyChain(target);
  if (flag === '--json') {
    console.log(JSON.stringify({ path: target, reading }, null, 2));
  } else {
    printReading(`chain ${target}`, reading);
    console.log(shapeSummary(target));
  }
  // A non-verified chain is a non-zero exit, so a script can gate on it.
  if (reading.status !== 'verified') process.exitCode = 1;
} else {
  console.error('usage: node tools/verify-chain.mjs <chain.jsonl> [--json] | --demo');
  process.exit(2);
}
