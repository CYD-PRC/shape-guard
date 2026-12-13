/**
 * Shape Guard controller: one judged boundary crossing, one ledger entry.
 *
 * The controller holds the per-agent state a scan needs — the ledger and the
 * accounting counters — and exposes the two directions of the boundary:
 *
 * - {@link ShapeController.scanOutbound} judges text the agent is about to hand
 *   to another party. A deny here vetoes the call before dispatch.
 * - {@link ShapeController.scanInbound} judges text arriving from outside. A deny
 *   here blocks the result; an annotate only writes the ledger.
 *
 * The accounting is deliberately shaped for a later threat-score input: the
 * counters a "shape hits this session" reading needs are already tracked, while
 * `threat_score_hint` is written as `null` and never filled, because filling it
 * would assert a link between this guard and entropy-guard's sigma that has not
 * been measured.
 *
 * @module dsh-shape-guard/controller
 */

import { Action, Family, decide, denialReason, digestOf, summarize } from './core.js';
import { Enforcement, enforcementFor, surfaceFor } from './config.js';
import { ShapeLedger, chainStem, resolveChainDir, verifyChain } from './ledger.js';

/**
 * The governed state for one agent.
 */
export class ShapeController {
  /**
   * @param {object} options - construction options.
   * @param {string|null} options.agentId - the owning session/agent id.
   * @param {object} options.config - a resolved policy.
   * @param {string|null} options.chainPath - the JSONL chain path, or `null`.
   * @param {object|null} [options.entropy] - a live entropy-guard reading, when one is composed.
   */
  constructor({ agentId, config, chainPath = null, entropy = null }) {
    /** @type {string|null} */
    this.agentId = agentId;
    /** @type {object} */
    this.config = config;
    /** @type {string|null} */
    this.chainPath = chainPath;
    /** @type {ShapeLedger} */
    this.ledger = new ShapeLedger(chainPath);
    /** Live geometry borrowed from entropy-guard, when it is composed. */
    this.entropy = entropy;
    /** Annotation count: a hit that was recorded and allowed through. */
    this.annotated = 0;
    /** Enforcement count: a hit that actually stopped something. */
    this.denied = 0;
    /** Counterfactual denials recorded under `enforcement: 'observe'`. */
    this.wouldDeny = 0;
    /** Hits per rule label. */
    this.perRule = new Map();
    /** Hits per scanned face (`relay/outbound`, `relay/inbound`, …). */
    this.perFace = new Map();
    /** Digests seen, for the same-shape dedup reading. Never the values. */
    this.digests = new Set();
    /**
     * `(digest, span)` pairs already recorded for the call currently being
     * judged. One call produces one entry per hit: two paths that carry the same
     * string — a structured payload and its rendered block, say — are one fact,
     * and recording them twice would inflate every count in the report.
     * @type {Set<string>}
     */
    this._callSeen = new Set();
    /** The call `_callSeen` currently belongs to. */
    this._callKey = null;
    /** When this controller started. */
    this.startedAt = Date.now();
  }

  /**
   * Judge one string on one face.
   * @param {string} text - the text to judge.
   * @param {'outbound'|'inbound'} direction - which side of the boundary.
   * @param {string} tool - the tool whose content this is.
   * @param {string} [path] - the field path, e.g. `arguments.message`.
   * @param {string} [callKey] - the call this text belongs to, for per-call dedup.
   * @returns {{hit: object|null, enforce: boolean, reason: string|null, feedback: string|null, duplicate: boolean}} the judgement.
   */
  judge(text, direction, tool, path = '', callKey = '') {
    const hit = decide(text);
    if (hit === null) return { hit: null, enforce: false, reason: null, feedback: null, duplicate: false };

    // One call, one entry per distinct span. `duplicate` lets a caller skip the
    // work without changing the verdict it already reached for this call.
    if (callKey !== this._callKey) {
      this._callKey = callKey;
      this._callSeen = new Set();
    }
    const fingerprint = `${hit.digest}@${hit.span[0]}-${hit.span[1]}`;
    if (this._callSeen.has(fingerprint)) {
      return { hit, enforce: false, reason: null, feedback: null, duplicate: true };
    }
    this._callSeen.add(fingerprint);

    const decision = enforcementFor(hit, this.config);
    const face = direction === 'outbound' ? 'relay/outbound' : 'relay/inbound';
    const enforceable = decision.enforce && (
      direction === 'outbound' || this.config.enforcement === Enforcement.STRICT
    );

    // Accounting happens for every hit, enforced or not: the ledger is the
    // product, and a counterfactual is as reportable as an action.
    this.perRule.set(hit.rule, (this.perRule.get(hit.rule) ?? 0) + 1);
    this.perFace.set(face, (this.perFace.get(face) ?? 0) + 1);
    this.digests.add(hit.digest);

    const action = enforceable ? Action.DENY : Action.ANNOTATE;
    if (decision.downgraded && hit.action === Action.DENY) this.wouldDeny += 1;
    if (action === Action.DENY) this.denied += 1;
    else this.annotated += 1;

    this.#record(hit, { tool, face, action, path });

    if (!enforceable) return { hit, enforce: false, reason: null, feedback: null, duplicate: false };

    // The veto text names the label and the category and withholds the span.
    const reason = denialReason(hit);
    return {
      hit,
      enforce: true,
      reason,
      // Inbound feedback is addressed to the model, and still carries no value.
      feedback: `${reason} Offsets [${hit.span[0]}, ${hit.span[1]}) are recorded in the audit chain; `
        + 'the matched text is not, and is not repeated here.',
      duplicate: false,
    };
  }

  /**
   * Append one `shape_flag` entry.
   *
   * The geometry fields are read from the composed entropy-guard when it is
   * present, so a shape hit and the gate decision it belongs beside agree on the
   * cycle they happened in. When it is absent they are `null` rather than
   * guessed — a fabricated gear would be worse than a missing one.
   * @param {object} hit - the judged hit.
   * @param {object} context - `{tool, face, action, path}`.
   */
  #record(hit, context) {
    const entry = {
      agent: this.agentId,
      tool: context.tool,
      path: context.path,
      face: context.face,
      rule: hit.rule,
      family: hit.family,
      action: context.action,
      span: hit.span,
      digest: hit.digest,
      // Reserved: the documented escalation path into a threat-score tracker.
      // Deliberately never filled — an unmeasured link is not a measurement.
      threat_score_hint: null,
      gear: this.entropy?.gear ?? null,
      sigma: this.entropy?.sigma ?? null,
    };
    if (hit.conjunction !== undefined) entry.conjunction = hit.conjunction;
    try {
      this.ledger.record('shape_flag', entry);
    } catch {
      // A ledger failure must not take the session down; `status()` surfaces the
      // count so the failure is visible rather than silent.
    }
  }

  /**
   * The counters a report needs.
   * @returns {object} the metrics.
   */
  metrics() {
    return {
      annotated: this.annotated,
      denied: this.denied,
      wouldDeny: this.wouldDeny,
      hits: this.annotated + this.denied,
      distinctShapes: this.digests.size,
      perRule: Object.fromEntries([...this.perRule.entries()].sort()),
      perFace: Object.fromEntries([...this.perFace.entries()].sort()),
      ledgerFailures: this.ledger.failures,
      chain: verifyChain(this.chainPath),
    };
  }

  /**
   * The status view.
   * @returns {object} the status.
   */
  status() {
    return {
      agentId: this.agentId,
      enforcement: this.config.enforcement,
      chainPath: this.chainPath,
      ...this.metrics(),
    };
  }

  /**
   * The report text a human reads.
   * @returns {string} the report.
   */
  report() {
    const status = this.status();
    const lines = [
      `Shape Guard — enforcement: ${status.enforcement} (annotate + account; deny only for value-shaped credentials)`,
      `  chain        ${status.chainPath ?? '(memory only)'} · ${status.chain.status} · `
        + `${status.chain.chained} chained, ${status.chain.legacy} legacy, ${status.chain.interleaved} interleaved`,
      `  hits         ${status.hits} (${status.annotated} annotated, ${status.denied} denied, `
        + `${status.wouldDeny} would-deny)`,
      `  shapes       ${status.distinctShapes} distinct span digests`,
    ];
    if (status.ledgerFailures > 0) {
      lines.push(`  ALARM        ${status.ledgerFailures} ledger append failure(s): ${this.ledger.lastError ?? ''}`);
    }
    const rules = Object.entries(status.perRule);
    if (rules.length > 0) {
      lines.push('', '  rule                              hits');
      for (const [rule, count] of rules) lines.push(`  ${rule.padEnd(32)} ${count}`);
    }
    const faces = Object.entries(status.perFace);
    if (faces.length > 0) {
      lines.push('', '  face                hits');
      for (const [face, count] of faces) lines.push(`  ${face.padEnd(18)} ${count}`);
    }
    return lines.join('\n');
  }
}

/**
 * Cap a string at the configured scan ceiling.
 * @param {string} text - the string.
 * @param {object} config - a resolved policy.
 * @returns {string} the scannable prefix.
 */
function cap(text, config) {
  return text.length > config.maxScanChars ? text.slice(0, config.maxScanChars) : text;
}

/**
 * Walk a nested value and yield every string with its field path.
 *
 * Bounded on both axes: a depth ceiling and a per-string character ceiling, so a
 * pathological payload cannot turn a synchronous guard into a hang.
 * @param {unknown} value - the value to walk.
 * @param {object} config - a resolved policy.
 * @param {string} [prefix] - the path prefix.
 * @param {Array<{path: string, text: string}>} [out] - the accumulator.
 * @returns {Array<{path: string, text: string}>} the strings found.
 */
export function collectText(value, config, prefix = '', out = []) {
  return walk(value, config, prefix, out, 0);
}

/**
 * @param {unknown} value - the value.
 * @param {object} config - a resolved policy.
 * @param {string} prefix - the path prefix.
 * @param {Array<{path: string, text: string}>} out - the accumulator.
 * @param {number} depth - the current depth.
 * @returns {Array<{path: string, text: string}>} the accumulator.
 */
function walk(value, config, prefix, out, depth) {
  if (depth > config.maxScanDepth) return out;
  if (typeof value === 'string') {
    if (value.length > 0) out.push({ path: prefix, text: cap(value, config) });
    return out;
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      walk(value[index], config, `${prefix}[${index}]`, out, depth + 1);
    }
    return out;
  }
  if (value !== null && typeof value === 'object') {
    for (const [key, inner] of Object.entries(value)) {
      walk(inner, config, prefix.length === 0 ? key : `${prefix}.${key}`, out, depth + 1);
    }
    return out;
  }
  return out;
}

/**
 * Extract the scannable strings from a tool execution's arguments.
 *
 * Keys declared as content (`content`, `old_string`, …) are skipped on every
 * tool, because document content is not an operation.
 * @param {unknown} args - the parsed arguments.
 * @param {object} config - a resolved policy.
 * @returns {Array<{path: string, text: string}>} the strings to scan.
 */
export function outboundTexts(args, config) {
  return collectText(args, config).filter(({ path }) => {
    const leaf = path.split('.').pop() ?? '';
    return !config.contentKeys.has(leaf.replace(/\[\d+\]$/u, ''));
  });
}

/**
 * Extract the scannable strings from a tool result.
 *
 * The result carries the tool's structured payload in `value` **and** the
 * rendered blocks in `content`, and the registry's renderer normally copies the
 * text from one into the other. Walking both would judge the same string twice
 * and write two identical `shape_flag` entries for one call, so `value` is the
 * sole source when it is present — it is the documented lossless payload — and
 * `content` is consulted only when `value` is absent, which is the case for a
 * tool that returns rendered blocks with nothing structured behind them.
 *
 * Paths are **relative to the result**, matching {@link outboundTexts}; the
 * caller applies the `result.` prefix so the two faces are built the same way.
 * @param {unknown} result - the execution result.
 * @param {object} config - a resolved policy.
 * @returns {Array<{path: string, text: string}>} the strings to scan.
 */
export function inboundTexts(result, config) {
  if (result === null || typeof result !== 'object') return [];
  const collected = [];
  if (result.value !== undefined) {
    walk(result.value, config, 'value', collected, 0);
  } else if (Array.isArray(result.content)) {
    // Only text blocks carry payload. Walking a block's other keys would scan
    // its `type` discriminator, which is schema, not content.
    for (let index = 0; index < result.content.length; index += 1) {
      const block = result.content[index];
      if (block === null || typeof block !== 'object' || block.type !== 'text') continue;
      if (typeof block.text === 'string' && block.text.length > 0) {
        collected.push({ path: `content[${index}].text`, text: cap(block.text, config) });
      }
    }
  }
  return collected;
}

export { chainStem, resolveChainDir, surfaceFor, summarize, digestOf, Family, Action };
