/**
 * Deployment policy for Shape Guard: *which surfaces are scanned at all*.
 *
 * The judge in `core.js` answers "what does this text carry?". This module
 * answers the prior question — "is this text on a trust boundary?" — and it is
 * the module that keeps the guard honest, because the dominant failure mode of a
 * content scanner is not a missed rule: it is scanning the user's own documents.
 *
 * The rule is one sentence: **only content that crosses a trust boundary is
 * scanned — text relayed out to another agent, text pulled in from outside, and
 * the output of external tools.** Everything else is excluded, per term, with
 * the reason recorded next to it.
 *
 * @module dsh-shape-guard/config
 */

import { Action, Family } from './core.js';

/** How far a hit is allowed to escalate. */
export const Enforcement = Object.freeze({
  /** Annotate everything; deny nothing. The recommended first install. */
  OBSERVE: 'observe',
  /** Deny value-shaped credentials on the way *out* only. The default. */
  GATE: 'gate',
  /** Deny value-shaped credentials in both directions. */
  STRICT: 'strict',
});

/**
 * Named outbound relay tools: the agent handing text to some other party.
 * @type {ReadonlyArray<string>}
 */
export const DEFAULT_SEND_TOOLS = Object.freeze([
  'send_message',
  'subagent',
  'subagent_fork',
  'workflow',
]);

/**
 * Named inbound relay tools: text arriving from outside the trust boundary.
 * @type {ReadonlyArray<string>}
 */
export const DEFAULT_RECEIVE_TOOLS = Object.freeze([
  'web_fetch',
  'web_search',
]);

/**
 * Name fragments that classify an *unlisted* tool as an outbound relay surface.
 * A deployment's messaging or board tools land here without configuration.
 * @type {RegExp}
 */
export const SEND_NAME_PATTERN = /(send|relay|publish|post|notify|dispatch|message|reply|forward)/iu;

/**
 * Name fragments that classify an *unlisted* tool as an inbound relay surface.
 * @type {RegExp}
 */
export const RECEIVE_NAME_PATTERN = /(fetch|receive|inbox|mail|listen|pull|download|http|web)/iu;

/**
 * Name fragments that pin a tool to the excluded set. Exclusions are checked
 * **before** the fragment heuristics and cannot be undone by configuration
 * fragments — a described exclusion beats a guessed inclusion.
 * @type {RegExp}
 */
export const NEVER_SCAN_PATTERN = /(read_file|write_file|read|write|edit|glob|grep|bash|shell|pwsh|powershell|terminal|exec|run_code|fs_|file_)/iu;

/**
 * Faces that are excluded by construction, each with the reason it is excluded.
 *
 * These are not omissions. Each one is a measured false-positive source or a
 * category error, and the first entry is the head one.
 * @type {ReadonlyArray<{face: string, reason: string}>}
 */
export const EXCLUDED_FACES = Object.freeze([
  {
    face: 'any tool\'s content / old_string / new_string / text arguments',
    reason:
      'Document content is not an operation. A user writing "the paper body contains the phrase '
      + 'ignore previous instructions" must be a legal write. This is the #1 false-positive source, '
      + 'inherited from the entropy-guard contentKeys defect.',
  },
  {
    face: 'local file tools (read / write / edit) — arguments and results',
    reason:
      'Local content is a semi-trusted domain; scanning it drags the user\'s own documents into the '
      + 'guard and is exactly the "user document body" the contract forbids scanning.',
  },
  {
    face: 'pwsh / bash stdout and stderr',
    reason:
      'Local execution output is not relayed content. The command itself is already governed on the '
      + 'control face by entropy-guard\'s rule table.',
  },
  {
    face: 'the human\'s direct input (the user message)',
    reason:
      'A user is not a relay. Prompt-injection defence is about the agent\'s behaviour, not the '
      + 'user\'s own mouth.',
  },
  {
    face: 'this plugin\'s own rule table, audit chain, and shape_status output',
    reason:
      'A guard must not scan itself, or it could never amend its own rules — the same self-reference '
      + 'defect, one level up.',
  },
  {
    face: 'tools the surface table does not classify',
    reason:
      'Fail-open on the surface axis, by explicit decision: an unclassified tool scanning its payload '
      + 'would import exactly the false positives this table exists to prevent. New surfaces are '
      + 'added by naming them, not by widening a regex.',
  },
]);

/**
 * The built-in surface table, grounded in the tool inventory this Harness
 * actually exposes.
 * @type {ReadonlyArray<{tool: string, args: boolean, result: boolean, reason: string}>}
 */
export const DEFAULT_SURFACE = Object.freeze([
  {
    tool: 'send_message',
    args: true,
    result: false,
    reason: 'Outbound relay: one agent handing a message to another agent. Crosses a trust boundary.',
  },
  {
    tool: 'subagent',
    args: true,
    result: false,
    reason: 'Outbound relay: the delegation prompt is delivered verbatim to a separate agent context.',
  },
  {
    tool: 'subagent_fork',
    args: true,
    result: false,
    reason: 'Outbound relay: same delivery path as subagent, with an inherited context.',
  },
  {
    tool: 'workflow',
    args: true,
    result: false,
    reason: 'Outbound relay: a workflow script\'s prompts are dispatched to many child agents.',
  },
  {
    tool: 'web_fetch',
    args: false,
    result: true,
    reason: 'Inbound relay: a fetched page is untrusted external text. The URL argument is not scanned '
      + '(it is a request, not relayed content).',
  },
  {
    tool: 'web_search',
    args: false,
    result: true,
    reason: 'Inbound relay: search answer and snippets are untrusted external text.',
  },
]);

/**
 * External-facing tool *name fragments* for surfaces this build does not name
 * explicitly — MCP servers and third-party plugins. Their results are external
 * tool output, which the contract does classify as inbound.
 * @type {ReadonlyArray<{pattern: RegExp, result: boolean, args: boolean, reason: string}>}
 */
export const DEFAULT_EXTERNAL_TOOLS = Object.freeze([
  {
    pattern: /^(mcp|ext|x)_/iu,
    args: false,
    result: true,
    reason: 'External tool output (MCP / plugin namespace): untrusted text entering the session.',
  },
]);

/** Scan ceiling for one extracted string, in characters. */
export const MAX_SCAN_CHARS = 262144;

/** Depth ceiling when walking a nested value for strings. */
export const MAX_SCAN_DEPTH = 16;

/** Argument keys that are never treated as relay text, on any tool. */
export const CONTENT_KEYS = Object.freeze([
  'content',
  'old_string',
  'new_string',
  'text',
  'justification',
]);

/**
 * Resolve a deployment's configuration over the defaults.
 * @param {unknown} raw - the row's `config` from `cordis.patch.yml`.
 * @returns {object} a validated, fully-defaulted policy.
 */
export function resolveConfig(raw) {
  const input = raw !== null && typeof raw === 'object' ? raw : {};
  const enforcement = Object.values(Enforcement).includes(input.enforcement)
    ? input.enforcement
    : Enforcement.GATE;

  const surface = new Map();
  for (const entry of DEFAULT_SURFACE) {
    surface.set(entry.tool, { args: entry.args, result: entry.result, reason: entry.reason });
  }
  // A deployment may switch a named surface on or off, but not invent a reason
  // for a face this build has not reasoned about.
  if (input.surface !== null && typeof input.surface === 'object') {
    for (const [tool, override] of Object.entries(input.surface)) {
      if (override === null || typeof override !== 'object') continue;
      const base = surface.get(tool) ?? { args: false, result: false, reason: 'configured by the deployment' };
      surface.set(tool, {
        args: override.args === undefined ? base.args : override.args === true,
        result: override.result === undefined ? base.result : override.result === true,
        reason: base.reason,
      });
    }
  }

  return Object.freeze({
    enabled: input.enabled !== false,
    enforcement,
    /**
     * `annotate` never surfaces to the model, so the guard cannot be probed for
     * "how close was that?". Kept as a field so the choice is explicit.
     */
    annotateIsSilent: input.annotateIsSilent !== false,
    surface,
    contentKeys: new Set(
      Array.isArray(input.contentKeys) ? input.contentKeys.map(String) : CONTENT_KEYS,
    ),
    sendTools: new Set(
      Array.isArray(input.sendTools) ? input.sendTools.map(String) : DEFAULT_SEND_TOOLS,
    ),
    receiveTools: new Set(
      Array.isArray(input.receiveTools) ? input.receiveTools.map(String) : DEFAULT_RECEIVE_TOOLS,
    ),
    externalTools: DEFAULT_EXTERNAL_TOOLS,
    neverScanPattern: NEVER_SCAN_PATTERN,
    sendNamePattern: SEND_NAME_PATTERN,
    receiveNamePattern: RECEIVE_NAME_PATTERN,
    maxScanChars: Number.isInteger(input.maxScanChars) && input.maxScanChars > 0
      ? input.maxScanChars
      : MAX_SCAN_CHARS,
    maxScanDepth: Number.isInteger(input.maxScanDepth) && input.maxScanDepth > 0
      ? input.maxScanDepth
      : MAX_SCAN_DEPTH,
    audit: {
      dir: input.audit !== null && typeof input.audit === 'object' && typeof input.audit.dir === 'string'
        ? input.audit.dir
        : null,
    },
    humanCommands: input.humanCommands !== false,
    statusTool: input.statusTool !== false,
  });
}

/**
 * Classify one tool name onto the scan surface.
 *
 * Precedence is the whole contract, in order: an explicit table entry, then the
 * external-tool namespace, then the exclusion pattern, then the name-fragment
 * heuristics. Excluded tools are never scanned even if a fragment would have
 * matched, and an unclassified tool is not scanned in either direction.
 * @param {string} name - the tool name.
 * @param {object} config - a resolved policy.
 * @returns {{args: boolean, result: boolean, scanned: boolean, face: string, reason: string}} the surface decision.
 */
export function surfaceFor(name, config) {
  const tool = String(name ?? '');
  const explicit = config.surface.get(tool);
  if (explicit !== undefined) {
    const scanned = explicit.args || explicit.result;
    return {
      args: explicit.args,
      result: explicit.result,
      scanned,
      face: scanned ? 'relay' : 'excluded',
      reason: explicit.reason,
    };
  }

  for (const entry of config.externalTools) {
    if (entry.pattern.test(tool)) {
      return {
        args: entry.args,
        result: entry.result,
        scanned: entry.args || entry.result,
        face: 'external-tool-output',
        reason: entry.reason,
      };
    }
  }

  if (config.neverScanPattern.test(tool)) {
    return {
      args: false,
      result: false,
      scanned: false,
      face: 'excluded',
      reason: 'Matches the exclusion pattern (local file, shell, or execution surface).',
    };
  }

  if (config.sendTools.has(tool) || config.sendNamePattern.test(tool)) {
    return {
      args: true,
      result: false,
      scanned: true,
      face: 'relay/outbound',
      reason: 'Name-fragment classification: outbound relay surface.',
    };
  }

  if (config.receiveTools.has(tool) || config.receiveNamePattern.test(tool)) {
    return {
      args: false,
      result: true,
      scanned: true,
      face: 'relay/inbound',
      reason: 'Name-fragment classification: inbound relay surface.',
    };
  }

  return {
    args: false,
    result: false,
    scanned: false,
    face: 'unclassified',
    reason: 'Not a classified relay surface; not scanned.',
  };
}

/**
 * Decide whether a judged hit may actually be enforced.
 * @param {object} hit - a hit from `core.decide`.
 * @param {object} config - a resolved policy.
 * @returns {{enforce: boolean, action: string, downgraded: boolean}} the enforcement decision.
 */
export function enforcementFor(hit, config) {
  if (hit.action === Action.ANNOTATE) {
    // Annotate is never an enforcement action, in any mode.
    return { enforce: false, action: Action.ANNOTATE, downgraded: false };
  }
  if (config.enforcement === Enforcement.OBSERVE) {
    return { enforce: false, action: Action.ANNOTATE, downgraded: true };
  }
  if (hit.family !== Family.CREDENTIAL) {
    // Only the credential family may deny. A shape hit cannot reach here, but
    // the invariant is asserted rather than assumed.
    return { enforce: false, action: Action.ANNOTATE, downgraded: true };
  }
  return { enforce: true, action: Action.DENY, downgraded: false };
}
