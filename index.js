/**
 * Shape Guard — the content face of the DeepSeek Harness guard pair.
 *
 * Entropy Guard governs the **control** face: may this tool be called at all?
 * Shape Guard governs the **content** face, one step later: *what does the
 * relayed content carry?* It sits in the gap that `contentKeys` left behind —
 * entropy-guard deliberately stops scanning document content, and this guard
 * picks up the boundary case that fell through: content actually crossing a
 * trust boundary.
 *
 * Three hard constraints define it, and each is enforced in code rather than
 * promised in prose:
 *
 * 1. **Only relayed content is scanned.** Outbound messages to another agent,
 *    text fetched from outside, and external tool output. A user's document body
 *    is never scanned — see `config.js::EXCLUDED_FACES`, where every exclusion
 *    carries the reason it exists. The acceptance suite anchors this with a
 *    paragraph that *discusses* prompt injection, which must pass.
 * 2. **Annotate and account by default; deny only value-shaped credentials.**
 *    The credential family is the only family whose action is `deny`. Every shape
 *    family annotates: it is a word shape, and the conjunction carries the
 *    meaning, so a lone mention of `X-Forwarded-For` in an ordinary nginx
 *    question must be recorded, not refused.
 * 3. **The ledger records label, summary, and redacted span — never the hit
 *    value.** The digest is a SHA-256 of the span, present only so two hits can
 *    be compared for "same shape".
 *
 * @module dsh-shape-guard
 */

import { homedir } from 'node:os';
import { join } from 'node:path';

import { Action } from './lib/core.js';
import { resolveConfig, surfaceFor } from './lib/config.js';
import { ShapeController, inboundTexts, outboundTexts } from './lib/controller.js';
import { chainStem, resolveChainDir, verifyChain } from './lib/ledger.js';

/** Loader-facing display name for this plugin row. */
export const name = 'shape-guard';

/** Hard dependency: the plugin is inert without a tool registry. */
export const inject = ['tools'];

/** @param rawConfig - the row's `config` from `cordis.patch.yml`. */
export { resolveConfig };

/**
 * The default root the chain lives under, matching entropy-guard so the two
 * plugins land in one chain without configuration.
 * @returns {string} the root directory.
 */
function defaultRoot() {
  return process.env.DSH_HOME ?? join(homedir(), '.dsh');
}

/**
 * Register the guard: one registry veto for the outbound face, one post-execute
 * waterfall stage for the inbound face, one read-only report tool, one human
 * command, and one observability endpoint.
 * @param ctx - the plugin's Cordis context.
 * @param rawConfig - the row's configuration.
 */
export function apply(ctx, rawConfig) {
  const config = resolveConfig(rawConfig);
  if (!config.enabled) return;

  const chainDir = resolveChainDir(config, defaultRoot());
  /** @type {Map<string, ShapeController>} */
  const controllers = new Map();

  /**
   * Resolve (and lazily create) the controller governing one agent. State is per
   * agent, so a subagent's relay history is its own.
   * @param agent - the calling agent, when there is one.
   * @returns {ShapeController} the controller.
   */
  const controllerFor = (agent) => {
    const id = agent?.id === undefined || agent?.id === null ? null : String(agent.id);
    const key = id ?? '';
    let controller = controllers.get(key);
    if (controller === undefined) {
      controller = new ShapeController({
        agentId: id,
        config,
        chainPath: chainDir === null ? null : join(chainDir, `${chainStem(id)}.jsonl`),
      });
      controllers.set(key, controller);
    }
    return controller;
  };

  /**
   * Fold every governed agent's counters into one fleet view.
   * @returns {object} the fleet view.
   */
  const fleet = () => {
    const agents = [...controllers.values()].map((controller) => controller.status());
    const sum = (pick) => agents.reduce((total, agent) => total + pick(agent), 0);
    const perRule = {};
    for (const agent of agents) {
      for (const [rule, count] of Object.entries(agent.perRule)) {
        perRule[rule] = (perRule[rule] ?? 0) + count;
      }
    }
    return {
      generatedAt: new Date().toISOString(),
      enforcement: config.enforcement,
      count: agents.length,
      hits: sum((agent) => agent.hits),
      annotated: sum((agent) => agent.annotated),
      denied: sum((agent) => agent.denied),
      wouldDeny: sum((agent) => agent.wouldDeny),
      perRule: Object.fromEntries(Object.entries(perRule).sort()),
      agents,
    };
  };

  // Prime the process-level controller so an agentless call is governed from the
  // first call rather than only after some agent has run.
  controllerFor(undefined);

  ctx.effect(function* registerGuard() {
    // ── Outbound face: a synchronous registry veto. ──────────────────────────
    // A registry veto is monotonic — no later listener can turn it back into an
    // admission — which is why a value-shaped credential is refused here rather
    // than after dispatch.
    yield ctx.tools.guard((exec) => {
      const tool = String(exec?.name ?? '');
      const surface = surfaceFor(tool, config);
      if (!surface.args) return undefined;
      const controller = controllerFor(exec.agent);
      const callKey = `out:${String(exec?.callId ?? '')}`;
      for (const { path, text } of outboundTexts(exec.arguments, config)) {
        const judgement = controller.judge(text, 'outbound', tool, `arguments.${path}`, callKey);
        if (judgement.enforce) return judgement.reason;
      }
      return undefined;
    });

    // ── Inbound face: results arriving from outside. ─────────────────────────
    // An inbound deny replaces the result with a model-facing block, which is
    // the only way to keep untrusted external credential material out of the
    // context. Annotation returns `next()` unchanged and is silent by design:
    // a model that could tell "that was close" would have a ruler for the
    // threshold.
    yield ctx.on('tools/post-execute', async (exec, result, next) => {
      const tool = String(exec?.name ?? '');
      const surface = surfaceFor(tool, config);
      if (!surface.result) return next();
      const controller = controllerFor(exec.agent);
      const callKey = `in:${String(exec?.callId ?? '')}`;
      for (const { path, text } of inboundTexts(result, config)) {
        const judgement = controller.judge(text, 'inbound', tool, `result.${path}`, callKey);
        if (judgement.enforce) {
          return { kind: 'block', feedback: [{ type: 'text', text: String(judgement.feedback) }] };
        }
      }
      return next();
    });

    // Per-agent state is dropped with the agent, so a long-lived Host does not
    // accumulate governors for retired sessions.
    yield ctx.on('agent/disposed', ({ agent }) => {
      const key = agent?.id === undefined ? '' : String(agent.id);
      if (controllers.delete(key)) return;
    });

    if (config.statusTool) {
      yield ctx.tools.register({
        name: 'shape_status',
        description:
          'Report the Shape Guard state for this session: enforcement mode, annotated and denied hit '
          + 'counts, hits per rule label and per relay face, the number of distinct span digests, and the '
          + 'integrity of the shared audit chain. Read-only, and exempt from the guard itself.',
        parameters: { type: 'object', properties: {}, additionalProperties: false },
        output: {
          schema: {
            type: 'object',
            additionalProperties: false,
            required: [
              'enforcement', 'hits', 'annotated', 'denied', 'wouldDeny', 'distinctShapes',
              'chainStatus', 'chainPath', 'report',
            ],
            properties: {
              enforcement: { type: 'string' },
              hits: { type: 'integer' },
              annotated: { type: 'integer' },
              denied: { type: 'integer' },
              wouldDeny: { type: 'integer' },
              distinctShapes: { type: 'integer' },
              chainStatus: { type: 'string' },
              chainPath: { type: 'string' },
              report: { type: 'string' },
            },
          },
          render: (_args, value) => [{ type: 'text', text: String(value.report) }],
        },
        execute(_args, exec) {
          const status = controllerFor(exec.agent).status();
          return Promise.resolve({
            enforcement: status.enforcement,
            hits: status.hits,
            annotated: status.annotated,
            denied: status.denied,
            wouldDeny: status.wouldDeny,
            distinctShapes: status.distinctShapes,
            chainStatus: status.chain.status,
            chainPath: status.chainPath ?? '(memory only)',
            report: controllerFor(exec.agent).report(),
          });
        },
        presentCall: () => ({ card: 'generic', title: 'Shape Guard status', kind: 'other' }),
      });
    }
  }, 'shape-guard: registrations');

  if (config.humanCommands) {
    ctx.inject(['commands'], (scope) => {
      scope.commands.register({
        name: 'shape',
        description: 'Inspect the Shape Guard (relay-content hits, rule table, shared audit chain)',
        input: { hint: 'status | fleet | rules | surface | chain' },
        recordInput: false,
        handler: (invocation) => {
          const controller = controllerFor(invocation.agent);
          const [subcommand = 'status'] = invocation.rawInput.trim().split(/\s+/, 1);
          switch (subcommand.toLowerCase()) {
            case '':
            case 'status':
              return { kind: 'success', text: controller.report() };
            case 'fleet': {
              const view = fleet();
              const lines = [
                `Shape Guard fleet — ${view.count} governed agent${view.count === 1 ? '' : 's'} `
                  + `(enforcement: ${view.enforcement})`,
                `  hits ${view.hits} (${view.annotated} annotated, ${view.denied} denied, ${view.wouldDeny} would-deny)`,
              ];
              for (const [rule, count] of Object.entries(view.perRule)) {
                lines.push(`  ${rule.padEnd(32)} ${count}`);
              }
              return { kind: 'success', text: lines.join('\n') };
            }
            case 'rules':
              return {
                kind: 'success',
                text: controller.report(),
              };
            case 'surface': {
              // The surface table is data, so it is printed from the data rather
              // than restated — a prose copy would drift.
              const lines = ['Shape Guard scan surface (IN faces are scanned; OUT faces are not):'];
              for (const [tool, entry] of config.surface) {
                const faces = [entry.args ? 'arguments' : null, entry.result ? 'result' : null]
                  .filter(Boolean).join(' + ');
                lines.push(`  ${tool.padEnd(16)} ${faces.padEnd(18)} ${entry.reason}`);
              }
              return { kind: 'success', text: lines.join('\n') };
            }
            case 'chain': {
              const reading = verifyChain(controller.chainPath);
              return {
                kind: 'success',
                text: `chain ${controller.chainPath ?? '(memory only)'}: ${reading.status} · `
                  + `${reading.entries} entries · ${reading.chained} chained · ${reading.legacy} legacy · `
                  + `${reading.interleaved} interleaved · ${reading.forks} forks · ${reading.corrupt} corrupt`
                  + (reading.reason.length > 0 ? ` · ${reading.reason}` : ''),
              };
            }
            default:
              return {
                kind: 'error',
                text: `Unknown subcommand ${JSON.stringify(subcommand)}. `
                  + 'Usage: /shape status | fleet | rules | surface | chain',
              };
          }
        },
      });
    });
  }

  // The Client half polls this read-only endpoint. Read-only by construction:
  // the page can observe the guard, never steer it, and anything but a safe
  // method is refused rather than ignored.
  ctx.inject(['webServer'], (scope) => {
    scope.webServer.register({
      kind: 'exact',
      path: '/shape/state',
      handler: (req, res) => {
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          res.writeHead(405, { allow: 'GET, HEAD', 'content-type': 'text/plain; charset=utf-8' });
          res.end('shape-guard: /shape/state is read-only\n');
          return;
        }
        const url = new URL(req.url ?? '/shape/state', 'http://localhost');
        const wanted = url.searchParams.get('agent');
        const body = wanted !== null && controllers.has(wanted)
          ? { ...controllerFor({ id: wanted }).status(), fleet: fleet() }
          : fleet();
        const payload = JSON.stringify(body);
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          'content-length': Buffer.byteLength(payload),
        });
        res.end(payload);
      },
    });
  });

  ctx.logger?.info?.(
    `shape-guard active (${config.enforcement}): annotate + account, deny only value-shaped credentials; `
    + `chain=${chainDir ?? '(memory only)'}`,
  );
}

export { Action, ShapeController, inboundTexts, outboundTexts, surfaceFor, verifyChain };
