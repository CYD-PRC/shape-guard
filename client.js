/**
 * Shape Guard — Client half.
 *
 * Plain browser JavaScript: the module table supplies React and nothing else is
 * imported. Styling uses only `--dsw-alias-*` theme tokens, so the badge and the
 * panel follow light/dark with the rest of the application, and every value is
 * fetched from the Host's read-only `/shape/state` route on the page's own
 * origin.
 *
 * Registration is defensive by design: a Client component that throws blanks its
 * whole slot entry, so every value read here is guarded and a failed fetch
 * degrades to a "not connected" state rather than an exception.
 *
 * The panel shows labels and counts only. There is nothing else on the wire to
 * show: the host's state endpoint carries rule labels, offsets, and digests, and
 * never a matched value — so the Client half cannot leak what the Host refused to
 * record.
 */
window.__ModuleLoader__.load({
  id: '@cyd-prc/dsh-shape-guard',
  factory(require) {
    const React = require('react');
    const h = React.createElement;

    /** Poll interval for the live badge, in milliseconds. */
    const POLL_MS = 2000;

    const REPORTS = {
      en: {
        title: 'Shape Guard',
        subtitle: 'Relay-content shape guard',
        hits: 'hits',
        annotated: 'annotated',
        denied: 'denied',
        wouldDeny: 'would-deny',
        shapes: 'distinct shapes',
        enforcement: 'enforcement',
        perRule: 'Hits per rule',
        perFace: 'Hits per relay face',
        rule: 'rule',
        count: 'hits',
        face: 'face',
        chain: 'Audit chain',
        chainStatus: 'status',
        chained: 'chained',
        forks: 'forks',
        observe: 'Observe mode: nothing is denied, every hit is measured only.',
        noHits: 'No relay-content hits in this session.',
        unavailable: 'Shape Guard: state unavailable',
        agents: 'governed agents',
      },
      zh: {
        title: '形态守卫',
        subtitle: '中继内容形态守卫',
        hits: '命中数',
        annotated: '注解数',
        denied: '拒绝数',
        wouldDeny: '本会拒绝',
        shapes: '不同形态数',
        enforcement: '执行档',
        perRule: '分规则命中',
        perFace: '分中继面命中',
        rule: '规则',
        count: '命中',
        face: '面',
        chain: '审计链',
        chainStatus: '状态',
        chained: '已链条目',
        forks: '分叉',
        observe: '观测模式：不拒绝任何内容，只记录判定。',
        noHits: '本会话没有中继内容命中。',
        unavailable: '形态守卫：状态不可用',
        agents: '受治 agent',
      },
    };

    /**
     * Pick the dictionary for the active locale, defaulting to English.
     * @param localeId - the locale id reported by the Client locale service.
     * @returns the dictionary.
     */
    function dictionary(localeId) {
      return String(localeId ?? '').toLowerCase().startsWith('zh') ? REPORTS.zh : REPORTS.en;
    }

    /**
     * Poll the Host's shape state endpoint.
     * @param pollMs - interval in milliseconds; `0` fetches once.
     * @returns `{ state, error }`, both null while the first fetch is in flight.
     */
    function useShapeState(pollMs) {
      const [state, setState] = React.useState(null);
      const [error, setError] = React.useState(null);
      React.useEffect(() => {
        let cancelled = false;
        const load = () => {
          fetch('/shape/state', { headers: { accept: 'application/json' } })
            .then((response) => (response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`))))
            .then((body) => {
              if (cancelled) return;
              setState(body);
              setError(null);
            })
            .catch((failure) => {
              if (cancelled) return;
              setState(null);
              setError(failure?.message ?? 'unavailable');
            });
        };
        load();
        if (!pollMs) return () => { cancelled = true; };
        const timer = setInterval(load, POLL_MS);
        return () => {
          cancelled = true;
          clearInterval(timer);
        };
      }, [pollMs]);
      return { state, error };
    }

    const colors = {
      text: 'var(--dsw-alias-label-primary)',
      muted: 'var(--dsw-alias-label-secondary)',
      border: 'var(--dsw-alias-border-l1)',
      surface: 'var(--dsw-alias-bg-layer-2)',
      ok: 'var(--dsw-alias-state-success-primary)',
      warn: 'var(--dsw-alias-state-warn-primary)',
      error: 'var(--dsw-alias-state-error-primary)',
      idle: 'var(--dsw-alias-state-idle-primary)',
    };

    const box = {
      border: `1px solid ${colors.border}`,
      borderRadius: 8,
      padding: 12,
      background: colors.surface,
      color: colors.text,
    };
    const cell = { padding: '4px 8px', textAlign: 'left', fontVariantNumeric: 'tabular-nums' };
    const table = { borderCollapse: 'collapse', width: '100%', fontSize: 12 };

    /**
     * One labelled reading.
     * @param props - `label`, `value`, optional `tone`.
     * @returns the element.
     */
    function Metric(props) {
      return h('div', { style: { minWidth: 84 } },
        h('div', { style: { color: colors.muted, fontSize: 11 } }, props.label),
        h('div', { style: { fontWeight: 600, color: props.tone ?? colors.text } }, String(props.value)));
    }

    /**
     * The dock badge: a one-line live summary, and the detail on hover.
     * @param props - slot props, including the active locale.
     * @returns the element.
     */
    function GuardBadge(props) {
      const dict = dictionary(props?.locale?.id);
      const { state, error } = useShapeState(POLL_MS);
      if (error !== null && state === null) {
        return h('span', {
          title: `${dict.unavailable}: ${String(error)}`,
          style: { color: colors.muted, fontSize: 12, padding: '2px 8px' },
        }, `⬡ ${dict.title}: —`);
      }
      if (state === null) {
        return h('span', { style: { color: colors.muted, fontSize: 12, padding: '2px 8px' } }, `⬡ ${dict.title}: …`);
      }
      const denied = Number(state.denied ?? 0);
      const annotated = Number(state.annotated ?? 0);
      const tone = denied > 0 ? colors.error : (annotated > 0 ? colors.warn : colors.ok);
      const parts = [`⬡ ${dict.title}`, `${dict.hits} ${Number(state.hits ?? 0)}`];
      if (denied > 0) parts.push(`${dict.denied} ${denied}`);
      return h('span', {
        title: `${dict.subtitle} · ${dict.enforcement}: ${state.enforcement} · ${dict.chained}: `
          + `${state.chain?.chained ?? 0}`,
        style: {
          color: tone,
          fontSize: 12,
          padding: '2px 8px',
          border: `1px solid ${colors.border}`,
          borderRadius: 999,
          fontVariantNumeric: 'tabular-nums',
        },
      }, parts.join(' · '));
    }

    /**
     * The settings panel: counts per rule and per relay face, plus chain health.
     * @param props - slot props, including the active locale.
     * @returns the element.
     */
    function GuardPanel(props) {
      const dict = dictionary(props?.locale?.id);
      const { state, error } = useShapeState(0);
      if (error !== null && state === null) {
        return h('div', { style: box }, `${dict.unavailable}: ${String(error)}`);
      }
      if (state === null) {
        return h('div', { style: box }, `…`);
      }

      const perRule = Object.entries(state.perRule ?? {});
      const perFace = Object.entries(state.perFace ?? {});
      const chain = state.chain ?? {};
      const agents = state.agents ?? [];

      return h('div', { style: { display: 'grid', gap: 12 } },
        h('div', { style: box },
          h('div', { style: { fontWeight: 600 } }, dict.title),
          h('div', { style: { color: colors.muted, fontSize: 12, marginBottom: 8 } }, dict.subtitle),
          h('div', { style: { display: 'flex', flexWrap: 'wrap', gap: 14 } }, [
            h(Metric, { key: 'h', label: dict.hits, value: state.hits ?? 0 }),
            h(Metric, { key: 'a', label: dict.annotated, value: state.annotated ?? 0 }),
            h(Metric, {
              key: 'd',
              label: dict.denied,
              value: state.denied ?? 0,
              tone: Number(state.denied ?? 0) > 0 ? colors.error : undefined,
            }),
            h(Metric, { key: 'w', label: dict.wouldDeny, value: state.wouldDeny ?? 0 }),
            h(Metric, { key: 'e', label: dict.enforcement, value: state.enforcement ?? 'n/a' }),
            h(Metric, { key: 's', label: dict.shapes, value: state.distinctShapes ?? 0 }),
            h(Metric, { key: 'n', label: dict.agents, value: state.count ?? 0 }),
          ]),
          state.enforcement === 'observe' && h('div', {
            style: { color: colors.warn, fontSize: 12, marginTop: 8 },
          }, dict.observe),
          Number(state.hits ?? 0) === 0 && h('div', {
            style: { color: colors.muted, fontSize: 12, marginTop: 8 },
          }, dict.noHits)),

        perRule.length > 0 && h('div', { style: box },
          h('div', { style: { fontWeight: 600, marginBottom: 6 } }, dict.perRule),
          h('table', { style: table },
            h('thead', null, h('tr', null, [dict.rule, dict.count]
              .map((label, index) => h('th', { key: index, style: { ...cell, color: colors.muted } }, label)))),
            h('tbody', null, perRule
              .sort((a, b) => b[1] - a[1])
              .map(([rule, count]) => h('tr', { key: rule },
                h('td', { style: cell }, rule),
                h('td', { style: cell }, String(count))))))),

        perFace.length > 0 && h('div', { style: box },
          h('div', { style: { fontWeight: 600, marginBottom: 6 } }, dict.perFace),
          h('table', { style: table },
            h('thead', null, h('tr', null, [dict.face, dict.count]
              .map((label, index) => h('th', { key: index, style: { ...cell, color: colors.muted } }, label)))),
            h('tbody', null, perFace
              .sort((a, b) => b[1] - a[1])
              .map(([face, count]) => h('tr', { key: face },
                h('td', { style: cell }, face),
                h('td', { style: cell }, String(count))))))),

        h('div', { style: box },
          h('div', { style: { fontWeight: 600, marginBottom: 6 } }, dict.chain),
          h('div', { style: { display: 'flex', flexWrap: 'wrap', gap: 14 } }, [
            h(Metric, {
              key: 'st',
              label: dict.chainStatus,
              value: chain.status ?? 'n/a',
              tone: chain.status === 'verified' ? colors.ok : colors.warn,
            }),
            h(Metric, { key: 'ch', label: dict.chained, value: chain.chained ?? 0 }),
            h(Metric, {
              key: 'f',
              label: dict.forks,
              value: chain.forks ?? 0,
              tone: Number(chain.forks ?? 0) > 0 ? colors.error : undefined,
            }),
          ]),
          agents.length > 0 && h('table', { style: { ...table, marginTop: 8 } },
            h('thead', null, h('tr', null, ['', dict.hits, dict.denied, dict.chainStatus]
              .map((label, index) => h('th', { key: index, style: { ...cell, color: colors.muted } }, label)))),
            h('tbody', null, agents.slice(0, 20).map((agent) => h('tr', { key: String(agent.agentId) },
              h('td', { style: cell }, String(agent.agentId ?? '(process)').slice(-18)),
              h('td', { style: cell }, String(agent.hits ?? 0)),
              h('td', { style: cell }, String(agent.denied ?? 0)),
              h('td', { style: cell }, String(agent.chain?.status ?? 'n/a'))))))),
      );
    }

    return {
      inject: ['slots'],
      /**
       * Register both contributions through `ctx.slots.inject`, so each is
       * installed when its owning declaration exists and removed when it
       * collapses.
       * @param ctx - the Client plugin context.
       */
      apply(ctx) {
        ctx.slots.inject('conversation.input.dock', () => ctx.slots.register({
          name: 'conversation.input.dock',
          id: 'shape-guard-badge',
          order: 41,
        }, GuardBadge));
        ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section',
          id: 'shape-guard',
          order: 61,
          label: 'Shape Guard',
        }, GuardPanel));
      },
    };
  },
});
