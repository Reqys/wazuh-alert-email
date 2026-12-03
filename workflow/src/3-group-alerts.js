// Puts similar alerts together and decides which groups are emailed now.
//
//   group key   alerts with a source IP  -> one group per IP (any rule, any system)
//               alerts without one       -> one group per rule (any system)
//   emailed now a new group, or a group whose level went up
//   held back   a group that was emailed less than repeat_minutes ago; its alerts
//               are counted and sent as one update email when the time is up
//
// Nothing is written to the static data here. The new state is passed on and
// stored by "Save state" after the emails were sent.

const ctx = $('Build alert query').item.json;
const { settings, window } = ctx;
const notes = [...(ctx.notes || [])];
const store = $getWorkflowStaticData('global');
const nowMs = $now.toMillis();
const repeatMs = Number(settings.repeat_minutes ?? 30) * 60_000;
const KEEP_MS = 6 * 3_600_000;
const MAX_KEYS = 300;

if ($json.error || !$json.hits) {
  const reason = $json.error ? (typeof $json.error === 'string' ? $json.error : ($json.error.message || 'request failed')) : 'no hits in the answer';
  return {
    json: {
      settings, window, emails: [], send: false, state: null,
      history_query: { size: 0, query: { match_none: {} } },
      result: `Could not read alerts from the indexer: ${reason}. The same time range is read again on the next run.`,
    },
  };
}

const alerts = ($json.hits.hits || []).map((h) => h._source).filter((a) => a && a.rule);
const total = Number($json.hits.total?.value ?? alerts.length);
if (total > alerts.length) {
  notes.push(`${total} alerts in this run, only the ${alerts.length} highest-level ones were read (max_alerts_per_run)`);
}

// ---- helpers
const clone = (value) => JSON.parse(JSON.stringify(value)); // structuredClone is not available in the Code node
const NOT_AN_IP = new Set(['', '-', '::1', '127.0.0.1', '0.0.0.0', 'LOCAL', 'localhost']);
function sourceIp(a) {
  for (const [field, value] of [['data.srcip', a.data?.srcip], ['data.win.eventdata.ipAddress', a.data?.win?.eventdata?.ipAddress]]) {
    const ip = String(value ?? '').trim();
    if (!NOT_AN_IP.has(ip)) return { ip, field };
  }
  return null;
}
// What the alert is about, for the "affected items" list (file, CVE, check, user...)
function subject(a) {
  const v = a.data?.vulnerability;
  if (a.syscheck?.path) return a.syscheck.path;
  if (v?.cve) return `${v.cve}${v.package?.name ? ` (${v.package.name}${v.package.version ? ' ' + v.package.version : ''})` : ''}`;
  if (a.data?.sca?.check?.title) return a.data.sca.check.title;
  if (a.data?.virustotal?.source?.file) return a.data.virustotal.source.file;
  if (a.data?.audit?.command) return a.data.audit.command;
  if (a.data?.url) return String(a.data.url).slice(0, 120);
  const user = a.data?.dstuser || a.data?.srcuser || a.data?.win?.eventdata?.targetUserName;
  if (user) return `user ${user}`;
  return null;
}
function slim(a) {
  return {
    ...a,
    full_log: a.full_log ? String(a.full_log).slice(0, 4000) : undefined,
    previous_output: a.previous_output ? String(a.previous_output).slice(0, 1500) : undefined,
  };
}
function bump(map, key, n = 1) {
  if (key in map) map[key] += n;
  else if (Object.keys(map).length < MAX_KEYS) map[key] = n;
}
const better = (a, b) => (Number(a.rule.level) !== Number(b.rule.level)
  ? Number(a.rule.level) > Number(b.rule.level)
  : String(a.timestamp) > String(b.timestamp));

function summarize(key, list) {
  const src = key.startsWith('ip:') ? sourceIp(list[0]) : null;
  const s = {
    key, type: src ? 'ip' : 'rule', ip: src?.ip ?? null, ip_field: src?.field ?? null,
    count: 0, max_level: 0, first: null, last: null, lead: null,
    rules: {}, agents: {}, items: {}, logs: [],
  };
  for (const a of list) {
    const level = Number(a.rule.level ?? 0);
    const id = String(a.rule.id);
    s.count++;
    s.max_level = Math.max(s.max_level, level);
    if (!s.first || a.timestamp < s.first) s.first = a.timestamp;
    if (!s.last || a.timestamp > s.last) s.last = a.timestamp;
    if (!s.lead || better(a, s.lead)) s.lead = a;
    if (s.rules[id]) s.rules[id].count++;
    else if (Object.keys(s.rules).length < MAX_KEYS) s.rules[id] = { description: a.rule.description ?? '', level, groups: a.rule.groups || [], count: 1 };
    bump(s.agents, a.agent?.name || '-');
    const item = subject(a);
    if (item) bump(s.items, item);
    if (a.full_log && s.logs.length < 3 && !s.logs.some((l) => l.rule === id)) {
      s.logs.push({ rule: id, agent: a.agent?.name || '-', log: String(a.full_log).slice(0, 2000) });
    }
  }
  s.lead = slim(s.lead);
  return s;
}

function merge(a, b) {
  if (!a) return b;
  const m = {
    ...b,
    count: a.count + b.count,
    max_level: Math.max(a.max_level, b.max_level),
    first: a.first < b.first ? a.first : b.first,
    last: a.last > b.last ? a.last : b.last,
    lead: better(a.lead, b.lead) ? a.lead : b.lead,
    rules: clone(a.rules), agents: { ...a.agents }, items: { ...a.items },
    logs: [...a.logs],
  };
  for (const [id, r] of Object.entries(b.rules)) {
    if (m.rules[id]) m.rules[id].count += r.count;
    else if (Object.keys(m.rules).length < MAX_KEYS) m.rules[id] = { ...r };
  }
  for (const [k, n] of Object.entries(b.agents)) bump(m.agents, k, n);
  for (const [k, n] of Object.entries(b.items)) bump(m.items, k, n);
  for (const l of b.logs) if (m.logs.length < 3 && !m.logs.some((x) => x.rule === l.rule)) m.logs.push(l);
  return m;
}

// ---- group the new alerts
const byKey = new Map();
for (const a of alerts) {
  const src = sourceIp(a);
  const key = src ? `ip:${src.ip}` : `rule:${a.rule.id}`;
  if (!byKey.has(key)) byKey.set(key, []);
  byKey.get(key).push(a);
}

// ---- decide: email now, or hold back
const groups = clone(store.groups || {});
const toSend = [];
let held = 0;
for (const [key, list] of byKey) {
  const fresh = summarize(key, list);
  const prev = groups[key];
  const quiet = prev && nowMs - prev.sent < repeatMs;
  if (quiet && fresh.max_level <= prev.level) {
    prev.pending = merge(prev.pending, fresh);
    held += fresh.count;
  } else {
    toSend.push({
      ...merge(prev?.pending, fresh),
      update: Boolean(prev), previous_sent: prev?.sent ?? null, escalated: Boolean(quiet),
    });
  }
}
// groups with held-back alerts whose waiting time is over
for (const [key, prev] of Object.entries(groups)) {
  if (prev.pending && !byKey.has(key) && nowMs - prev.sent >= repeatMs) {
    toSend.push({ ...prev.pending, update: true, previous_sent: prev.sent, escalated: false });
  }
}

toSend.sort((a, b) => b.max_level - a.max_level || b.count - a.count);
const max = Math.max(1, Number(settings.max_emails_per_run || 10));
const emails = toSend.slice(0, max);
const rest = toSend.slice(max);
if (rest.length) {
  emails.push({
    overflow: true,
    max_level: Math.max(...rest.map((g) => g.max_level)),
    count: rest.reduce((n, g) => n + g.count, 0),
    first: rest.map((g) => g.first).sort()[0],
    last: rest.map((g) => g.last).sort().pop(),
    groups: rest.map((g) => ({
      key: g.key, type: g.type, ip: g.ip, count: g.count, max_level: g.max_level,
      rule: g.lead.rule.id, description: g.lead.rule.description, agents: Object.keys(g.agents).length,
    })),
  });
}
for (const g of toSend) groups[g.key] = { sent: nowMs, level: g.max_level, pending: null };
for (const [key, g] of Object.entries(groups)) {
  if (!g.pending && nowMs - g.sent > Math.max(KEEP_MS, repeatMs)) delete groups[key];
}

// ---- one history lookup for all source IPs in the emails
const days = Number(settings.indexer?.lookback_days || 7);
const ipGroups = emails.filter((g) => g.type === 'ip').slice(0, 20);
ipGroups.forEach((g, i) => { g.history_id = `ip${i}`; });
const history_query = settings.indexer?.history !== false && ipGroups.length ? {
  size: 0,
  query: { bool: { filter: [{ range: { timestamp: { gte: `now-${days}d` } } }] } },
  aggs: {
    ips: {
      filters: {
        filters: Object.fromEntries(ipGroups.map((g) => [g.history_id, {
          bool: { should: [{ term: { 'data.srcip': g.ip } }, { term: { 'data.win.eventdata.ipAddress': g.ip } }], minimum_should_match: 1 },
        }])),
      },
      aggs: {
        systems: { terms: { field: 'agent.name', size: 10 } },
        system_count: { cardinality: { field: 'agent.name' } },
        first: { min: { field: 'timestamp' } },
        last24h: { filter: { range: { timestamp: { gte: 'now-24h' } } } },
        logins: {
          filter: {
            bool: {
              should: [{ terms: { 'rule.groups': ['authentication_success'] } }, { terms: { 'rule.id': ['40112'] } }],
              minimum_should_match: 1,
            },
          },
        },
      },
    },
  },
} : { size: 0, query: { match_none: {} } };

const sentAlerts = emails.reduce((n, g) => n + g.count, 0);
const result = `${alerts.length} new alert(s) between ${window.from} and ${window.to}: `
  + `${emails.length} email(s) for ${sentAlerts} alert(s), ${held} held back for an update email`
  + (notes.length ? ` (${notes.join('; ')})` : '');

return {
  json: {
    settings, window, emails, send: emails.length > 0,
    state: { cursor: window.to, groups },
    history_query, result, notes,
  },
};
