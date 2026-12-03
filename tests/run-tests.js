// Unit tests for the n8n Code nodes in workflow/src/ (no n8n needed, plain Node.js 18+):
//   node tests/run-tests.js
// Each node's code runs as-is, with the n8n globals ($json, $now, ...) stubbed.
const fs = require('fs');
const path = require('path');
const assert = require('assert/strict');

const SRC = path.join(__dirname, '..', 'workflow', 'src');
const load = (file) => fs.readFileSync(path.join(SRC, file), 'utf8')
  .replace(/^\/\/ @include (\S+)\s*$/m, (m, f) => fs.readFileSync(path.join(SRC, f), 'utf8'));

function runNode(file, { json = {}, now = NOW, staticData = {}, nodes = {} }) {
  // structuredClone is shadowed: n8n's Code node sandbox does not have it
  const fn = new Function('$json', '$now', '$getWorkflowStaticData', '$', '$input', 'structuredClone', load(file));
  const node = (name) => ({ item: { json: nodes[name] }, first: () => ({ json: nodes[name] }) });
  return fn(json, now, () => staticData, node, { first: () => ({ json }) });
}

const T0 = Date.UTC(2026, 11, 3, 13, 30, 0);
const at = (ms) => ({ toMillis: () => ms, zoneName: 'UTC' });
const NOW = at(T0);
const iso = (ms) => new Date(ms).toISOString();

const SAMPLES = JSON.parse(fs.readFileSync(path.join(__dirname, 'sample-alerts.json'), 'utf8'));
const sample = (ruleId, n = 0) => structuredClone(SAMPLES.filter((a) => a.rule.id === String(ruleId))[n]);
// alerts as the indexer returns them
const hits = (alerts, total) => ({
  hits: {
    total: { value: total ?? alerts.length },
    hits: alerts.map((a, i) => ({ _source: { timestamp: iso(T0 - 90_000 + i * 1000), id: `1.${i}`, ...a } })),
  },
});

const base = runNode('1-settings.js', {}).json;
function settings(overrides = {}) {
  const s = structuredClone(base.settings);
  return { ...s, ...overrides, indexer: { ...s.indexer, ...(overrides.indexer || {}) } };
}
function query(staticData = {}, now = NOW, s = settings()) {
  return runNode('2-build-alert-query.js', { json: { settings: s }, now, staticData }).json;
}
function group(alerts, { staticData = {}, now = NOW, s = settings(), answer } = {}) {
  const q = query(staticData, now, s);
  return runNode('3-group-alerts.js', { json: answer ?? hits(alerts), now, staticData, nodes: { 'Build alert query': q } }).json;
}
function emails(alerts, { s = settings(), history = {}, staticData = {} } = {}) {
  const g = group(alerts, { s, staticData });
  return runNode('4-build-emails.js', { json: history, nodes: { 'Group alerts': g } }).map((i) => i.json);
}
const ATTACK = () => [sample(5712), sample(5763), sample(40112)];

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

// ------------------------------------------------------------------ query
test('query: first run reads the last two minutes, up to now minus the lag', () => {
  const q = query();
  assert.equal(q.window.to, iso(T0 - 45_000));
  assert.equal(q.window.from, iso(T0 - 45_000 - 120_000));
  assert.deepEqual(q.alert_query.query.bool.filter[1].bool.should, [{ range: { 'rule.level': { gte: 10 } } }]);
  assert.deepEqual(q.alert_query.sort[0], { 'rule.level': 'desc' });
});

test('query: continues at the stored cursor', () => {
  const q = query({ cursor: iso(T0 - 100_000) });
  assert.equal(q.window.from, iso(T0 - 100_000));
});

test('query: after a long outage it goes back max_catchup_minutes only, and says so', () => {
  const q = query({ cursor: iso(T0 - 5 * 3_600_000) });
  assert.equal(q.window.from, iso(T0 - 45_000 - 60 * 60_000));
  assert.match(q.notes.join(), /were skipped/);
});

test('query: include_rules are read whatever their level, exclude_rules never', () => {
  const q = query({}, NOW, settings({ include_rules: [5902, '550'], exclude_rules: ['1002'] }));
  assert.deepEqual(q.alert_query.query.bool.filter[1].bool.should[1], { terms: { 'rule.id': ['5902', '550'] } });
  assert.deepEqual(q.alert_query.query.bool.must_not, [{ terms: { 'rule.id': ['1002'] } }]);
});

// --------------------------------------------------------------- grouping
test('grouping: three rules on two systems from one IP are one email', () => {
  const g = group(ATTACK());
  assert.equal(g.emails.length, 1);
  const e = g.emails[0];
  assert.equal(e.key, 'ip:203.0.113.50');
  assert.equal(e.count, 3);
  assert.equal(e.max_level, 12);
  assert.equal(e.lead.rule.id, '40112', 'the highest-level alert leads');
  assert.deepEqual(Object.keys(e.rules).sort(), ['40112', '5712', '5763']);
  assert.deepEqual(e.agents, { web01: 2, web02: 1 });
  assert.equal(g.send, true);
});

test('grouping: the same rule on many systems is one email that lists them', () => {
  const g = group([sample(550, 0), sample(550, 1), sample(550, 2)]);
  assert.equal(g.emails.length, 1);
  assert.equal(g.emails[0].key, 'rule:550');
  assert.deepEqual(Object.keys(g.emails[0].agents), ['app01', 'app02', 'app03']);
  assert.deepEqual(g.emails[0].items, { '/etc/ssh/sshd_config': 2, '/etc/sudoers': 1 });
});

test('grouping: many CVEs on one system are one email, each CVE listed', () => {
  const e = group([sample(23506, 0), sample(23506, 1)]).emails[0];
  assert.equal(e.count, 2);
  assert.deepEqual(Object.keys(e.items), ['CVE-2024-6387 (openssh-server 1:9.6p1-3ubuntu13)', 'CVE-2024-3094 (liblzma5 5.6.0-0.2)']);
});

test('grouping: a Windows source IP groups too; unrelated alerts stay separate', () => {
  const g = group([...ATTACK(), sample(60204), sample(100200)]);
  assert.deepEqual(g.emails.map((e) => e.key).sort(), ['ip:10.0.5.23', 'ip:203.0.113.50', 'rule:100200']);
  assert.equal(g.emails.find((e) => e.key === 'ip:10.0.5.23').ip_field, 'data.win.eventdata.ipAddress');
});

test('grouping: loopback and "-" are not source IPs', () => {
  const a = sample(60204);
  a.data.win.eventdata.ipAddress = '-';
  assert.equal(group([a]).emails[0].key, 'rule:60204');
});

test('repeat: more alerts of an emailed group are held, then sent as one update', () => {
  const store = {};
  const first = group(ATTACK(), { staticData: store });
  Object.assign(store, first.state);
  // 10 minutes later: same IP again -> held
  const t1 = T0 + 10 * 60_000;
  const second = group([sample(5712), sample(5712)], { staticData: store, now: at(t1) });
  assert.equal(second.send, false);
  assert.equal(second.state.groups['ip:203.0.113.50'].pending.count, 2);
  assert.match(second.result, /2 held back/);
  Object.assign(store, second.state);
  // 31 minutes after the first email, nothing new: the update goes out
  const third = group([], { staticData: store, now: at(T0 + 31 * 60_000) });
  assert.equal(third.emails.length, 1);
  assert.equal(third.emails[0].update, true);
  assert.equal(third.emails[0].count, 2);
  assert.equal(third.state.groups['ip:203.0.113.50'].pending, null);
});

test('repeat: a higher level is not held back', () => {
  const store = {};
  Object.assign(store, group([sample(5712)], { staticData: store }).state);
  const g = group([sample(40112)], { staticData: store, now: at(T0 + 5 * 60_000) });
  assert.equal(g.emails.length, 1);
  assert.equal(g.emails[0].escalated, true);
  assert.equal(g.state.groups['ip:203.0.113.50'].level, 12);
});

test('repeat: after repeat_minutes a new alert is emailed again', () => {
  const store = {};
  Object.assign(store, group([sample(5712)], { staticData: store }).state);
  assert.equal(group([sample(5712)], { staticData: store, now: at(T0 + 31 * 60_000) }).emails.length, 1);
});

test('flood: more groups than max_emails_per_run -> the rest go into one summary email', () => {
  const many = Array.from({ length: 6 }, (_, i) => {
    const a = sample(100200);
    a.rule.id = String(100200 + i);
    a.rule.level = 10 + (i % 3);
    return a;
  });
  const g = group(many, { s: settings({ max_emails_per_run: 2 }) });
  assert.equal(g.emails.length, 3);
  assert.equal(g.emails[2].overflow, true);
  assert.equal(g.emails[2].groups.length, 4);
  assert.equal(Object.keys(g.state.groups).length, 6, 'all six count as emailed');
  assert.equal(g.emails[0].max_level, 12, 'highest levels get their own email');
});

test('state: nothing is written by the grouping node itself', () => {
  const store = {};
  group(ATTACK(), { staticData: store });
  assert.deepEqual(store, {});
});

test('state: the cursor moves to the end of the window, also when there were no alerts', () => {
  const g = group([]);
  assert.equal(g.send, false);
  assert.equal(g.state.cursor, iso(T0 - 45_000));
});

test('indexer down: nothing sent, state untouched, same range is read again', () => {
  const g = group([], { answer: { error: { message: 'connect ECONNREFUSED' } } });
  assert.equal(g.send, false);
  assert.equal(g.state, null);
  assert.match(g.result, /ECONNREFUSED/);
  const store = { cursor: 'keep' };
  const saved = runNode('5-save-state.js', { staticData: store, nodes: { 'Group alerts': g } })[0].json;
  assert.equal(saved.saved, false);
  assert.equal(store.cursor, 'keep');
});

test('save state: stores cursor and groups', () => {
  const store = {};
  const g = group(ATTACK());
  runNode('5-save-state.js', { staticData: store, nodes: { 'Group alerts': g } });
  assert.equal(store.cursor, g.state.cursor);
  assert.equal(store.groups['ip:203.0.113.50'].level, 12);
});

test('more alerts than max_alerts_per_run is reported', () => {
  const g = group([sample(5712)], { answer: hits([sample(5712)], 4000) });
  assert.match(g.result, /4000 alerts in this run, only the 1 highest-level/);
});

// ------------------------------------------------------------------ emails
test('email: grouped attack has subject, catalog text, rule table and both systems', () => {
  const [e] = emails(ATTACK());
  assert.equal(e.email.subject, '[Level 12] 203.0.113.50 -> 2 systems: Multiple authentication failures followed by a success. (3 alerts, 3 rules)');
  assert.equal(e.email.to, 'soc@yourcompany.example.com');
  assert.equal(e.catalog, 'login-success-after-failures');
  assert.match(e.email.html, /What this alert means/);
  assert.match(e.email.html, /possible account takeover/);
  assert.match(e.email.html, /5712 - sshd: brute force/);
  assert.match(e.email.html, /web02/);
  assert.match(e.email.html, /Other rules in this email/);
  assert.match(e.email.html, /Brute force \(many failed logins from one source\)/);
  assert.match(e.email.html, /Accepted password for root/);
});

test('email: single alert keeps the simple subject', () => {
  const [e] = emails([sample(40112)]);
  assert.equal(e.email.subject, '[Level 12] web01: Multiple authentication failures followed by a success.');
  assert.doesNotMatch(e.email.html, /In this email/);
  assert.match(e.email.html, /Earlier log lines/);
});

test('email: a rule that is not in the catalog gets the facts and the raw log', () => {
  const [e] = emails([sample(100200)]);
  assert.equal(e.catalog, null);
  assert.match(e.email.html, /no description for rule 100200/);
  assert.match(e.email.html, /signature mismatch merchant=4411/);
  assert.doesNotMatch(e.email.html, /What this alert means/);
});

test('email: file integrity, vulnerability, Windows and VirusTotal alerts show their own fields', () => {
  const s = settings({ min_level: 7 });
  const fim = emails([sample(550, 0), sample(550, 2)], { s })[0];
  assert.match(fim.email.subject, /^\[Level 7\] 2 systems: Integrity checksum changed\. \(2 alerts\)$/);
  assert.match(fim.email.html, /\/etc\/sudoers/);
  assert.match(fim.email.html, /Monitored file changed/);
  const vuln = emails([sample(23506, 0), sample(23506, 1)])[0];
  assert.match(vuln.email.html, /CVE-2024-3094 \(liblzma5 5\.6\.0-0\.2\)/);
  assert.match(vuln.email.html, /Critical \(CVSS/);
  const win = emails([sample(60204)])[0];
  assert.match(win.email.html, /4625 \(Microsoft-Windows-Security-Auditing\)/);
  assert.match(win.email.html, /j\.smith/);
  assert.equal(win.catalog, 'win-bruteforce');
  const vt = emails([sample(87105)])[0];
  assert.match(vt.email.html, /41\/70/);
});

test('email: "Open in Wazuh" button only with dashboard_url, with query and time range', () => {
  assert.doesNotMatch(emails(ATTACK())[0].email.html, /Open in Wazuh/);
  const [e] = emails(ATTACK(), { s: settings({ dashboard_url: 'https://wazuh.example.com/' }) });
  assert.match(e.email.html, /Open in Wazuh/);
  assert.ok(e.dashboard_url.startsWith('https://wazuh.example.com/app/threat-hunting#/overview/?tab=general&tabView=events'));
  const decoded = decodeURIComponent(e.dashboard_url);
  assert.match(decoded, /query:'data\.srcip:"203\.0\.113\.50"'/);
  assert.match(decoded, /time:\(from:'2026-12-03T13:23:30\.000Z',to:'2026-12-03T13:33:32\.000Z'\)/);
  const rule = emails([sample(550, 0), sample(550, 1)], { s: settings({ min_level: 7, dashboard_url: 'https://w' }) })[0];
  assert.match(decodeURIComponent(rule.dashboard_url), /query:'rule\.id:\(550\)'/);
  const one = emails([sample(100200)], { s: settings({ dashboard_url: 'https://w' }) })[0];
  assert.match(decodeURIComponent(one.dashboard_url), /rule\.id:\(100200\) and agent\.name:"pay01"/);
});

test('email: IP history line from the indexer answer', () => {
  const history = {
    aggregations: { ips: { buckets: { ip0: {
      doc_count: 159, system_count: { value: 2 }, systems: { buckets: [{ key: 'web01', doc_count: 150 }, { key: 'web02', doc_count: 9 }] },
      first: { value_as_string: '2026-12-01T08:49:28.677Z' }, last24h: { doc_count: 41 }, logins: { doc_count: 2 },
    } } } },
  };
  const [e] = emails(ATTACK(), { history });
  assert.match(e.email.html, /This IP, last 7 days/);
  assert.match(e.email.html, /159 alerts on 2 system\(s\) \(web01, web02\); 41 in the last 24 hours; first seen 01\/12, 08:49; successful logins: 2/);
  assert.doesNotMatch(emails(ATTACK(), { history: { error: { message: 'timeout' } } })[0].email.html, /This IP, last/);
});

test('email: update email says so', () => {
  const store = { cursor: iso(T0 - 100_000), groups: { 'ip:203.0.113.50': { sent: T0 - 40 * 60_000, level: 12, pending: null } } };
  const [e] = emails([sample(5712)], { staticData: store });
  assert.match(e.email.subject, /^\[UPDATE\] \[Level 10\]/);
  assert.match(e.email.html, /already emailed at 12:50/);
});

test('email: Turkish', () => {
  const [e] = emails(ATTACK(), { s: settings({ language: 'tr', dashboard_url: 'https://w' }) });
  assert.match(e.email.subject, /^\[Seviye 12\] 203\.0\.113\.50 -> 2 sistem: .* \(3 alarm, 3 kural\)$/);
  assert.match(e.email.html, /Bu alarm ne anlama geliyor/);
  assert.match(e.email.html, /Wazuh&#39;ta aç/);
});

test('email: summary email for the groups over the limit', () => {
  const many = Array.from({ length: 4 }, (_, i) => ({ ...sample(100200), rule: { ...sample(100200).rule, id: String(100200 + i) } }));
  const out = emails(many, { s: settings({ max_emails_per_run: 1 }) });
  assert.equal(out.length, 2);
  assert.match(out[1].email.subject, /3 more alert groups in this run \(3 alerts\)/);
  assert.match(out[1].email.html, /100203/);
});

test('email: log lines and descriptions are HTML-escaped', () => {
  const a = sample(100200);
  a.full_log = '<script>alert(1)</script>';
  a.rule.description = '<b>bold</b>';
  const [e] = emails([a]);
  assert.doesNotMatch(e.email.html, /<script>|<b>bold/);
  assert.match(e.email.html, /&lt;script&gt;/);
});

test('email: no placeholders or "undefined" left in any sample email, both languages', () => {
  for (const language of ['en', 'tr']) {
    for (const e of emails(SAMPLES.map((a) => structuredClone(a)), { s: settings({ language, min_level: 0, dashboard_url: 'https://w' }) })) {
      assert.doesNotMatch(e.email.subject + e.email.html.replace(/<a href="[^"]*"/g, ''), /undefined|\{\w+\}|NaN|Invalid Date/, `${language}: ${e.email.subject}`);
    }
  }
});

// ----------------------------------------------------------------- catalog
const CATALOG = new Function(`${fs.readFileSync(path.join(SRC, 'catalog.js'), 'utf8')}\nreturn CATALOG;`)();

test('catalog: every entry has complete English and Turkish text', () => {
  for (const e of CATALOG) {
    assert.ok((e.rules || e.groups || []).length, `${e.id}: no rules or groups`);
    for (const lang of ['en', 'tr']) {
      const x = e[lang];
      assert.ok(x && x.title && x.what && x.why && Array.isArray(x.check) && x.check.length, `${e.id}/${lang} incomplete`);
    }
  }
});

test('catalog: no rule ID or entry id is listed twice', () => {
  const seen = new Map();
  for (const e of CATALOG) {
    for (const id of e.rules || []) {
      assert.ok(!seen.has(id), `rule ${id} is in '${seen.get(id)}' and '${e.id}'`);
      seen.set(id, e.id);
    }
  }
  assert.equal(new Set(CATALOG.map((e) => e.id)).size, CATALOG.length);
});

test('catalog: rule group fallback for a rule ID that is not listed', () => {
  const a = sample(100200);
  a.rule.groups = ['local', 'syscheck'];
  assert.equal(emails([a])[0].catalog, 'group-syscheck');
});

// ------------------------------------------------------------------- run
let failed = 0;
for (const [name, fn] of tests) {
  try {
    fn();
    console.log(`ok    ${name}`);
  } catch (error) {
    failed++;
    console.log(`FAIL  ${name}\n      ${error.message.split('\n').join('\n      ')}`);
  }
}
console.log(`\n${tests.length - failed}/${tests.length} passed`);
process.exit(failed ? 1 : 0);
