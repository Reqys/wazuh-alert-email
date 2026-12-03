// Builds one email per group (mode: run once for all items).
//
// Input: the answer of the IP history lookup. The groups come from "Group alerts".
// Every email has: the facts of the most important alert, what that kind of
// alert means (from the catalog below), what else is in the group, the raw log
// and a button that opens the same alerts in the Wazuh dashboard.
// A rule that is not in the catalog gets the facts and the raw log only.

// @include catalog.js

const ctx = $('Group alerts').first().json;
const { settings } = ctx;
const historyAnswer = $input.first()?.json || {};
const buckets = historyAnswer.aggregations?.ips?.buckets || {};
const zone = $now.zoneName;

const TEXT = {
  en: {
    level: 'Level', alerts: 'alerts', alert: 'alert', systems: 'systems', system: 'system', rules: 'rules',
    update: 'UPDATE', update_note: 'Update: this group was already emailed at {time}. This email covers the {n} alert(s) since then.',
    escalated_note: 'Sent before the waiting time was over because the level went up.',
    labels: {
      agent: 'System (agent)', rule: 'Rule', level: 'Level', time: 'Time', period: 'Period', srcip: 'Source IP', history: 'This IP, last {days} days',
      user: 'User', file: 'File', change: 'Change', cve: 'Vulnerability', package: 'Package', severity: 'Severity',
      sca: 'Check', sca_result: 'Result', command: 'Command', process: 'Process', parent: 'Parent process', url: 'URL', status: 'HTTP status',
      event: 'Windows event', virustotal: 'VirusTotal', mitre: 'MITRE ATT&CK', location: 'Log source', fired: 'Times this rule fired',
    },
    history_row: '{n} alerts on {m} system(s) ({systems}); {n24} in the last 24 hours; first seen {first}; successful logins: {k}',
    about: 'What this alert means', what: 'What it is', why: 'Usual causes', check: 'What to check',
    no_entry: 'There is no description for rule {rule} in the catalog yet. The facts and the raw log are below.',
    in_group: 'In this email', th_rule: 'Rule', th_level: 'Level', th_count: 'Alerts', th_system: 'System', th_item: 'Affected item',
    also: 'Other rules in this email', more: 'and {n} more',
    log: 'Raw log', logs: 'Raw logs (one per rule)', previous: 'Earlier log lines',
    button: 'Open in Wazuh',
    overflow_title: '{n} more alert groups in this run',
    overflow_intro: 'More groups than max_emails_per_run ({max}) needed an email at the same time. They are listed here instead of being sent one by one.',
    th_group: 'Group', footer: 'Sent by the Wazuh alert workflow in n8n. Alerts from one source IP, or of one rule, are put together; repeats are held for {m} minutes.',
    date_locale: 'en-GB',
  },
  tr: {
    level: 'Seviye', alerts: 'alarm', alert: 'alarm', systems: 'sistem', system: 'sistem', rules: 'kural',
    update: 'GÜNCELLEME', update_note: 'Güncelleme: bu grup için {time} saatinde e-posta gönderilmişti. Bu e-posta o zamandan beri gelen {n} alarmı kapsar.',
    escalated_note: 'Seviye yükseldiği için bekleme süresi dolmadan gönderildi.',
    labels: {
      agent: 'Sistem (agent)', rule: 'Kural', level: 'Seviye', time: 'Zaman', period: 'Zaman aralığı', srcip: 'Kaynak IP', history: 'Bu IP, son {days} gün',
      user: 'Kullanıcı', file: 'Dosya', change: 'Değişiklik', cve: 'Zafiyet', package: 'Paket', severity: 'Önem derecesi',
      sca: 'Kontrol', sca_result: 'Sonuç', command: 'Komut', process: 'Süreç', parent: 'Üst süreç', url: 'URL', status: 'HTTP durum kodu',
      event: 'Windows olayı', virustotal: 'VirusTotal', mitre: 'MITRE ATT&CK', location: 'Log kaynağı', fired: 'Bu kural tetiklenme sayısı',
    },
    history_row: '{m} sistemde {n} alarm ({systems}); son 24 saatte {n24}; ilk görülme {first}; başarılı oturum: {k}',
    about: 'Bu alarm ne anlama geliyor', what: 'Nedir', why: 'Olağan nedenler', check: 'Neye bakılmalı',
    no_entry: 'Katalogda {rule} numaralı kural için henüz açıklama yok. Bilgiler ve ham log aşağıdadır.',
    in_group: 'Bu e-postada', th_rule: 'Kural', th_level: 'Seviye', th_count: 'Alarm', th_system: 'Sistem', th_item: 'Etkilenen öğe',
    also: 'Bu e-postadaki diğer kurallar', more: 've {n} tane daha',
    log: 'Ham log', logs: 'Ham loglar (kural başına bir tane)', previous: 'Önceki log satırları',
    button: "Wazuh'ta aç",
    overflow_title: 'Bu çalıştırmada {n} alarm grubu daha var',
    overflow_intro: 'Aynı anda max_emails_per_run ({max}) değerinden fazla grup için e-posta gerekti. Tek tek gönderilmek yerine burada listelendi.',
    th_group: 'Grup', footer: 'n8n üzerindeki Wazuh alarm iş akışı tarafından gönderildi. Aynı kaynak IP\'den veya aynı kuraldan gelen alarmlar birleştirilir; tekrarlar {m} dakika bekletilir.',
    date_locale: 'tr-TR',
  },
};

const lang = TEXT[settings.language] ? settings.language : 'en';
const t = TEXT[lang];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const arr = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]);
const fill = (s, vars) => s.replace(/\{(\w+)\}/g, (m, k) => (vars[k] ?? m));
const parse = (ts) => (ts ? new Date(String(ts).replace(/([+-]\d{2})(\d{2})$/, '$1:$2')) : null);
const fmt = (ts, opts) => {
  const d = typeof ts === 'number' ? new Date(ts) : parse(ts);
  return d && !isNaN(d) ? d.toLocaleString(t.date_locale, { timeZone: zone, ...opts }) : String(ts ?? '');
};
const clock = { hour: '2-digit', minute: '2-digit' };
const shortDate = { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' };
const levelColor = (level) => (level >= 12 ? '#D64545' : level >= 10 ? '#E8833A' : level >= 7 ? '#D9A521' : '#7A8B99');
const sorted = (map) => Object.entries(map).sort((a, b) => b[1] - a[1]);

// ---- catalog lookup: rule ID first, then rule groups
function describe(ruleId, groups) {
  const id = Number(ruleId);
  const entry = CATALOG.find((e) => (e.rules || []).includes(id))
    || CATALOG.find((e) => (e.groups || []).some((g) => arr(groups).map((x) => String(x).trim()).includes(g.trim())));
  return entry ? { id: entry.id, ...entry[lang] } : null;
}

// ---- "Open in Wazuh": the alerts of this email in the dashboard's Threat Hunting view
function dashboardLink(g) {
  const base = String(settings.dashboard_url || '').trim().replace(/\/$/, '');
  if (!base) return '';
  const rison = (s) => encodeURIComponent("'" + String(s).replace(/!/g, '!!').replace(/'/g, "!'") + "'");
  const agents = Object.keys(g.agents);
  let query = g.type === 'ip'
    ? `${g.ip_field || 'data.srcip'}:"${g.ip}"`
    : `rule.id:(${Object.keys(g.rules).slice(0, 30).join(' or ')})`;
  if (g.type !== 'ip' && agents.length === 1 && agents[0] !== '-') query += ` and agent.name:"${agents[0]}"`;
  const from = new Date(parse(g.first).getTime() - 5 * 60_000).toISOString();
  const to = new Date(parse(g.last).getTime() + 5 * 60_000).toISOString();
  return `${base}/app/threat-hunting#/overview/?tab=general&tabView=events`
    + `&_a=(filters:!(),query:(language:kuery,query:${rison(query)}))`
    + `&_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:${rison(from)},to:${rison(to)}))`;
}
function button(url) {
  if (!url) return '';
  return `<table role="presentation" cellspacing="0" cellpadding="0" style="margin:14px 0"><tr>
<td style="background:#1F6FEB;border-radius:5px"><a href="${esc(url)}" target="_blank" style="display:inline-block;padding:9px 18px;color:#ffffff;font-weight:bold;text-decoration:none;font-size:14px">${esc(t.button)} &rarr;</a></td>
</tr></table>`;
}
const th = (s, align = 'left') => `<th style="text-align:${align};padding:4px 10px 4px 0;color:#666;font-weight:normal;border-bottom:1px solid #ddd">${esc(s)}</th>`;
const td = (s, align = 'left') => `<td style="text-align:${align};padding:4px 10px 4px 0;vertical-align:top">${esc(s)}</td>`;
const h3 = (s) => `<p style="margin:18px 0 6px 0;font-size:15px"><strong>${esc(s)}</strong></p>`;

function page(color, body) {
  return `<html><body style="font-family:Arial,sans-serif;font-size:14px;color:#222;max-width:780px">
${body}
<p style="color:#999;font-size:12px;margin-top:22px">${esc(fill(t.footer, { m: settings.repeat_minutes ?? 30 }))}</p>
</body></html>`;
}

// ---- one email for one group
function groupEmail(g) {
  const a = g.lead;
  const about = describe(a.rule.id, a.rule.groups);
  const agents = sorted(g.agents);
  const rules = Object.entries(g.rules).sort((x, y) => y[1].level - x[1].level || y[1].count - x[1].count);
  const items = sorted(g.items);
  const color = levelColor(g.max_level);
  const where = agents.length === 1 ? agents[0][0] : `${agents.length} ${t.systems}`;

  // subject
  let subject = `[${t.level} ${g.max_level}] ${g.type === 'ip' && agents.length > 1 ? `${g.ip} -> ` : ''}${where}: ${a.rule.description ?? ''}`;
  if (g.count > 1) subject += ` (${g.count} ${t.alerts}${rules.length > 1 ? `, ${rules.length} ${t.rules}` : ''})`;
  if (g.update) subject = `[${t.update}] ${subject}`;

  // facts of the most important alert
  const d = a.data || {};
  const win = d.win || {};
  const vuln = d.vulnerability;
  const mitreIds = arr(a.rule.mitre?.id);
  const mitre = mitreIds.map((id, i) => `${id} ${arr(a.rule.mitre.technique)[i] ?? ''}`.trim()).join(', ');
  const h = g.history_id ? buckets[g.history_id] : null;
  const history = h && h.doc_count > g.count ? fill(t.history_row, {
    n: h.doc_count, m: h.system_count?.value ?? (h.systems?.buckets || []).length,
    systems: (h.systems?.buckets || []).slice(0, 5).map((b) => b.key).join(', '),
    n24: h.last24h?.doc_count ?? 0, first: fmt(h.first?.value_as_string, shortDate), k: h.logins?.doc_count ?? 0,
  }) : null;
  const sys = a.syscheck || {};
  const period = g.count > 1 && parse(g.last) - parse(g.first) >= 60_000 ? `${fmt(g.first, shortDate)} - ${fmt(g.last, clock)} (${zone})` : null;
  const rows = [
    [t.labels.agent, agents.length === 1 ? `${a.agent?.name ?? '-'}${a.agent?.ip ? ` (${a.agent.ip})` : ''}` : `${a.agent?.name ?? '-'} + ${agents.length - 1}`],
    [t.labels.rule, `${a.rule.id} - ${a.rule.description ?? ''}`],
    [t.labels.level, String(a.rule.level)],
    [t.labels.time, `${fmt(a.timestamp)} (${zone})`],
    [t.labels.period, period],
    [t.labels.srcip, g.ip || d.srcip],
    [fill(t.labels.history, { days: settings.indexer?.lookback_days || 7 }), history],
    [t.labels.user, d.dstuser || d.srcuser || win.eventdata?.targetUserName],
    [t.labels.file, sys.path],
    [t.labels.change, sys.path ? [sys.event, arr(sys.changed_attributes).join(', ')].filter(Boolean).join(': ') : null],
    [t.labels.cve, vuln?.cve ? `${vuln.cve}${vuln.title ? ` - ${vuln.title}` : ''}` : null],
    [t.labels.package, vuln?.package?.name ? `${vuln.package.name} ${vuln.package.version ?? ''}`.trim() : null],
    [t.labels.severity, vuln?.severity ? `${vuln.severity}${vuln.cvss?.cvss3?.base_score ? ` (CVSS ${vuln.cvss.cvss3.base_score})` : ''}` : null],
    [t.labels.sca, d.sca?.check?.title ? `${d.sca.policy ? d.sca.policy + ': ' : ''}${d.sca.check.title}` : null],
    [t.labels.sca_result, d.sca?.check?.result || d.sca?.check?.status],
    [t.labels.command, d.command || d.audit?.command || win.eventdata?.commandLine],
    [t.labels.process, win.eventdata?.image || d.audit?.exe],
    [t.labels.parent, win.eventdata?.parentImage],
    [t.labels.url, d.url],
    [t.labels.status, d.url ? d.id : null],
    [t.labels.event, win.system?.eventID ? `${win.system.eventID}${win.system.providerName ? ` (${win.system.providerName})` : ''}` : null],
    [t.labels.virustotal, d.virustotal?.positives ? `${d.virustotal.positives}/${d.virustotal.total ?? '?'} ${d.virustotal.permalink ?? ''}`.trim() : null],
    [t.labels.mitre, mitre],
    [t.labels.location, a.location],
    [t.labels.fired, g.count === 1 ? a.rule.firedtimes : null],
  ].filter(([, v]) => v !== undefined && v !== null && v !== '');
  const facts = rows.map(([k, v]) =>
    `<tr><td style="padding:3px 14px 3px 0;color:#666;vertical-align:top;white-space:nowrap">${esc(k)}</td><td style="padding:3px 0"><strong>${esc(String(v).slice(0, 600))}</strong></td></tr>`).join('');

  // header
  const chips = [`${t.level} ${g.max_level}`];
  if (g.count > 1) chips.push(`${g.count} ${t.alerts}`, `${agents.length} ${agents.length === 1 ? t.system : t.systems}`);
  if (rules.length > 1) chips.push(`${rules.length} ${t.rules}`);
  const header = `<div style="border-left:5px solid ${color};padding:2px 0 2px 12px">
<p style="margin:0;font-size:17px"><strong>${esc(about?.title || a.rule.description || '')}</strong></p>
<p style="margin:4px 0 0 0;color:#555">${chips.map(esc).join(' &middot; ')}</p></div>`;

  let notice = '';
  if (g.update) {
    notice = `<p style="background:#FFF4D6;padding:8px 12px;border-radius:4px">${esc(fill(t.update_note, { time: fmt(g.previous_sent, clock), n: g.count }))}`
      + `${g.escalated ? ' ' + esc(t.escalated_note) : ''}</p>`;
  }

  // what this alert means
  const aboutHtml = about
    ? `<div style="background:#F4F6FA;border-radius:6px;padding:12px 16px;margin:14px 0">
<p style="margin:0 0 8px 0;font-size:15px"><strong>${esc(t.about)}</strong></p>
<p style="margin:0 0 6px 0"><strong>${esc(t.what)}:</strong> ${esc(about.what)}</p>
<p style="margin:0 0 6px 0"><strong>${esc(t.why)}:</strong> ${esc(about.why)}</p>
<p style="margin:0"><strong>${esc(t.check)}:</strong></p>
<ol style="margin:4px 0 0 0;padding-left:20px">${about.check.map((c) => `<li>${esc(c)}</li>`).join('')}</ol></div>`
    : `<p style="background:#F4F6FA;border-radius:6px;padding:10px 16px;margin:14px 0;color:#555">${esc(fill(t.no_entry, { rule: a.rule.id }))}</p>`;

  // what else is in the group
  let groupHtml = '';
  if (g.count > 1) {
    const cut = (list, n) => list.slice(0, n);
    const moreRow = (list, n, cols) => (list.length > n ? `<tr><td colspan="${cols}" style="padding:4px 0;color:#888">${esc(fill(t.more, { n: list.length - n }))}</td></tr>` : '');
    groupHtml += h3(t.in_group);
    if (rules.length > 1) {
      groupHtml += `<table cellspacing="0" style="border-collapse:collapse;margin-bottom:10px"><tr>${th(t.th_rule)}${th(t.th_level, 'right')}${th(t.th_count, 'right')}</tr>`
        + cut(rules, 10).map(([id, r]) => `<tr>${td(`${id} - ${r.description}`)}${td(r.level, 'right')}${td(r.count, 'right')}</tr>`).join('')
        + moreRow(rules, 10, 3) + '</table>';
    }
    if (agents.length > 1) {
      groupHtml += `<table cellspacing="0" style="border-collapse:collapse;margin-bottom:10px"><tr>${th(t.th_system)}${th(t.th_count, 'right')}</tr>`
        + cut(agents, 15).map(([name, n]) => `<tr>${td(name)}${td(n, 'right')}</tr>`).join('')
        + moreRow(agents, 15, 2) + '</table>';
    }
    if (items.length > 1) {
      groupHtml += `<table cellspacing="0" style="border-collapse:collapse;margin-bottom:10px"><tr>${th(t.th_item)}${th(t.th_count, 'right')}</tr>`
        + cut(items, 15).map(([name, n]) => `<tr>${td(name)}${td(n, 'right')}</tr>`).join('')
        + moreRow(items, 15, 2) + '</table>';
    }
    // one line of explanation for the other rules
    // (rules that share a catalog entry are explained once)
    const others = new Map();
    for (const [id, r] of rules.filter(([x]) => x !== String(a.rule.id)).slice(0, 10)) {
      const e = describe(id, r.groups);
      if (!e || e.id === about?.id) continue;
      if (!others.has(e.id)) others.set(e.id, { ids: [], e });
      others.get(e.id).ids.push(id);
    }
    if (others.size) {
      groupHtml += h3(t.also) + '<ul style="margin:4px 0;padding-left:20px">'
        + [...others.values()].slice(0, 5).map(({ ids, e }) => `<li><strong>${esc(ids.join(', '))} - ${esc(e.title)}:</strong> ${esc(e.what)}</li>`).join('') + '</ul>';
    }
  }

  // raw logs
  const pre = (s) => `<pre style="background:#272822;color:#f8f8f2;padding:10px;border-radius:4px;white-space:pre-wrap;word-break:break-all;font-size:12px;margin:4px 0 10px 0">${esc(s)}</pre>`;
  let logHtml = '';
  const logs = g.logs.length > 1 ? g.logs : (a.full_log ? [{ rule: String(a.rule.id), agent: a.agent?.name, log: a.full_log }] : g.logs);
  if (logs.length === 1) logHtml = h3(t.log) + pre(logs[0].log);
  else if (logs.length > 1) {
    logHtml = h3(t.logs) + logs.map((l) => `<p style="margin:0;color:#666;font-size:12px">${esc(l.rule)} @ ${esc(l.agent)}</p>${pre(l.log)}`).join('');
  }
  if (a.previous_output && g.count === 1) logHtml += `<p style="margin:0;color:#666;font-size:12px">${esc(t.previous)}</p>${pre(a.previous_output)}`;

  const url = dashboardLink(g);
  const html = page(color, `${header}
${notice}
${button(url)}
<table cellspacing="0" style="margin:10px 0">${facts}</table>
${aboutHtml}
${groupHtml}
${logHtml}`);

  return {
    subject, html, url,
    summary: `${g.key}: ${g.count} alert(s), level ${g.max_level}, ${agents.length} system(s), ${about ? `catalog '${about.id}'` : 'no catalog entry (raw log only)'}${g.update ? ', update' : ''}`,
    catalog: about?.id ?? null,
  };
}

// ---- the summary email for groups over max_emails_per_run
function overflowEmail(o) {
  const color = levelColor(o.max_level);
  const rowsHtml = o.groups.slice(0, 100).map((g) =>
    `<tr>${td(g.type === 'ip' ? g.ip : `${g.rule}`)}${td(g.description)}${td(g.max_level, 'right')}${td(g.count, 'right')}${td(g.agents, 'right')}</tr>`).join('');
  const title = fill(t.overflow_title, { n: o.groups.length });
  const html = page(color, `<div style="border-left:5px solid ${color};padding:2px 0 2px 12px">
<p style="margin:0;font-size:17px"><strong>${esc(title)}</strong></p>
<p style="margin:4px 0 0 0;color:#555">${esc(`${t.level} ${o.max_level}`)} &middot; ${esc(`${o.count} ${t.alerts}`)}</p></div>
<p>${esc(fill(t.overflow_intro, { max: settings.max_emails_per_run || 10 }))}</p>
<table cellspacing="0" style="border-collapse:collapse"><tr>${th(t.th_group)}${th(t.th_rule)}${th(t.th_level, 'right')}${th(t.th_count, 'right')}${th(t.th_system, 'right')}</tr>${rowsHtml}</table>`);
  return {
    subject: `[${t.level} ${o.max_level}] ${title} (${o.count} ${t.alerts})`, html, url: '',
    summary: `overflow: ${o.groups.length} group(s), ${o.count} alert(s)`, catalog: null,
  };
}

const list = (v) => [].concat(v || []).map((x) => String(x).trim()).filter(Boolean);
const to = list(settings.to);
if (!to.length) throw new Error("No 'to' address in the settings node");

return ctx.emails.map((g) => {
  const e = g.overflow ? overflowEmail(g) : groupEmail(g);
  return {
    json: {
      email: { from: settings.from, to: to.join(', '), cc: list(settings.cc).join(', '), subject: e.subject, html: e.html },
      result: e.summary, dashboard_url: e.url, catalog: e.catalog,
    },
  };
});
