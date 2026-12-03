// Builds the indexer query for the alerts that arrived since the last run.
// The position (cursor) is kept in the workflow's static data and only moved
// forward by "Save state", after the emails were sent. If a run fails, the
// next run reads the same alerts again, so nothing is lost.

const { settings } = $json;
const indexer = settings.indexer || {};
const store = $getWorkflowStaticData('global');
const nowMs = $now.toMillis();
const notes = [];

const toMs = nowMs - Number(indexer.lag_seconds ?? 45) * 1000;
const oldestMs = toMs - Number(indexer.max_catchup_minutes ?? 60) * 60_000;
let fromMs = store.cursor ? Date.parse(store.cursor) : NaN;
if (isNaN(fromMs)) {
  fromMs = toMs - 120_000; // first run: the last two minutes
  notes.push('first run: reading the last 2 minutes');
} else if (fromMs < oldestMs) {
  notes.push(`alerts between ${new Date(fromMs).toISOString()} and ${new Date(oldestMs).toISOString()} were skipped (older than max_catchup_minutes)`);
  fromMs = oldestMs;
}
if (fromMs > toMs) fromMs = toMs;

const ids = (list) => [].concat(list || []).map(String).filter(Boolean);
const wanted = [{ range: { 'rule.level': { gte: Number(settings.min_level ?? 10) } } }];
if (ids(settings.include_rules).length) wanted.push({ terms: { 'rule.id': ids(settings.include_rules) } });

const alert_query = {
  size: Number(settings.max_alerts_per_run || 1000),
  track_total_hits: true,
  sort: [{ 'rule.level': 'desc' }, { timestamp: 'desc' }],
  _source: ['timestamp', 'id', 'rule', 'agent', 'manager.name', 'data', 'syscheck', 'location', 'decoder.name', 'full_log', 'previous_output'],
  query: {
    bool: {
      filter: [
        { range: { timestamp: { gte: new Date(fromMs).toISOString(), lt: new Date(toMs).toISOString() } } },
        { bool: { should: wanted, minimum_should_match: 1 } },
      ],
      must_not: ids(settings.exclude_rules).length ? [{ terms: { 'rule.id': ids(settings.exclude_rules) } }] : [],
    },
  },
};

return {
  json: {
    settings,
    window: { from: new Date(fromMs).toISOString(), to: new Date(toMs).toISOString() },
    alert_query,
    notes,
  },
};
