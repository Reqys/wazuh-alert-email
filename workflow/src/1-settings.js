// ============================================================================
//  EDIT THIS NODE: who gets the emails and what counts as worth an email
// ============================================================================
// The workflow runs every minute, reads the new alerts from the Wazuh indexer,
// puts similar alerts together and sends one email per group to the SOC team.
// Times use the n8n timezone (GENERIC_TIMEZONE).

const settings = {
  from: 'Wazuh SOC <wazuh-alerts@yourcompany.example.com>',
  to: ['soc@yourcompany.example.com'],
  cc: [],
  language: 'en', // 'en' or 'tr'

  // Which alerts are emailed
  min_level: 10,        // rule.level from which an alert is emailed (0-15)
  include_rules: [],    // rule IDs that are always emailed, whatever their level, e.g. ['5902', '550']
  exclude_rules: [],    // rule IDs that are never emailed, e.g. ['1002']

  // Flood control
  // Alerts found in the same run are put together: all alerts from one source IP
  // become one email, and alerts without a source IP are grouped by rule (the
  // same rule on 40 servers = one email that lists the servers).
  // After a group was emailed, more alerts of that group are held back for
  // repeat_minutes and then sent as one update email. An alert with a higher
  // level than the one already emailed is not held back.
  repeat_minutes: 30,
  max_emails_per_run: 10,   // more groups than this in one run -> the rest go into one summary email
  max_alerts_per_run: 1000, // the highest-level alerts are read first

  // Adds an "Open in Wazuh" button that opens the alerts of the email in the dashboard.
  // Example: 'https://wazuh.yourcompany.com'
  dashboard_url: '',

  // Wazuh indexer. Uses the "Wazuh indexer" credential (Basic Auth, read access to wazuh-alerts-*).
  indexer: {
    url: 'https://wazuh.indexer:9200',
    verify_tls: false,       // false for the self-signed certificates of a default install
    lag_seconds: 45,         // alerts need a few seconds to reach the indexer; read up to now minus this
    max_catchup_minutes: 60, // after an outage, go back at most this far
    history: true,           // look up how often a source IP was seen in the last lookback_days
    lookback_days: 7,
  },
};

return { json: { settings } };
