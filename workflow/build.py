#!/usr/bin/env python3
"""Assemble workflow/wazuh-alert-email.json from the Code node sources in workflow/src/.

The JavaScript lives in separate files so it can be read, diffed and unit-tested
(tests/run-tests.js). Edit the .js files, then run:  python workflow/build.py

A line `// @include <file>` in a source file is replaced by that file's content
(used to put the alert catalog into the "Build emails" node).
"""
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "src"
OUT = HERE / "wazuh-alert-email.json"

SMTP_CREDENTIAL = {"id": "wazuhSmtp0000001", "name": "SMTP"}
INDEXER_CREDENTIAL = {"id": "wazuhIndexer0001", "name": "Wazuh indexer"}


def source(src_file):
    text = (SRC / src_file).read_text(encoding="utf-8")
    return re.sub(r"^// @include (\S+)\s*$", lambda m: (SRC / m.group(1)).read_text(encoding="utf-8"), text, flags=re.M)


def code(name, src_file, position, mode="runOnceForEachItem"):
    return {
        "parameters": {"mode": mode, "jsCode": source(src_file)},
        "name": name, "type": "n8n-nodes-base.code", "typeVersion": 2, "position": position,
    }


def indexer_search(name, body_field, position, notes):
    return {
        "parameters": {
            "method": "POST",
            "url": "={{ $json.settings.indexer.url }}/wazuh-alerts-*/_search",
            "authentication": "genericCredentialType", "genericAuthType": "httpBasicAuth",
            "sendBody": True, "specifyBody": "json",
            "jsonBody": "={{ JSON.stringify($json." + body_field + ") }}",
            "options": {"allowUnauthorizedCerts": "={{ !$json.settings.indexer.verify_tls }}", "timeout": 30000},
        },
        "name": name, "type": "n8n-nodes-base.httpRequest", "typeVersion": 4.2,
        "position": position, "onError": "continueRegularOutput",
        "credentials": {"httpBasicAuth": INDEXER_CREDENTIAL},
        "notes": notes,
    }


nodes = [
    {
        "parameters": {"rule": {"interval": [{"field": "minutes", "minutesInterval": 1}]}},
        "name": "Every minute", "type": "n8n-nodes-base.scheduleTrigger", "typeVersion": 1.2,
        "position": [0, 300],
    },
    code("Settings (edit me)", "1-settings.js", [220, 300]),
    code("Build alert query", "2-build-alert-query.js", [440, 300]),
    indexer_search("Read new alerts (Wazuh indexer)", "alert_query", [660, 300],
                   "On error nothing is sent and the next run reads the same time range again."),
    code("Group alerts", "3-group-alerts.js", [880, 300]),
    {
        "parameters": {
            "conditions": {
                "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict", "version": 2},
                "conditions": [{
                    "id": "anything-to-send", "leftValue": "={{ $json.send }}", "rightValue": "",
                    "operator": {"type": "boolean", "operation": "true", "singleValue": True},
                }],
                "combinator": "and",
            },
            "options": {},
        },
        "name": "Anything to send?", "type": "n8n-nodes-base.if", "typeVersion": 2.2, "position": [1100, 300],
    },
    indexer_search("Look up IP history (Wazuh indexer)", "history_query", [1320, 200],
                   "On error the emails still go out, without the history line."),
    code("Build emails", "4-build-emails.js", [1540, 200], mode="runOnceForAllItems"),
    {
        "parameters": {
            "fromEmail": "={{ $json.email.from }}",
            "toEmail": "={{ $json.email.to }}",
            "subject": "={{ $json.email.subject }}",
            "emailFormat": "html",
            "html": "={{ $json.email.html }}",
            "options": {"ccEmail": "={{ $json.email.cc }}", "appendAttribution": False},
        },
        "name": "Send email", "type": "n8n-nodes-base.emailSend", "typeVersion": 2.1,
        "position": [1760, 200], "credentials": {"smtp": SMTP_CREDENTIAL},
    },
    code("Save state", "5-save-state.js", [1980, 300], mode="runOnceForAllItems"),
]


def to(*targets):
    return [{"node": t, "type": "main", "index": 0} for t in targets]


connections = {
    "Every minute": {"main": [to("Settings (edit me)")]},
    "Settings (edit me)": {"main": [to("Build alert query")]},
    "Build alert query": {"main": [to("Read new alerts (Wazuh indexer)")]},
    "Read new alerts (Wazuh indexer)": {"main": [to("Group alerts")]},
    "Group alerts": {"main": [to("Anything to send?")]},
    "Anything to send?": {"main": [to("Look up IP history (Wazuh indexer)"), to("Save state")]},
    "Look up IP history (Wazuh indexer)": {"main": [to("Build emails")]},
    "Build emails": {"main": [to("Send email")]},
    "Send email": {"main": [to("Save state")]},
}

workflow = {
    "id": "wazuhAlertMail",
    "name": "Wazuh alerts -> grouped SOC email",
    "nodes": nodes,
    "connections": connections,
    "settings": {"executionOrder": "v1", "saveDataSuccessExecution": "all", "saveDataErrorExecution": "all"},
    "active": False,
    "pinData": {},
}

OUT.write_text(json.dumps(workflow, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"wrote {OUT}")
