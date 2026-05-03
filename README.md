# incident-triage-bot

A Python script that pulls recent Splunk alerts, classifies error patterns, and generates a structured RCA draft automatically. Optionally posts the draft to a Jira ticket and sends a Slack summary.

Built from real SRE on-call experience — replaces the manual process of digging through logs during an incident and writing up a triage summary from scratch.

## What it does

1. Pulls events from Splunk (or runs in demo mode without credentials)
2. Classifies errors against known patterns (OOM, timeouts, connection failures, DB errors, etc.)
3. Identifies affected services and builds an incident timeline
4. Suggests a likely root cause and immediate actions based on the error pattern
5. Posts a structured RCA draft to Jira and/or Slack

## Setup

```bash
pip install requests

export SPLUNK_URL=https://your-splunk-instance.com
export SPLUNK_TOKEN=your_splunk_token

export JIRA_URL=https://yourcompany.atlassian.net
export JIRA_EMAIL=your@email.com
export JIRA_TOKEN=your_jira_api_token
```

## Usage

```bash
# Run with a Splunk alert ID
python3 triage_bot.py --alert-id 12345

# Run with a custom search query
python3 triage_bot.py --search "error=500 service=payment-svc" --lookback 60

# Post RCA draft to Jira and notify Slack
python3 triage_bot.py --alert-id 12345 --jira-ticket INC-456 --slack-webhook https://hooks.slack.com/...

# Run in demo mode (no Splunk credentials needed)
python3 triage_bot.py --search "demo" --output text

# JSON output for piping into other tools
python3 triage_bot.py --alert-id 12345 --output json
```

## Example output

```
============================================================
  INCIDENT TRIAGE REPORT
  Generated: 2026-05-03 14:22:01
============================================================

  Events analysed:   10
  Incident window:   2026-05-03 14:01:22 → 2026-05-03 14:03:00
  Affected services: payment-svc, checkout-db, order-svc

  Primary signal:    TIMEOUT (3 events)

  Likely root cause:
  → Downstream service or database responding slowly — possible overload
    or network issue. Secondary signals: HTTP_5XX, DB_ERROR

  Error breakdown:
     TIMEOUT: 3
     HTTP_5XX: 2
     DB_ERROR: 3
     CPU: 1
     NULL_POINTER: 1

  Immediate actions:
     1. Check target service response times in Grafana
     2. Review network policies between services
     3. Consider increasing timeout thresholds if legitimate load increase
============================================================
```

## Error patterns detected

| Pattern | Matches |
|---|---|
| OOM | OutOfMemoryError, OOM killed |
| CONNECTION | connection refused, ECONNREFUSED, dial tcp |
| TIMEOUT | timeout, deadline exceeded |
| HTTP_5XX | HTTP 5xx responses |
| DB_ERROR | SQL/postgres/mongo errors |
| AUTH_ERROR | 401, 403, token expired |
| DISK | no space left, ENOSPC |
| CPU | cpu throttling |
| NULL_POINTER | NullPointerException, NPE |

## Integrating with Splunk alerts

You can trigger this script automatically when a Splunk alert fires by adding it as an alert action:

```bash
# In your Splunk alert action script
python3 /opt/triage_bot/triage_bot.py \
  --alert-id "$SPLUNK_ARG_ALERT_ID" \
  --jira-ticket "$JIRA_TICKET" \
  --slack-webhook "$SLACK_WEBHOOK"
```

## Adding custom error patterns

Edit `ERROR_PATTERNS` at the top of the script:

```python
ERROR_PATTERNS = {
    "MY_CUSTOM_ERROR": r"(your_regex_pattern)",
    ...
}
```
