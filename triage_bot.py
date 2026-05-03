#!/usr/bin/env python3
"""
incident-triage-bot
-------------------
Pulls recent Splunk alerts, analyses log patterns, and generates a
structured RCA draft. Optionally posts the draft to a Jira ticket
and sends a Slack notification.

This is the pattern behind the Splunk MCP + Jira integration used
in production SRE workflows — replaces manual log digging during
incident response.

Usage:
    python3 triage_bot.py --alert-id 12345
    python3 triage_bot.py --search "error=500 service=payment-svc" --lookback 60
    python3 triage_bot.py --alert-id 12345 --jira-ticket INC-456 --slack-webhook https://...

Requirements:
    pip install requests
    Set env vars: SPLUNK_URL, SPLUNK_TOKEN, JIRA_URL, JIRA_EMAIL, JIRA_TOKEN
"""

import argparse
import json
import os
import re
import sys
import time
import requests
from collections import Counter
from datetime import datetime

# Env config
SPLUNK_URL = os.environ.get("SPLUNK_URL", "")
SPLUNK_TOKEN = os.environ.get("SPLUNK_TOKEN", "")
JIRA_URL = os.environ.get("JIRA_URL", "")
JIRA_EMAIL = os.environ.get("JIRA_EMAIL", "")
JIRA_TOKEN = os.environ.get("JIRA_TOKEN", "")

# Known error patterns for quick classification
ERROR_PATTERNS = {
    "OOM":          r"(OutOfMemoryError|OOM|killed|oom_killer)",
    "CONNECTION":   r"(connection refused|connection timeout|ECONNREFUSED|dial tcp)",
    "TIMEOUT":      r"(timeout|timed out|deadline exceeded|context deadline)",
    "HTTP_5XX":     r"(HTTP 5\d\d|status=5\d\d|\"status\":5\d\d)",
    "HTTP_4XX":     r"(HTTP 4\d\d|status=4\d\d|\"status\":4\d\d)",
    "NULL_POINTER": r"(NullPointerException|null pointer|NPE)",
    "DB_ERROR":     r"(SQL|database|postgres|mysql|mongo).{0,30}(error|fail|exception)",
    "AUTH_ERROR":   r"(unauthorized|403|401|authentication failed|token expired)",
    "DISK":         r"(no space left|disk full|ENOSPC)",
    "CPU":          r"(cpu throttl|high cpu|cpulimit)",
}


def splunk_search(query, lookback_mins=30):
    """Run a Splunk search and return raw events."""
    if not SPLUNK_URL or not SPLUNK_TOKEN:
        print("WARNING: Splunk not configured, using demo mode", file=sys.stderr)
        return _demo_events()

    headers = {"Authorization": f"Bearer {SPLUNK_TOKEN}"}
    earliest = f"-{lookback_mins}m"

    # Create search job
    resp = requests.post(
        f"{SPLUNK_URL}/services/search/jobs",
        headers=headers,
        data={"search": f"search {query}", "earliest_time": earliest, "output_mode": "json"},
        verify=False,
        timeout=15
    )
    resp.raise_for_status()
    sid = resp.json()["sid"]

    # Poll until done
    for _ in range(30):
        time.sleep(2)
        status_resp = requests.get(
            f"{SPLUNK_URL}/services/search/jobs/{sid}",
            headers=headers, params={"output_mode": "json"}, verify=False, timeout=10
        )
        if status_resp.json()["entry"][0]["content"]["isDone"]:
            break

    # Fetch results
    results_resp = requests.get(
        f"{SPLUNK_URL}/services/search/jobs/{sid}/results",
        headers=headers, params={"output_mode": "json", "count": 500}, verify=False, timeout=15
    )
    return results_resp.json().get("results", [])


def _demo_events():
    """Demo events when Splunk is not configured."""
    return [
        {"_raw": "2026-05-03 14:01:22 ERROR connection timeout service=payment-svc pod=payment-7d9f-x2k latency=5001ms"},
        {"_raw": "2026-05-03 14:01:23 ERROR connection timeout service=payment-svc pod=payment-7d9f-x2k latency=5001ms"},
        {"_raw": "2026-05-03 14:01:25 ERROR connection timeout service=payment-svc pod=payment-7d9f-x2k latency=5001ms"},
        {"_raw": "2026-05-03 14:01:30 ERROR HTTP 503 upstream=checkout-db response_time=8200ms"},
        {"_raw": "2026-05-03 14:01:31 ERROR HTTP 503 upstream=checkout-db response_time=9100ms"},
        {"_raw": "2026-05-03 14:02:01 WARN high cpu pod=checkout-db-primary cpu=94%"},
        {"_raw": "2026-05-03 14:02:15 ERROR database error: too many connections postgres pool exhausted"},
        {"_raw": "2026-05-03 14:02:16 ERROR database error: too many connections postgres pool exhausted"},
        {"_raw": "2026-05-03 14:02:17 ERROR database error: too many connections postgres pool exhausted"},
        {"_raw": "2026-05-03 14:03:00 ERROR HTTP 500 service=order-svc NullPointerException at OrderService.java:142"},
    ]


def classify_errors(events):
    """Match events against known error patterns."""
    classifications = Counter()
    matched_samples = {}

    for event in events:
        raw = event.get("_raw", "")
        for pattern_name, regex in ERROR_PATTERNS.items():
            if re.search(regex, raw, re.IGNORECASE):
                classifications[pattern_name] += 1
                if pattern_name not in matched_samples:
                    matched_samples[pattern_name] = raw[:200]

    return classifications, matched_samples


def extract_affected_services(events):
    """Pull service names from log lines."""
    services = Counter()
    service_pattern = re.compile(r"service[=:](\S+)", re.IGNORECASE)
    pod_pattern = re.compile(r"pod[=:](\S+)", re.IGNORECASE)

    for event in events:
        raw = event.get("_raw", "")
        for match in service_pattern.findall(raw):
            services[match.strip('",')] += 1
        for match in pod_pattern.findall(raw):
            services[match.strip('",')] += 1

    return services.most_common(5)


def extract_timeline(events):
    """Get first and last timestamps from events."""
    timestamps = []
    ts_pattern = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")

    for event in events:
        raw = event.get("_raw", "")
        match = ts_pattern.search(raw)
        if match:
            timestamps.append(match.group())

    if timestamps:
        return min(timestamps), max(timestamps)
    return "unknown", "unknown"


def generate_rca_draft(events, alert_id, query):
    classifications, samples = classify_errors(events)
    affected_services = extract_affected_services(events)
    start_time, end_time = extract_timeline(events)
    total_events = len(events)

    # Primary cause — most frequent error type
    primary_cause = classifications.most_common(1)[0] if classifications else ("UNKNOWN", 0)
    secondary_causes = classifications.most_common(5)[1:] if len(classifications) > 1 else []

    rca = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "alert_id": alert_id or "manual-search",
        "query": query,
        "summary": {
            "total_events_analysed": total_events,
            "incident_window": f"{start_time} → {end_time}",
            "primary_error_type": primary_cause[0],
            "primary_error_count": primary_cause[1],
            "affected_services": [s[0] for s in affected_services]
        },
        "error_breakdown": dict(classifications),
        "likely_root_cause": _suggest_root_cause(primary_cause[0], secondary_causes),
        "immediate_actions": _suggest_actions(primary_cause[0]),
        "log_samples": samples,
        "follow_up": [
            "Confirm with application team whether a recent deployment coincides with the incident window",
            "Check if the issue is isolated to specific pods or affects all replicas",
            "Review HPA scaling events during the incident window",
            "Verify downstream dependencies (databases, external APIs) health during the window"
        ]
    }

    return rca


def _suggest_root_cause(primary, secondary):
    causes = {
        "TIMEOUT":      "Downstream service or database responding slowly — possible overload or network issue",
        "CONNECTION":   "Target service unreachable — check pod readiness, network policies, and service endpoints",
        "OOM":          "Container exceeded memory limits — review memory requests/limits and check for memory leaks",
        "HTTP_5XX":     "Upstream service returning server errors — correlate with deployment events",
        "DB_ERROR":     "Database connectivity or pool exhaustion — check connection pool settings and DB health",
        "AUTH_ERROR":   "Authentication failure — check token expiry, secret rotation, or IAM policy changes",
        "DISK":         "Node or PVC running out of disk space — check PV usage and log rotation",
        "CPU":          "CPU throttling — review resource limits and consider right-sizing",
        "NULL_POINTER": "Application code exception — likely triggered by unexpected input or data state",
        "HTTP_4XX":     "Client-side errors — check for bad requests or recently changed API contracts",
    }
    base = causes.get(primary, "Pattern not matched — manual investigation required")
    if secondary:
        secondary_types = ", ".join([s[0] for s in secondary])
        return f"{base}. Secondary signals: {secondary_types}"
    return base


def _suggest_actions(primary):
    actions = {
        "TIMEOUT":      ["Check target service response times in Grafana", "Review network policies between services", "Consider increasing timeout thresholds if legitimate load increase"],
        "CONNECTION":   ["kubectl get endpoints <service>", "Check pod readiness probes", "Verify service DNS resolution"],
        "OOM":          ["kubectl top pods --sort-by=memory", "Check recent memory usage trends", "Review memory limits in deployment spec"],
        "HTTP_5XX":     ["Check recent deployments — kubectl rollout history", "Review application error logs for stack traces", "Check downstream service health"],
        "DB_ERROR":     ["Check DB connection pool usage", "Review active connections on DB host", "Check for slow queries or lock contention"],
        "AUTH_ERROR":   ["Check secret/token expiry dates", "Verify recent secret rotation", "Review IAM policy changes"],
        "DISK":         ["df -h on affected nodes", "Check PVC usage: kubectl get pvc", "Review log rotation configuration"],
        "CPU":          ["kubectl top pods", "Check HPA scaling events", "Review recent traffic patterns"],
        "NULL_POINTER": ["Pull full stack trace from logs", "Check for recent code deployments", "Review input validation"],
        "HTTP_4XX":     ["Check recent API contract changes", "Review client request logs", "Verify authentication tokens are valid"],
    }
    return actions.get(primary, ["Manual log investigation required", "Engage application team"])


def format_jira_comment(rca):
    lines = [
        "h2. 🤖 Auto-generated Incident Triage (incident-triage-bot)",
        "",
        f"*Generated:* {rca['generated_at']}",
        f"*Events analysed:* {rca['summary']['total_events_analysed']}",
        f"*Incident window:* {rca['summary']['incident_window']}",
        f"*Affected services:* {', '.join(rca['summary']['affected_services'])}",
        "",
        "h3. Likely Root Cause",
        rca["likely_root_cause"],
        "",
        "h3. Error Breakdown",
    ]
    for error_type, count in rca["error_breakdown"].items():
        lines.append(f"* {error_type}: {count} occurrences")

    lines += ["", "h3. Immediate Actions"]
    for action in rca["immediate_actions"]:
        lines.append(f"# {action}")

    lines += ["", "h3. Follow-up Items"]
    for item in rca["follow_up"]:
        lines.append(f"* {item}")

    lines += ["", "_This is an auto-generated triage draft. Human review required before marking as RCA._"]
    return "\n".join(lines)


def post_to_jira(ticket_key, rca):
    if not all([JIRA_URL, JIRA_EMAIL, JIRA_TOKEN]):
        print("WARNING: Jira not configured, skipping Jira update", file=sys.stderr)
        return

    comment = format_jira_comment(rca)
    url = f"{JIRA_URL}/rest/api/3/issue/{ticket_key}/comment"
    auth = (JIRA_EMAIL, JIRA_TOKEN)
    payload = {"body": {"type": "doc", "version": 1, "content": [
        {"type": "paragraph", "content": [{"type": "text", "text": comment}]}
    ]}}

    resp = requests.post(url, json=payload, auth=auth, timeout=10)
    if resp.status_code == 201:
        print(f"✅ Jira comment posted to {ticket_key}")
    else:
        print(f"⚠️  Jira post failed: {resp.status_code} {resp.text}", file=sys.stderr)


def send_slack(webhook_url, rca):
    summary = rca["summary"]
    lines = [
        f"*🚨 Incident Triage Complete* — {summary['incident_window']}",
        f"*Primary signal:* {summary['primary_error_type']} ({summary['primary_error_count']} events)",
        f"*Affected:* {', '.join(summary['affected_services'])}",
        f"*Likely cause:* {rca['likely_root_cause']}",
        "",
        "*Next steps:*"
    ]
    for action in rca["immediate_actions"][:3]:
        lines.append(f"• {action}")

    requests.post(webhook_url, json={"text": "\n".join(lines)}, timeout=5)


def print_rca(rca):
    print("\n" + "=" * 60)
    print("  INCIDENT TRIAGE REPORT")
    print(f"  Generated: {rca['generated_at']}")
    print("=" * 60)

    s = rca["summary"]
    print(f"\n  Events analysed:   {s['total_events_analysed']}")
    print(f"  Incident window:   {s['incident_window']}")
    print(f"  Affected services: {', '.join(s['affected_services'])}")
    print(f"\n  Primary signal:    {s['primary_error_type']} ({s['primary_error_count']} events)")

    print(f"\n  Likely root cause:")
    print(f"  → {rca['likely_root_cause']}")

    print(f"\n  Error breakdown:")
    for err, count in rca["error_breakdown"].items():
        print(f"     {err}: {count}")

    print(f"\n  Immediate actions:")
    for i, action in enumerate(rca["immediate_actions"], 1):
        print(f"     {i}. {action}")

    print(f"\n  Follow-up:")
    for item in rca["follow_up"]:
        print(f"     • {item}")

    print("=" * 60 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Incident triage bot — auto-analyse logs and draft RCA")
    parser.add_argument("--alert-id", help="Splunk alert ID to pull events from")
    parser.add_argument("--search", help="Splunk search query")
    parser.add_argument("--lookback", type=int, default=30, help="Minutes to look back (default: 30)")
    parser.add_argument("--jira-ticket", help="Jira ticket key to post RCA draft (e.g. INC-456)")
    parser.add_argument("--slack-webhook", help="Slack webhook URL")
    parser.add_argument("--output", choices=["text", "json"], default="text")
    args = parser.parse_args()

    if not args.alert_id and not args.search:
        print("ERROR: provide --alert-id or --search", file=sys.stderr)
        sys.exit(1)

    query = args.search or f"alert_id={args.alert_id}"
    print(f"Pulling events from Splunk (last {args.lookback} mins)...")
    events = splunk_search(query, args.lookback)
    print(f"Analysing {len(events)} events...")

    rca = generate_rca_draft(events, args.alert_id, query)

    if args.output == "json":
        print(json.dumps(rca, indent=2))
    else:
        print_rca(rca)

    if args.jira_ticket:
        post_to_jira(args.jira_ticket, rca)

    if args.slack_webhook:
        send_slack(args.slack_webhook, rca)


if __name__ == "__main__":
    main()
