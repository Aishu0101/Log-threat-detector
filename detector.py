"""
log-threat-detector: SIEM-Lite SSH Brute-Force & Compromise Detector
------------------------------------------------------------------------
Parses SSH auth logs (OpenSSH format, e.g. /var/log/auth.log) and applies
correlation rules similar to what a SIEM (Wazuh/Splunk/Elastic) would run:

  1. Rate-based brute-force detection: N+ failed logins from one IP within
     a rolling time window.
  2. Low-and-slow detection: fewer failures per minute, but sustained over
     a longer window, easy to miss with a naive "5 fails in 1 min" rule.
  3. Compromise indicator: a successful login from an IP that was recently
     flagged for failed attempts.

Usage:
    python detector.py --log sample_logs/auth.log

Outputs alerts as readable text and as alerts.json (SIEM-ingestible shape).
"""

import re
import json
import argparse
from datetime import datetime

from log_utils import (
    group_by,
    iso,
    make_alert,
    sort_by_time,
    within_window,
    write_json,
)

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<result>Accepted|Failed)\s+password\s+for\s+(?:invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>[\d.]+)\s+port\s+\d+"
)

# Tune these to your environment / assignment scenario
BRUTE_FORCE_THRESHOLD = 8      # failed attempts...
BRUTE_FORCE_WINDOW_SEC = 120   # ...within this many seconds
LOW_SLOW_THRESHOLD = 10        # failed attempts...
LOW_SLOW_WINDOW_SEC = 3600     # ...within this many seconds (1 hour)
COMPROMISE_LOOKBACK_SEC = 600  # success within this long after a flagged IP's failures


def parse_log(path, year=2026):
    events = []
    with open(path) as f:
        for line in f:
            m = LOG_PATTERN.match(line.strip())
            if not m:
                continue
            d = m.groupdict()
            ts = datetime.strptime(f"{d['timestamp']} {year}", "%b %d %H:%M:%S %Y")
            events.append({
                "timestamp": ts,
                "result": d["result"],
                "user": d["user"],
                "ip": d["ip"],
            })
    return sort_by_time(events)


def detect_rate_bursts(failed_by_ip, threshold, window_sec, rule_name):
    alerts = []
    for ip, events in failed_by_ip.items():
        window = []
        for e in sort_by_time(events):
            window.append(e)
            window = within_window(window, e["timestamp"], window_sec)
            if len(window) >= threshold:
                alerts.append(make_alert(
                    rule_name,
                    ip,
                    attempt_count=len(window),
                    window_seconds=window_sec,
                    first_seen=iso(window[0]["timestamp"]),
                    last_seen=iso(window[-1]["timestamp"]),
                    usernames_tried=sorted(set(w["user"] for w in window)),
                ))
                window = []  # avoid duplicate overlapping alerts for the same burst
    return alerts


def detect_compromise(events):
    """Flag successful logins shortly after that same IP had failed attempts."""
    alerts = []
    failed_by_ip = group_by(events, "ip", lambda e: e["result"] == "Failed")
    for e in events:
        if e["result"] != "Accepted":
            continue
        recent_fails = within_window(
            failed_by_ip.get(e["ip"], []), e["timestamp"], COMPROMISE_LOOKBACK_SEC
        )
        if len(recent_fails) >= 3:
            alerts.append(make_alert(
                "post_bruteforce_success",
                e["ip"],
                user=e["user"],
                login_time=iso(e["timestamp"]),
                preceding_failures=len(recent_fails),
            ))
    return alerts


def run(log_path):
    events = parse_log(log_path)
    failed_by_ip = group_by(events, "ip", lambda e: e["result"] == "Failed")

    alerts = []
    alerts += detect_rate_bursts(failed_by_ip, BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW_SEC, "brute_force_burst")
    alerts += detect_rate_bursts(failed_by_ip, LOW_SLOW_THRESHOLD, LOW_SLOW_WINDOW_SEC, "low_and_slow_bruteforce")
    alerts += detect_compromise(events)

    print(f"Parsed {len(events)} auth events.")
    print(f"Generated {len(alerts)} alerts.\n")
    for a in alerts:
        print(f"[{a['severity'].upper():8s}] {a['rule']:24s} -> {json.dumps(a, default=str)}")

    write_json("alerts.json", alerts)

    return alerts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", default="sample_logs/auth.log")
    args = parser.parse_args()
    run(args.log)


if __name__ == "__main__":
    main()
