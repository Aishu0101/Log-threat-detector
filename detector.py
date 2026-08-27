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
    python detector.py --log auth.log

Outputs alerts as readable text and as alerts.json (SIEM-ingestible shape).
Exits non-zero when the log cannot be read/parsed or alerts cannot be written.
"""

import re
import sys
import json
import logging
import argparse
from datetime import datetime
from collections import defaultdict

log = logging.getLogger("log-threat-detector")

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

DEFAULT_ALERT_OUTPUT = "alerts.json"

MAX_MALFORMED_TIMESTAMPS_LOGGED = 10


class DetectorError(Exception):
    """Raised for conditions that should abort the run with a clear message."""


def parse_log(path, year=2026):
    """Parse an OpenSSH auth log into sorted auth events.

    Raises DetectorError if the file cannot be read or contains no
    recognisable auth lines: a log where nothing matched LOG_PATTERN almost
    always means the wrong file or an unsupported format, not "no threats".
    """
    events = []
    unmatched = 0
    malformed_timestamps = 0
    total = 0

    try:
        handle = open(path, encoding="utf-8", errors="replace")
    except OSError as exc:
        raise DetectorError(f"cannot read log file {path!r}: {exc}") from exc

    try:
        with handle as f:
            for lineno, line in enumerate(f, start=1):
                total += 1
                m = LOG_PATTERN.match(line.strip())
                if not m:
                    unmatched += 1
                    continue
                d = m.groupdict()
                try:
                    ts = datetime.strptime(f"{d['timestamp']} {year}", "%b %d %H:%M:%S %Y")
                except ValueError as exc:
                    malformed_timestamps += 1
                    if malformed_timestamps <= MAX_MALFORMED_TIMESTAMPS_LOGGED:
                        log.warning("%s:%d: skipping unparsable timestamp %r (%s)",
                                    path, lineno, d["timestamp"], exc)
                    continue
                events.append({
                    "timestamp": ts,
                    "result": d["result"],
                    "user": d["user"],
                    "ip": d["ip"],
                })
    except OSError as exc:
        raise DetectorError(f"error while reading log file {path!r}: {exc}") from exc

    if malformed_timestamps > MAX_MALFORMED_TIMESTAMPS_LOGGED:
        log.warning("%s: %d lines total had unparsable timestamps",
                    path, malformed_timestamps)
    if not events:
        raise DetectorError(
            f"no SSH auth events parsed from {path!r} "
            f"({total} lines read, {unmatched} did not match the expected "
            f"OpenSSH 'Accepted/Failed password' format, "
            f"{malformed_timestamps} had unparsable timestamps) — "
            "check the path and log format"
        )
    if unmatched:
        log.info("%s: ignored %d/%d lines that are not password auth events",
                 path, unmatched, total)

    events.sort(key=lambda e: e["timestamp"])
    return events


def detect_rate_bursts(failed_by_ip, threshold, window_sec, rule_name):
    alerts = []
    for ip, events in failed_by_ip.items():
        events = sorted(events, key=lambda e: e["timestamp"])
        window = []
        for e in events:
            window.append(e)
            window = [w for w in window if (e["timestamp"] - w["timestamp"]).total_seconds() <= window_sec]
            if len(window) >= threshold:
                alerts.append({
                    "rule": rule_name,
                    "severity": "high" if rule_name == "brute_force_burst" else "medium",
                    "source_ip": ip,
                    "attempt_count": len(window),
                    "window_seconds": window_sec,
                    "first_seen": window[0]["timestamp"].isoformat(),
                    "last_seen": window[-1]["timestamp"].isoformat(),
                    "usernames_tried": sorted(set(w["user"] for w in window)),
                })
                window = []  # avoid duplicate overlapping alerts for the same burst
    return alerts


def detect_compromise(events):
    """Flag successful logins shortly after that same IP had failed attempts."""
    alerts = []
    failed_recent = defaultdict(list)
    for e in events:
        ip = e["ip"]
        if e["result"] == "Failed":
            failed_recent[ip].append(e["timestamp"])
        elif e["result"] == "Accepted":
            recent_fails = [t for t in failed_recent.get(ip, [])
                             if (e["timestamp"] - t).total_seconds() <= COMPROMISE_LOOKBACK_SEC]
            if len(recent_fails) >= 3:
                alerts.append({
                    "rule": "post_bruteforce_success",
                    "severity": "critical",
                    "source_ip": ip,
                    "user": e["user"],
                    "login_time": e["timestamp"].isoformat(),
                    "preceding_failures": len(recent_fails),
                })
    return alerts


def write_alerts(alerts, path):
    """Serialise alerts to JSON, failing loudly if the file cannot be written."""
    try:
        payload = json.dumps(alerts, indent=2, default=str)
    except (TypeError, ValueError) as exc:
        raise DetectorError(f"cannot serialise alerts to JSON: {exc}") from exc
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(payload)
    except OSError as exc:
        raise DetectorError(f"cannot write alerts to {path!r}: {exc}") from exc


def run(log_path, output_path=DEFAULT_ALERT_OUTPUT, year=2026):
    events = parse_log(log_path, year=year)
    failed_by_ip = defaultdict(list)
    for e in events:
        if e["result"] == "Failed":
            failed_by_ip[e["ip"]].append(e)

    alerts = []
    alerts += detect_rate_bursts(failed_by_ip, BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW_SEC, "brute_force_burst")
    alerts += detect_rate_bursts(failed_by_ip, LOW_SLOW_THRESHOLD, LOW_SLOW_WINDOW_SEC, "low_and_slow_bruteforce")
    alerts += detect_compromise(events)

    print(f"Parsed {len(events)} auth events.")
    print(f"Generated {len(alerts)} alerts.\n")
    for a in alerts:
        print(f"[{a['severity'].upper():8s}] {a['rule']:24s} -> {json.dumps(a, default=str)}")

    write_alerts(alerts, output_path)

    return alerts


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", default="auth.log")
    parser.add_argument("--out", default=DEFAULT_ALERT_OUTPUT,
                        help="where to write the JSON alert feed")
    parser.add_argument("--year", type=int, default=2026,
                        help="year to assume for OpenSSH timestamps (they omit it)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s",
                        stream=sys.stderr)
    try:
        run(args.log, args.out, args.year)
    except DetectorError as exc:
        log.error("%s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
