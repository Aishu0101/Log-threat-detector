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
    python detector.py --log auth.log --output alerts.json

Outputs alerts as readable text and as alerts.json (SIEM-ingestible shape).
"""

import argparse
import json
import os
import re
import tempfile
from collections import defaultdict
from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<result>Accepted|Failed)\s+password\s+for\s+(?:invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>[\d.]+)\s+port\s+(?P<port>\d+)"
)

# Tune these to your environment / assignment scenario
BRUTE_FORCE_THRESHOLD = 8      # failed attempts...
BRUTE_FORCE_WINDOW_SEC = 120   # ...within this many seconds
LOW_SLOW_THRESHOLD = 10        # failed attempts...
LOW_SLOW_WINDOW_SEC = 3600     # ...within this many seconds (1 hour)
COMPROMISE_LOOKBACK_SEC = 600  # success within this long after a flagged IP's failures
MAX_LOG_LINE_LENGTH = 16_384


def bounded_lines(log_file):
    while True:
        line = log_file.readline(MAX_LOG_LINE_LENGTH + 1)
        if not line:
            return
        if len(line) > MAX_LOG_LINE_LENGTH:
            while line and not line.endswith("\n"):
                line = log_file.readline(MAX_LOG_LINE_LENGTH + 1)
            continue
        yield line


def parse_log(path, year=2026):
    events = []
    with Path(path).open(encoding="utf-8", errors="replace") as f:
        for line in bounded_lines(f):
            m = LOG_PATTERN.match(line.strip())
            if not m:
                continue
            d = m.groupdict()
            try:
                ts = datetime.strptime(f"{d['timestamp']} {year}", "%b %d %H:%M:%S %Y")
                ip = str(IPv4Address(d["ip"]))
                port = int(d["port"])
            except ValueError:
                continue
            if not 1 <= port <= 65535:
                continue
            events.append({
                "timestamp": ts,
                "result": d["result"],
                "user": d["user"],
                "ip": ip,
            })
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


def validate_paths(log_path, output_path):
    if not log_path.is_file():
        raise ValueError(f"Log path is not a regular file: {log_path}")
    if not output_path.parent.is_dir():
        raise ValueError(f"Output directory does not exist: {output_path.parent}")
    if output_path.is_symlink():
        raise ValueError(f"Refusing to write alerts through a symbolic link: {output_path}")
    if output_path.exists():
        if not output_path.is_file():
            raise ValueError(f"Output path is not a regular file: {output_path}")
        if os.path.samefile(log_path, output_path):
            raise ValueError("Log and output paths must be different files")


def write_alerts(alerts, output_path):
    output_path = Path(output_path)
    if output_path.is_symlink():
        raise ValueError(f"Refusing to write alerts through a symbolic link: {output_path}")

    file_descriptor = None
    temporary_path = None
    try:
        file_descriptor, temporary_name = tempfile.mkstemp(
            dir=output_path.parent,
            prefix=f".{output_path.name}.",
            suffix=".tmp",
        )
        temporary_path = Path(temporary_name)
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as f:
            file_descriptor = None
            os.fchmod(f.fileno(), 0o600)
            json.dump(alerts, f, indent=2, default=str)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary_path, output_path)
        temporary_path = None
    finally:
        if file_descriptor is not None:
            os.close(file_descriptor)
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def run(log_path, output_path="alerts.json"):
    log_path = Path(log_path)
    output_path = Path(output_path)
    validate_paths(log_path, output_path)
    events = parse_log(log_path)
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", default="auth.log")
    parser.add_argument("--output", default="alerts.json")
    args = parser.parse_args()
    try:
        run(args.log, args.output)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
