"""Shared helpers used by the detection rules in detector.py.

Every rule needs the same primitives: order events in time, group them by a
field, keep only the events inside a rolling time window, and emit an alert
with consistent field names. They live here so a rule module only expresses
its correlation logic.
"""

import json
from collections import defaultdict

SEVERITY_BY_RULE = {
    "brute_force_burst": "high",
    "low_and_slow_bruteforce": "medium",
    "post_bruteforce_success": "critical",
}
DEFAULT_SEVERITY = "medium"


def event_time(event):
    """Sort/window key for a parsed auth event."""
    return event["timestamp"]


def sort_by_time(events):
    return sorted(events, key=event_time)


def seconds_between(later, earlier):
    return (later - earlier).total_seconds()


def within_window(events, reference, window_sec, key=event_time):
    """Events at or before ``reference`` and no more than window_sec earlier."""
    return [e for e in events if 0 <= seconds_between(reference, key(e)) <= window_sec]


def group_by(events, field, predicate=None):
    """Group events by ``field``, optionally keeping only matching events."""
    grouped = defaultdict(list)
    for e in events:
        if predicate is None or predicate(e):
            grouped[e[field]].append(e)
    return grouped


def iso(timestamp):
    return timestamp.isoformat()


def severity_for(rule_name):
    return SEVERITY_BY_RULE.get(rule_name, DEFAULT_SEVERITY)


def make_alert(rule_name, source_ip, **fields):
    """Build an alert with the fields every rule shares, plus rule specifics."""
    alert = {
        "rule": rule_name,
        "severity": severity_for(rule_name),
        "source_ip": source_ip,
    }
    alert.update(fields)
    return alert


def write_json(path, payload):
    with open(path, "w") as f:
        json.dump(payload, f, indent=2, default=str)
