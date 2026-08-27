# log-threat-detector — SIEM-Lite SSH Brute-Force Detector

A cybersecurity project that implements the core detection logic a real
SIEM (Wazuh, Splunk, Elastic Security) applies to authentication logs —
built from scratch in Python so the correlation logic is fully visible
and explainable, rather than hidden behind a vendor's rule engine.

## What it detects

| Rule | Logic | Why it matters |
|---|---|---|
| `brute_force_burst` | N+ failed logins from one IP within a short rolling window | Classic automated credential-stuffing / brute force |
| `low_and_slow_bruteforce` | Fewer attempts per minute, sustained over a longer window | Evades naive "5 fails in 1 min" rules — attackers throttle deliberately |
| `post_bruteforce_success` | A **successful** login from an IP that recently had multiple failures | Strong indicator of actual compromise, not just an attempt |

Alerts are written both as human-readable console output and as
`alerts.json` — a structure ready to be forwarded into a real SIEM,
a Slack webhook, or a ticketing system.

## Running it

```bash
pip install -r requirements.txt   # stdlib only — no dependencies required
python detector.py --log auth.log
```

Optional flags: `--out` (where the JSON alert feed is written, default
`alerts.json`) and `--year` (OpenSSH timestamps omit the year).

The detector exits `0` on a successful run and `1` with an error on stderr
when the log cannot be read, contains no recognisable SSH auth lines, or the
alert feed cannot be written — so a broken pipeline never looks like a clean
"0 alerts" result.

A synthetic `auth.log` (OpenSSH auth.log format) is bundled,
containing: normal logins, a fast brute-force burst, a low-and-slow
attack from a second IP, and a successful login immediately following
the burst (simulated compromise).

## Using it against real logs

Point `--log` at any real OpenSSH `auth.log` / `secure` file. The regex
in `LOG_PATTERN` matches standard `Accepted password` / `Failed password`
lines; extend it for `Failed publickey`, `Invalid user`, or other
services (RDP, web app login) by adding new patterns.

## Tuning

Thresholds live as constants at the top of `detector.py`
(`BRUTE_FORCE_THRESHOLD`, `BRUTE_FORCE_WINDOW_SEC`, etc.) — in a real
SIEM these would be per-asset-criticality tunables, worth discussing in
a writeup (a public-facing jump box needs tighter thresholds than an
internal dev box).

## Known limitations / extensions worth doing for a higher grade

- **Alert deduplication**: overlapping windows can fire multiple alerts
  for one continuous attack — a real SIEM correlates these into a single
  incident. Implementing an alert-merging step (group alerts for the
  same IP within N minutes) is a strong extension.
- **False positive tuning**: a shared NAT/VPN egress IP with several
  legitimate users could trip the rate rule — discuss allowlisting or
  ASN reputation lookups as a mitigation.
- **Next step**: ingest the same log into a real SIEM (Wazuh is free and
  self-hostable) and compare its out-of-the-box Sigma rule detections
  against this script's output — a great "compare custom vs vendor
  detection logic" section for a report.

## Stack

Python (standard library only — `re`, `json`, `argparse`, `collections`,
`datetime`). No external dependencies needed to run the detector itself.
