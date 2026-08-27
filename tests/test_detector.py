import json
import runpy
from collections import defaultdict
from datetime import datetime, timedelta

import pytest

import detector


def make_line(result, user, ip, ts, port=54321, host="server", pid=1234):
    return (
        f"{ts.strftime('%b %d %H:%M:%S')} {host} sshd[{pid}]: "
        f"{result} password for {user} from {ip} port {port} ssh2"
    )


def write_log(path, lines):
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def failed_event(ip, ts, user="root"):
    return {"timestamp": ts, "result": "Failed", "user": user, "ip": ip}


def accepted_event(ip, ts, user="root"):
    return {"timestamp": ts, "result": "Accepted", "user": user, "ip": ip}


BASE = datetime(2026, 3, 1, 12, 0, 0)


class TestLogPattern:
    def test_matches_failed_password(self):
        m = detector.LOG_PATTERN.match(
            "Mar  1 12:00:05 server sshd[1234]: Failed password for root from 10.0.0.9 port 40222 ssh2"
        )
        assert m is not None
        assert m.group("result") == "Failed"
        assert m.group("user") == "root"
        assert m.group("ip") == "10.0.0.9"
        assert m.group("timestamp") == "Mar  1 12:00:05"

    def test_matches_invalid_user_prefix(self):
        m = detector.LOG_PATTERN.match(
            "Mar 10 08:15:00 host sshd[42]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"
        )
        assert m is not None
        assert m.group("user") == "admin"

    @pytest.mark.parametrize(
        "line",
        [
            "Mar  1 12:00:05 server sshd[1234]: Accepted publickey for root from 10.0.0.9 port 40222 ssh2",
            "Mar  1 12:00:05 server cron[1234]: Failed password for root from 10.0.0.9 port 40222",
            "Mar  1 12:00:05 server sshd[1234]: Failed password for root from 10.0.0.9",
            "not a log line at all",
            "",
        ],
    )
    def test_rejects_non_matching_lines(self, line):
        assert detector.LOG_PATTERN.match(line) is None


class TestParseLog:
    def test_parses_and_sorts_events(self, tmp_path):
        later = make_line("Failed", "root", "10.0.0.1", BASE + timedelta(minutes=5))
        earlier = make_line("Accepted", "alice", "10.0.0.2", BASE)
        path = write_log(tmp_path / "auth.log", [later, earlier])

        events = detector.parse_log(path)

        assert [e["timestamp"] for e in events] == [BASE, BASE + timedelta(minutes=5)]
        assert events[0] == {
            "timestamp": BASE,
            "result": "Accepted",
            "user": "alice",
            "ip": "10.0.0.2",
        }

    def test_skips_unparseable_lines(self, tmp_path):
        path = write_log(
            tmp_path / "auth.log",
            [
                "Mar  1 12:00:00 server sshd[1]: Connection closed by 10.0.0.1",
                make_line("Failed", "root", "10.0.0.1", BASE),
                "garbage",
            ],
        )
        assert len(detector.parse_log(path)) == 1

    def test_empty_log_yields_no_events(self, tmp_path):
        assert detector.parse_log(write_log(tmp_path / "auth.log", [""])) == []

    def test_year_is_applied_to_timestamps(self, tmp_path):
        path = write_log(tmp_path / "auth.log", [make_line("Failed", "root", "10.0.0.1", BASE)])
        assert detector.parse_log(path, year=2019)[0]["timestamp"].year == 2019

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            detector.parse_log(str(tmp_path / "nope.log"))


class TestDetectRateBursts:
    def test_no_alert_below_threshold(self):
        failed = {"10.0.0.1": [failed_event("10.0.0.1", BASE + timedelta(seconds=i)) for i in range(3)]}
        assert detector.detect_rate_bursts(failed, 4, 120, "brute_force_burst") == []

    def test_alerts_when_threshold_reached_in_window(self):
        events = [
            failed_event("10.0.0.1", BASE + timedelta(seconds=10 * i), user=f"u{i}")
            for i in range(4)
        ]
        alerts = detector.detect_rate_bursts({"10.0.0.1": events}, 4, 120, "brute_force_burst")

        assert len(alerts) == 1
        alert = alerts[0]
        assert alert["rule"] == "brute_force_burst"
        assert alert["severity"] == "high"
        assert alert["source_ip"] == "10.0.0.1"
        assert alert["attempt_count"] == 4
        assert alert["window_seconds"] == 120
        assert alert["first_seen"] == events[0]["timestamp"].isoformat()
        assert alert["last_seen"] == events[-1]["timestamp"].isoformat()
        assert alert["usernames_tried"] == ["u0", "u1", "u2", "u3"]

    def test_attempts_spread_beyond_window_do_not_alert(self):
        events = [failed_event("10.0.0.1", BASE + timedelta(seconds=60 * i)) for i in range(4)]
        assert detector.detect_rate_bursts({"10.0.0.1": events}, 4, 120, "brute_force_burst") == []

    def test_window_boundary_is_inclusive(self):
        events = [
            failed_event("10.0.0.1", BASE),
            failed_event("10.0.0.1", BASE + timedelta(seconds=120)),
        ]
        assert len(detector.detect_rate_bursts({"10.0.0.1": events}, 2, 120, "r")) == 1

        events[1]["timestamp"] = BASE + timedelta(seconds=121)
        assert detector.detect_rate_bursts({"10.0.0.1": events}, 2, 120, "r") == []

    def test_window_resets_after_alert(self):
        events = [failed_event("10.0.0.1", BASE + timedelta(seconds=i)) for i in range(4)]
        alerts = detector.detect_rate_bursts({"10.0.0.1": events}, 2, 120, "brute_force_burst")
        assert [a["attempt_count"] for a in alerts] == [2, 2]

    def test_unsorted_input_is_sorted_before_correlating(self):
        events = [
            failed_event("10.0.0.1", BASE + timedelta(seconds=30)),
            failed_event("10.0.0.1", BASE),
        ]
        alert = detector.detect_rate_bursts({"10.0.0.1": events}, 2, 120, "r")[0]
        assert alert["first_seen"] == BASE.isoformat()
        assert alert["last_seen"] == (BASE + timedelta(seconds=30)).isoformat()

    def test_ips_are_correlated_independently(self):
        failed = {
            "10.0.0.1": [failed_event("10.0.0.1", BASE + timedelta(seconds=i)) for i in range(3)],
            "10.0.0.2": [failed_event("10.0.0.2", BASE + timedelta(seconds=i)) for i in range(1)],
        }
        alerts = detector.detect_rate_bursts(failed, 3, 120, "brute_force_burst")
        assert [a["source_ip"] for a in alerts] == ["10.0.0.1"]

    def test_non_brute_force_rule_name_gets_medium_severity(self):
        events = [failed_event("10.0.0.1", BASE + timedelta(seconds=i)) for i in range(2)]
        alert = detector.detect_rate_bursts({"10.0.0.1": events}, 2, 3600, "low_and_slow_bruteforce")[0]
        assert alert["severity"] == "medium"

    def test_duplicate_usernames_are_deduplicated(self):
        events = [failed_event("10.0.0.1", BASE + timedelta(seconds=i), user="root") for i in range(2)]
        alert = detector.detect_rate_bursts({"10.0.0.1": events}, 2, 120, "r")[0]
        assert alert["usernames_tried"] == ["root"]

    def test_no_failures_yields_no_alerts(self):
        assert detector.detect_rate_bursts({}, 2, 120, "r") == []


class TestDetectCompromise:
    def test_success_after_enough_recent_failures_alerts(self):
        events = [failed_event("10.0.0.1", BASE + timedelta(seconds=i)) for i in range(3)]
        events.append(accepted_event("10.0.0.1", BASE + timedelta(seconds=30), user="root"))

        alerts = detector.detect_compromise(events)

        assert len(alerts) == 1
        assert alerts[0] == {
            "rule": "post_bruteforce_success",
            "severity": "critical",
            "source_ip": "10.0.0.1",
            "user": "root",
            "login_time": (BASE + timedelta(seconds=30)).isoformat(),
            "preceding_failures": 3,
        }

    def test_too_few_failures_does_not_alert(self):
        events = [failed_event("10.0.0.1", BASE + timedelta(seconds=i)) for i in range(2)]
        events.append(accepted_event("10.0.0.1", BASE + timedelta(seconds=30)))
        assert detector.detect_compromise(events) == []

    def test_failures_outside_lookback_are_ignored(self):
        stale = BASE - timedelta(seconds=detector.COMPROMISE_LOOKBACK_SEC + 60)
        events = [failed_event("10.0.0.1", stale + timedelta(seconds=i)) for i in range(3)]
        events.append(accepted_event("10.0.0.1", BASE))
        assert detector.detect_compromise(events) == []

    def test_failures_from_other_ip_are_ignored(self):
        events = [failed_event("10.0.0.2", BASE + timedelta(seconds=i)) for i in range(5)]
        events.append(accepted_event("10.0.0.1", BASE + timedelta(seconds=30)))
        assert detector.detect_compromise(events) == []

    def test_clean_success_with_no_failures_does_not_alert(self):
        assert detector.detect_compromise([accepted_event("10.0.0.1", BASE)]) == []

    def test_alerts_once_per_successful_login(self):
        events = [failed_event("10.0.0.1", BASE + timedelta(seconds=i)) for i in range(3)]
        events.append(accepted_event("10.0.0.1", BASE + timedelta(seconds=30)))
        events.append(accepted_event("10.0.0.1", BASE + timedelta(seconds=60)))
        assert len(detector.detect_compromise(events)) == 2

    def test_empty_event_list(self):
        assert detector.detect_compromise([]) == []


class TestRun:
    def _brute_force_log(self, tmp_path):
        lines = [
            make_line("Failed", f"user{i}", "10.0.0.5", BASE + timedelta(seconds=5 * i))
            for i in range(detector.BRUTE_FORCE_THRESHOLD)
        ]
        lines.append(make_line("Accepted", "root", "10.0.0.5", BASE + timedelta(seconds=90)))
        lines.append(make_line("Accepted", "alice", "10.0.0.6", BASE))
        return write_log(tmp_path / "auth.log", lines)

    def test_generates_and_persists_alerts(self, tmp_path, monkeypatch, capsys):
        log_path = self._brute_force_log(tmp_path)
        monkeypatch.chdir(tmp_path)

        alerts = detector.run(log_path)

        rules = {a["rule"] for a in alerts}
        assert "brute_force_burst" in rules
        assert "post_bruteforce_success" in rules

        written = json.loads((tmp_path / "alerts.json").read_text())
        assert written == alerts

        out = capsys.readouterr().out
        assert f"Parsed {detector.BRUTE_FORCE_THRESHOLD + 2} auth events." in out
        assert f"Generated {len(alerts)} alerts." in out
        assert "BRUTE_FORCE_BURST" not in out
        assert "brute_force_burst" in out

    def test_quiet_log_produces_no_alerts(self, tmp_path, monkeypatch, capsys):
        log_path = write_log(
            tmp_path / "auth.log",
            [make_line("Accepted", "alice", "10.0.0.6", BASE + timedelta(minutes=i)) for i in range(3)],
        )
        monkeypatch.chdir(tmp_path)

        assert detector.run(log_path) == []
        assert json.loads((tmp_path / "alerts.json").read_text()) == []
        assert "Generated 0 alerts." in capsys.readouterr().out

    def test_alerts_are_json_serialisable_without_default(self, tmp_path, monkeypatch):
        log_path = self._brute_force_log(tmp_path)
        monkeypatch.chdir(tmp_path)
        json.dumps(detector.run(log_path))


class TestMain:
    def test_uses_log_argument(self, tmp_path, monkeypatch):
        log_path = write_log(tmp_path / "auth.log", [make_line("Failed", "root", "10.0.0.1", BASE)])
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("sys.argv", ["detector.py", "--log", log_path])

        called = {}
        monkeypatch.setattr(detector, "run", lambda path: called.setdefault("path", path))
        detector.main()

        assert called["path"] == log_path

    def test_defaults_to_sample_log_path(self, monkeypatch):
        monkeypatch.setattr("sys.argv", ["detector.py"])
        called = {}
        monkeypatch.setattr(detector, "run", lambda path: called.setdefault("path", path))
        detector.main()

        assert called["path"] == "sample_logs/auth.log"

    def test_module_entrypoint_calls_main(self, tmp_path, monkeypatch):
        (tmp_path / "auth.log").write_text(
            make_line("Accepted", "alice", "10.0.0.6", BASE) + "\n"
        )
        monkeypatch.setattr("sys.argv", ["detector.py", "--log", "auth.log"])
        monkeypatch.chdir(tmp_path)

        runpy.run_module("detector", run_name="__main__")

        assert (tmp_path / "alerts.json").exists()


def test_defaultdict_input_is_supported_by_rate_bursts():
    failed = defaultdict(list)
    for i in range(2):
        failed["10.0.0.1"].append(failed_event("10.0.0.1", BASE + timedelta(seconds=i)))
    assert len(detector.detect_rate_bursts(failed, 2, 120, "r")) == 1
