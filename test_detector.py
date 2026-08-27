import os
import stat
import tempfile
import unittest
from pathlib import Path

from detector import parse_log, run, write_alerts


class DetectorSecurityTests(unittest.TestCase):
    def test_parse_log_ignores_malformed_untrusted_fields(self):
        lines = [
            "Aug 01 06:00:05 server sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2\n",
            "Foo 99 99:99:99 server sshd[2]: Failed password for root from 192.0.2.2 port 22 ssh2\n",
            "Aug 01 06:00:06 server sshd[3]: Failed password for root from 999.0.0.1 port 22 ssh2\n",
            "Aug 01 06:00:07 server sshd[4]: Failed password for root from 192.0.2.3 port 99999 ssh2\n",
        ]
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "auth.log"
            log_path.write_text("".join(lines), encoding="utf-8")

            events = parse_log(log_path)

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["ip"], "192.0.2.1")

    def test_write_alerts_rejects_symbolic_links(self):
        with tempfile.TemporaryDirectory() as directory:
            victim_path = Path(directory) / "victim.txt"
            victim_path.write_text("sensitive-content\n", encoding="utf-8")
            output_path = Path(directory) / "alerts.json"
            output_path.symlink_to(victim_path)

            with self.assertRaisesRegex(ValueError, "symbolic link"):
                write_alerts([], output_path)

            self.assertEqual(victim_path.read_text(encoding="utf-8"), "sensitive-content\n")

    def test_write_alerts_uses_owner_only_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "alerts.json"

            write_alerts([], output_path)

            mode = stat.S_IMODE(os.stat(output_path).st_mode)
            self.assertEqual(mode, 0o600)

    def test_run_refuses_to_overwrite_input(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "auth.log"
            log_path.write_text("", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "different files"):
                run(log_path, log_path)


if __name__ == "__main__":
    unittest.main()
