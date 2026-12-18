import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import kuma_status as k
import wake_helper


class KumaStatusTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.db, self.out = Path(self.dir.name, "kuma.db"), Path(self.dir.name, "monitors.json")
        con = sqlite3.connect(self.db)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("CREATE TABLE monitor (id INTEGER, name TEXT, active INTEGER, basic_auth_pass TEXT)")
        con.execute("CREATE TABLE heartbeat (id INTEGER PRIMARY KEY, important INTEGER, monitor_id INTEGER, status INTEGER, msg TEXT, time TEXT)")
        con.executemany("INSERT INTO monitor VALUES (?,?,?,?)", [
            (1, "Web", 1, "hunter2"), (2, "Vault \u2603\nEND", 1, None), (3, "Paused", 0, None), (4, "New", 1, None)])
        now = time.time()

        def beat(monitor, status, ago, important):
            stamp = time.strftime("%Y-%m-%d %H:%M:%S.000", time.gmtime(now - ago))
            con.execute("INSERT INTO heartbeat (important, monitor_id, status, msg, time) VALUES (?,?,?,?,?)",
                        (important, monitor, status, "secret-msg", stamp))
        beat(1, 1, 7200, 1); beat(1, 1, 30, 0)
        beat(2, 1, 90000, 1); beat(2, 0, 600, 1); beat(2, 0, 20, 0)
        beat(3, 0, 10, 1)
        con.commit(); con.close()

    def test_round_trip(self):
        k.export(self.db, self.out)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o640)
        for secret in ("hunter2", "secret-msg"):
            self.assertNotIn(secret, self.out.read_text())
        code, text = k.reply(self.out)
        lines = text.split("\n")
        self.assertEqual((code, lines[0], lines[-1], lines.count("END")), (0, "MONITORS 1", "END", 1))
        self.assertEqual(lines[1:3], ["M 0 10 - Vault ??END", "M 1 120 - Web"])   # down first; paused and unchecked left out
        self.assertIn("A 0 10 - Vault ??END", lines)

    def test_checks_point_at_their_box(self):
        k.export(self.db, self.out)
        lines = k.reply(self.out, boxes=[("web-1", "Web box", True, False, ["Web"]), ("nas", "NAS", False, True, [])])[1].split("\n")
        self.assertEqual(lines[1:3], ["T r- web-1 Web box", "T -w nas NAS"])
        self.assertIn("M 1 120 0 Web", lines)
        self.assertIn("M 0 10 - Vault ??END", lines)

    def test_old_or_broken_data_is_never_up(self):
        self.assertEqual(k.reply(self.out), (1, "KUMA_NOT_SET_UP"))
        k.export(self.db, self.out)
        self.assertEqual(k.reply(self.out, time.time() + 400), (1, "KUMA_EXPORT_STALE"))
        data = json.loads(self.out.read_text()); data["newest"] -= 1000
        self.out.write_text(json.dumps(data))
        self.assertEqual(k.reply(self.out), (1, "KUMA_SILENT"))
        self.out.write_text("{")
        self.assertEqual(k.reply(self.out), (1, "KUMA_EXPORT_UNREADABLE"))

    def test_fits_the_device_buffer(self):
        now = int(time.time())
        self.out.write_text(json.dumps({"at": now, "newest": now, "monitors": [["x" * 24, 1, 0]] * 200, "alerts": [["y" * 24, 0, 0]] * 50}))
        boxes = [("n" * 32, "l" * 24, True, True, ["x" * 24])] * 30
        self.assertLess(len(k.reply(self.out, boxes=boxes)[1]), 4000)

    def test_helper_command(self):
        k.export(self.db, self.out)
        with patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "monitors"}), patch.object(wake_helper.socket, "socket") as sock, patch("builtins.print") as output:
            self.assertEqual(wake_helper.main(["--manual"]), 1)      # not set up
            with patch.object(wake_helper, "MONITORS_FILE", str(self.out)):
                self.assertEqual(wake_helper.main(["--manual"]), 0)
            self.assertTrue(output.call_args.args[0].startswith("MONITORS 1"))
            sock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
