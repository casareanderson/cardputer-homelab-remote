import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("wake_helper", Path(__file__).with_name("wake_helper.py"))
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class WakeHelperTests(unittest.TestCase):
    def test_packet(self):
        packet = helper.magic_packet("02:00:00:00:00:20")
        self.assertEqual(len(packet), 102)
        self.assertEqual(packet[:6], b"\xff" * 6)
        self.assertEqual(packet[6:], bytes.fromhex("020000000020") * 16)
        with self.assertRaises(ValueError):
            helper.magic_packet("01:02")

    def test_rejects_shell_and_other_commands(self):
        for command in ("", "sh", "wake-homelab; id", "wake-homelab other"):
            with self.subTest(command=command), patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": command}), patch.object(helper.socket, "socket") as sock:
                self.assertEqual(helper.main(["--manual"]), 1)
                sock.assert_not_called()

    def test_sends_only_fixed_target(self):
        with patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "wake-homelab"}), patch.object(helper, "reachable", side_effect=[False, True]) as reachable, patch.object(helper.time, "sleep") as sleep, patch("builtins.print") as output, patch.object(helper.socket, "socket") as factory:
            self.assertEqual(helper.main(["--manual"]), 0)
            sleep.assert_not_called()
            output.assert_called_once_with("WAKE_SENT")
            factory.return_value.__enter__.return_value.sendto.assert_called_once_with(
                helper.magic_packet(helper.TARGET_MAC), ("192.0.2.255", 9))

    def test_manual_already_awake(self):
        with patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "wake-homelab"}), patch.object(helper, "reachable", return_value=True), patch.object(helper, "send_wake") as wake, patch("builtins.print") as output, patch.object(helper.time, "sleep") as sleep:
            self.assertEqual(helper.main(["--manual"]), 0)
            output.assert_called_once_with("ALREADY_AWAKE")
            wake.assert_not_called()
            sleep.assert_not_called()

    def test_manual_gateway_down_is_failure(self):
        with patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "wake-homelab"}), patch.object(helper, "reachable", return_value=False), patch.object(helper, "send_wake") as wake, patch.object(helper.time, "sleep") as sleep:
            self.assertEqual(helper.main(["--manual"]), 1)
            wake.assert_not_called()
            sleep.assert_not_called()

    def test_automatic_retains_three_checks(self):
        with patch.object(helper, "reachable", side_effect=[False, False, False, True]) as reachable, patch.object(helper, "send_wake") as wake, patch.object(helper.time, "sleep") as sleep:
            self.assertEqual(helper.main([]), 0)
            self.assertEqual(reachable.call_count, 4)
            self.assertEqual(sleep.call_args_list, [unittest.mock.call(20), unittest.mock.call(20)])
            wake.assert_called_once_with()

    def test_automatic_skips_if_host_recovers(self):
        with patch.object(helper, "reachable", side_effect=[False, True]), patch.object(helper, "send_wake") as wake, patch.object(helper.time, "sleep") as sleep:
            self.assertEqual(helper.main([]), 0)
            sleep.assert_called_once_with(20)
            wake.assert_not_called()

    def test_automatic_gateway_down_still_skips(self):
        with patch.object(helper, "reachable", return_value=False), patch.object(helper, "send_wake") as wake, patch.object(helper.time, "sleep"):
            self.assertEqual(helper.main([]), 0)
            wake.assert_not_called()

    def test_rejects_extra_arguments(self):
        with patch.object(helper, "reachable") as reachable:
            self.assertEqual(helper.main(["--manual", "other-target"]), 1)
            reachable.assert_not_called()

    def test_send_failure_is_not_success(self):
        with patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "wake-homelab"}), patch.object(helper, "reachable", side_effect=[False, True]), patch.object(helper.socket, "socket", side_effect=OSError("offline")):
            self.assertEqual(helper.main(["--manual"]), 1)


if __name__ == "__main__":
    unittest.main()
