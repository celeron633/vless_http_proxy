"""Synthetic process-state regressions; never query or stop a real user PID."""
from __future__ import annotations

from argparse import Namespace
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import unittest
from unittest.mock import patch
import uuid

import manage
from vless_proxy import runtime

TESTS_ROOT = Path(__file__).resolve().parent


class RuntimeStateTests(unittest.TestCase):
    def setUp(self):
        self.directory = TESTS_ROOT / (".tmp-runtime-state-" + uuid.uuid4().hex)
        self.directory.mkdir()
        self.runtime_dir = self.directory / "runtime"
        self.runtime_dir.mkdir()
        self.args = Namespace(
            runtime_dir=self.runtime_dir,
            log_dir=self.directory / "logs",
            config=self.directory / "not-a-real-config.json",
            timeout=1,
        )
        self.state = {
            "pid": 987654321,
            "instance": "a" * 48,
            "process_started": "synthetic-creation-identity",
            "ready": True,
            "heartbeat_utc": "2000-01-01T00:00:00+00:00",
            "started_utc": "2000-01-01T00:00:00+00:00",
            "host": "127.0.0.1",
            "port": 12345,
            "config": str(self.args.config),
        }

    def tearDown(self):
        target = self.directory.resolve()
        self.assertTrue(target.is_relative_to(TESTS_ROOT.resolve()))
        self.assertTrue(target.name.startswith(".tmp-runtime-state-"))
        shutil.rmtree(target)

    def matching_identity(self):
        return patch("vless_proxy.runtime.process_identity", return_value=self.state["process_started"])

    def test_stale_heartbeat_keeps_live_process_but_marks_unresponsive(self):
        with self.matching_identity(), patch("manage.read_state", return_value=self.state):
            self.assertTrue(runtime.state_process_matches(self.state))
            self.assertFalse(runtime.state_is_running(self.state))
            status = manage.status(self.args)
        self.assertTrue(status["running"])
        self.assertFalse(status["responsive"])
        self.assertEqual(status["pid"], self.state["pid"])

    def test_current_heartbeat_is_responsive(self):
        self.state["heartbeat_utc"] = datetime.now(timezone.utc).isoformat()
        with self.matching_identity(), patch("manage.read_state", return_value=self.state):
            self.assertTrue(runtime.state_is_running(self.state))
            status = manage.status(self.args)
        self.assertTrue(status["running"])
        self.assertTrue(status["responsive"])

    def test_pid_reuse_does_not_match_or_send_a_stop_request(self):
        with patch("vless_proxy.runtime.process_identity", return_value="different-creation-identity"), \
                patch("manage.read_state", return_value=self.state), \
                patch("manage.atomic_json") as write_request:
            self.assertFalse(runtime.state_process_matches(self.state))
            self.assertFalse(runtime.state_is_running(self.state))
            status = manage.status(self.args)
            stopped = manage.stop(self.args)
        self.assertFalse(status["running"])
        self.assertFalse(stopped["running"])
        self.assertTrue(stopped["stopped"])
        write_request.assert_not_called()

    def test_stale_heartbeat_start_reuses_live_process_without_spawning(self):
        with self.matching_identity(), \
                patch("manage.read_state", return_value=self.state), \
                patch("manage.subprocess.Popen") as popen, \
                patch("manage.load_config") as load:
            result = manage.start(self.args)
        self.assertTrue(result["running"])
        self.assertTrue(result["already_running"])
        self.assertFalse(result["responsive"])
        self.assertEqual(result["pid"], self.state["pid"])
        popen.assert_not_called()
        load.assert_not_called()

    def test_stale_heartbeat_stop_still_writes_matching_instance_request(self):
        with patch("manage.read_state", return_value=self.state), \
                patch("manage.state_process_matches", side_effect=[True, False]), \
                patch("manage.subprocess.Popen") as popen:
            result = manage.stop(self.args)
        request_path = self.runtime_dir / f"stop-{self.state['instance']}.json"
        self.assertTrue(request_path.is_file())
        request = json.loads(request_path.read_text(encoding="utf-8"))
        self.assertEqual(request["instance"], self.state["instance"])
        self.assertFalse(result["running"])
        self.assertTrue(result["stopped"])
        self.assertEqual(result["pid"], self.state["pid"])
        popen.assert_not_called()

    def test_invalid_instance_is_rejected_before_any_process_query(self):
        for instance in ("not-a-token", "", None, "a" * 8):
            with self.subTest(instance=instance), \
                    patch("vless_proxy.runtime.process_identity") as query:
                self.assertFalse(runtime.state_process_matches(self.state | {"instance": instance}))
                query.assert_not_called()


if __name__ == "__main__":
    unittest.main()

