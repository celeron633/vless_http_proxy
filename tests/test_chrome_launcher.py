"""Launcher checks never open Chrome or start the real user proxy."""
from __future__ import annotations

from email.message import Message
import json
from pathlib import Path
import shutil
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
import uuid

from tools import open_chatgpt as launcher


class ChromeLauncherTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(__file__).resolve().parent / (".tmp-launcher-" + uuid.uuid4().hex)
        self.directory.mkdir()
        self.chrome = self.directory / "Chrome & tools" / "chrome.exe"
        self.chrome.parent.mkdir()
        self.chrome.write_bytes(b"test-only-placeholder")
        self.config = SimpleNamespace(listen=SimpleNamespace(host="127.0.0.1", port=8099), routing={"default": "direct", "rules": []})
        self.state = {"running": True, "responsive": True, "host": "127.0.0.1", "port": 8099}
        self.url = "http://127.0.0.1:8099/chatgpt.pac"
        self.body = launcher.generate_pac(self.config.routing, "127.0.0.1", 8099).encode("utf-8")

    def tearDown(self):
        # The target is the exact UUID test directory created above.
        shutil.rmtree(self.directory)

    def response(self, body=None, content_type="application/x-ns-proxy-autoconfig", status=200, url=None):
        response = MagicMock()
        response.status = status
        response.geturl.return_value = self.url if url is None else url
        response.headers = Message()
        response.headers["Content-Type"] = content_type
        response.read.return_value = self.body if body is None else body
        response.__enter__.return_value = response
        return response

    def test_explicit_chrome_and_standard_environment_lookup(self):
        self.assertEqual(launcher.find_chrome(self.chrome), self.chrome.resolve())
        standard = self.directory / "Program Files" / "Google" / "Chrome" / "Application" / "chrome.exe"
        standard.parent.mkdir(parents=True)
        standard.write_bytes(b"test")
        with patch.dict(launcher.os.environ, {"PROGRAMFILES": str(self.directory / "Program Files")}, clear=True):
            self.assertEqual(launcher.find_chrome(), standard.resolve())

    def test_missing_chrome_stops_before_proxy_and_browser(self):
        with patch.object(launcher, "load_config", return_value=self.config), \
             patch.object(launcher, "ensure_proxy") as manager, \
             patch.object(launcher.subprocess, "Popen") as browser:
            with self.assertRaises(FileNotFoundError):
                launcher.launch(self.directory / "config.json", self.directory / "missing.exe")
            manager.assert_not_called()
            browser.assert_not_called()

    def test_manager_uses_existing_cli_and_argument_list(self):
        with patch.object(launcher.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout=json.dumps(self.state))) as run:
            self.assertEqual(launcher.ensure_proxy(self.directory / "config & rules.json"), self.state)
        args = run.call_args.args[0]
        self.assertEqual(args[1:3], [str(launcher.ROOT / "manage.py"), "start"])
        self.assertEqual(args[-2:], ["--config", str(self.directory / "config & rules.json")])
        self.assertNotIn("shell", run.call_args.kwargs)
        self.assertEqual(run.call_args.kwargs["timeout"], 30)

    def test_manager_failure_and_invalid_json_fail(self):
        for result in (SimpleNamespace(returncode=2, stdout='{"running": false, "error": "fixture failure"}'),
                       SimpleNamespace(returncode=0, stdout="bad status"),
                       SimpleNamespace(returncode=0, stdout='{"running": true, "responsive": false}')):
            with self.subTest(result=result), patch.object(launcher.subprocess, "run", return_value=result):
                with self.assertRaises(RuntimeError):
                    launcher.ensure_proxy(self.directory / "config.json")

    def test_listener_verification_and_ipv6(self):
        self.assertEqual(launcher.pac_address(self.config, self.state), self.url)
        with self.assertRaises(RuntimeError):
            launcher.pac_address(self.config, self.state | {"port": 8080})
        with self.assertRaises(RuntimeError):
            launcher.pac_address(self.config, self.state | {"host": "8.8.8.8"})
        local = SimpleNamespace(listen=SimpleNamespace(host="localhost", port=8099))
        self.assertEqual(launcher.pac_address(local, self.state), self.url)
        self.assertEqual(launcher.pac_address(local, self.state | {"host": "::1"}),
                         "http://[::1]:8099/chatgpt.pac")
        ipv6 = SimpleNamespace(listen=SimpleNamespace(host="::1", port=0))
        self.assertEqual(launcher.pac_address(ipv6, self.state | {"host": "::1", "port": 19099}),
                         "http://[::1]:19099/chatgpt.pac")

    def test_pac_download_bypasses_environment_proxy(self):
        response = self.response()
        opener = MagicMock()
        opener.open.return_value = response
        with patch.object(launcher, "build_opener", return_value=opener) as build, \
             patch.object(launcher, "ProxyHandler", wraps=launcher.ProxyHandler) as handler:
            self.assertEqual(launcher.verify_pac(self.url), self.body)
        handler.assert_called_once_with({})
        build.assert_called_once()
        self.assertEqual(build.call_args.args[0].proxies, {})
        opener.open.assert_called_once_with(self.url, timeout=5)

    def test_bad_pac_type_body_status_and_redirect_are_rejected(self):
        cases = [
            {"body": b"<html>wrong service</html>"},
            {"content_type": "text/html"},
            {"status": 404},
            {"url": "https://external.invalid/chatgpt.pac"},
            {"body": self.body + b" " * 1048576},
        ]
        for kwargs in cases:
            with self.subTest(kwargs={key: str(value)[:30] for key, value in kwargs.items()}):
                opener = MagicMock()
                opener.open.return_value = self.response(**kwargs)
                with patch.object(launcher, "build_opener", return_value=opener):
                    with self.assertRaises(RuntimeError):
                        launcher.verify_pac(self.url)

    def test_missing_pac_never_opens_browser(self):
        with patch.object(launcher, "load_config", return_value=self.config), \
             patch.object(launcher, "find_chrome", return_value=self.chrome), \
             patch.object(launcher, "ensure_proxy", return_value=self.state), \
             patch.object(launcher, "verify_pac", side_effect=RuntimeError("missing PAC")), \
             patch.object(launcher, "save_pac") as save, \
             patch.object(launcher.subprocess, "Popen") as browser:
            with self.assertRaisesRegex(RuntimeError, "missing PAC"):
                launcher.launch(self.directory / "config.json")
            save.assert_not_called()
            browser.assert_not_called()

    def test_only_dedicated_profile_and_pac_arguments_are_used(self):
        profile = self.directory / "profile & browser"
        with patch.object(launcher, "load_config", return_value=self.config), \
             patch.object(launcher, "find_chrome", return_value=self.chrome), \
             patch.object(launcher, "ensure_proxy", return_value=self.state), \
             patch.object(launcher, "verify_pac", return_value=self.body), \
             patch.object(launcher, "save_pac") as save, \
             patch.object(launcher.subprocess, "Popen") as browser:
            command = launcher.launch(self.directory / "config & rules.json", profile_dir=profile)
        self.assertEqual(command[0], str(self.chrome))
        self.assertIn("--user-data-dir=" + str(profile), command)
        self.assertIn("--proxy-pac-url=" + self.url, command)
        self.assertEqual(command[-2:], ["--new-window", "https://chatgpt.com/"])
        self.assertNotIn("shell", browser.call_args.kwargs)
        self.assertEqual(browser.call_args.args[0], command)
        save.assert_called_once_with(self.body)

    def test_prepare_only_saves_pac_without_browser(self):
        with patch.object(launcher, "load_config", return_value=self.config), \
             patch.object(launcher, "find_chrome", return_value=self.chrome), \
             patch.object(launcher, "ensure_proxy", return_value=self.state), \
             patch.object(launcher, "verify_pac", return_value=self.body), \
             patch.object(launcher, "save_pac") as save, \
             patch.object(launcher.subprocess, "Popen") as browser:
            command = launcher.launch(self.directory / "config.json", prepare_only=True)
        self.assertIn("--user-data-dir=" + str(launcher.ROOT / "chrome-profile"), command)
        save.assert_called_once_with(self.body)
        browser.assert_not_called()


    def test_running_pac_must_match_current_routing_configuration(self):
        changed = SimpleNamespace(listen=self.config.listen, routing={
            "default": "direct",
            "rules": [{"action": "proxy", "domain_suffixes": ["chatgpt.com"]}],
        })
        opener = MagicMock()
        opener.open.return_value = self.response()
        with patch.object(launcher, "load_config", return_value=changed), \
             patch.object(launcher, "find_chrome", return_value=self.chrome), \
             patch.object(launcher, "ensure_proxy", return_value=self.state), \
             patch.object(launcher, "build_opener", return_value=opener), \
             patch.object(launcher, "save_pac") as save, \
             patch.object(launcher.subprocess, "Popen") as browser:
            with self.assertRaisesRegex(RuntimeError, "stop-proxy.cmd.*start-proxy.cmd"):
                launcher.launch(self.directory / "config.json")
            save.assert_not_called()
            browser.assert_not_called()

    def test_current_generated_pac_passes_full_download_validation(self):
        opener = MagicMock()
        opener.open.return_value = self.response()
        with patch.object(launcher, "load_config", return_value=self.config), \
             patch.object(launcher, "find_chrome", return_value=self.chrome), \
             patch.object(launcher, "ensure_proxy", return_value=self.state), \
             patch.object(launcher, "build_opener", return_value=opener), \
             patch.object(launcher, "save_pac") as save, \
             patch.object(launcher.subprocess, "Popen") as browser:
            launcher.launch(self.directory / "config.json", prepare_only=True)
            save.assert_called_once_with(self.body)
            browser.assert_not_called()

    def test_pac_snapshot_is_replaced_and_temp_is_cleaned(self):
        with patch.object(launcher, "ROOT", self.directory):
            launcher.save_pac(self.body)
            launcher.save_pac(self.body + b"\n// replacement")
            self.assertEqual((self.directory / "chatgpt.pac").read_bytes(), self.body + b"\n// replacement")
            self.assertEqual(list(self.directory.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
