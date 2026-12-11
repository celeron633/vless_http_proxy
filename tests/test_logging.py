"""Daily-file logging tests; no real proxy config or credentials are read."""
from __future__ import annotations

from datetime import datetime, timezone
import io
import logging
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import uuid
import warnings

from vless_proxy.logging_setup import (
    DailyFileHandler, HongKongFormatter, configure_logging,
)


class DailyLoggingTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(__file__).resolve().parent / (".tmp-logging-" + uuid.uuid4().hex)
        self.directory.mkdir()
        self.handlers = []
        self.root = logging.getLogger()
        # Preserve test-runner handlers without allowing configure_logging to
        # close them. It replaces and closes handlers it encounters.
        self.previous_handlers = list(self.root.handlers)
        for handler in self.previous_handlers:
            self.root.removeHandler(handler)
        self.previous_level = self.root.level
        self.previous_showwarning = warnings.showwarning
        self.previous_capture_original = logging._warnings_showwarning

    def tearDown(self):
        for handler in tuple(self.root.handlers):
            self.root.removeHandler(handler)
            handler.close()
        for handler in self.handlers:
            handler.close()
        for handler in self.previous_handlers:
            self.root.addHandler(handler)
        self.root.setLevel(self.previous_level)
        logging.captureWarnings(False)
        warnings.showwarning = self.previous_showwarning
        logging._warnings_showwarning = self.previous_capture_original
        for file in self.directory.iterdir():
            file.unlink()
        self.directory.rmdir()

    def handler(self):
        handler = DailyFileHandler(self.directory)
        self.handlers.append(handler)
        return handler

    @staticmethod
    def record(message, utc, *, exc_info=None):
        result = logging.LogRecord("test.daily", logging.INFO, __file__, 1, message, (), exc_info)
        result.created = datetime.fromisoformat(utc).replace(tzinfo=timezone.utc).timestamp()
        return result

    def test_first_record_has_date_filename_and_hong_kong_timestamp(self):
        handler = self.handler()
        handler.handle(self.record("first", "2026-11-17T03:35:41.385"))
        expected = self.directory / "proxy-2026-11-17.log"
        self.assertEqual(handler.current_path, expected)
        self.assertEqual([p.name for p in self.directory.iterdir()], [expected.name])
        self.assertIn("2026-11-17 11:35:41.385+08:00 INFO test.daily first", expected.read_text(encoding="utf-8"))
        self.assertFalse((self.directory / "proxy.log").exists())

    def test_hong_kong_midnight_switches_to_separate_file(self):
        handler = self.handler()
        handler.handle(self.record("before-midnight", "2026-11-17T15:59:59.999"))
        handler.handle(self.record("after-midnight", "2026-11-17T16:00:00.000"))
        first = self.directory / "proxy-2026-11-17.log"
        second = self.directory / "proxy-2026-11-18.log"
        self.assertIn("before-midnight", first.read_text(encoding="utf-8"))
        self.assertNotIn("after-midnight", first.read_text(encoding="utf-8"))
        self.assertIn("2026-11-18 00:00:00.000+08:00", second.read_text(encoding="utf-8"))
        self.assertEqual(len(list(self.directory.iterdir())), 2)

    def test_restart_appends_to_same_day_file(self):
        first = self.handler()
        first.handle(self.record("first-run", "2026-11-17T01:00:00"))
        first.close()
        second = self.handler()
        second.handle(self.record("second-run", "2026-11-17T02:00:00"))
        text = (self.directory / "proxy-2026-11-17.log").read_text(encoding="utf-8")
        self.assertEqual(text.count("first-run"), 1)
        self.assertEqual(text.count("second-run"), 1)
        self.assertEqual(len(list(self.directory.iterdir())), 1)

    def test_utf8_and_exception_traceback_are_preserved(self):
        handler = self.handler()
        try:
            raise RuntimeError("测试异常")
        except RuntimeError:
            record = self.record("中文日志：连接检查", "2026-11-17T03:00:00", exc_info=sys.exc_info())
        handler.handle(record)
        text = (self.directory / "proxy-2026-11-17.log").read_text(encoding="utf-8")
        self.assertIn("中文日志：连接检查", text)
        self.assertIn("Traceback (most recent call last)", text)
        self.assertIn("RuntimeError: 测试异常", text)

    def test_older_record_goes_to_its_own_day_without_truncation(self):
        handler = self.handler()
        handler.handle(self.record("newer", "2026-11-17T16:00:00"))
        handler.handle(self.record("older", "2026-11-17T15:00:00"))
        handler.handle(self.record("newer-again", "2026-11-17T17:00:00"))
        first = (self.directory / "proxy-2026-11-17.log").read_text(encoding="utf-8")
        second = (self.directory / "proxy-2026-11-18.log").read_text(encoding="utf-8")
        self.assertIn("older", first)
        self.assertNotIn("newer", first)
        self.assertIn("newer", second)
        self.assertIn("newer-again", second)
        self.assertEqual(len(list(self.directory.iterdir())), 2)

    def test_background_configuration_has_one_file_handler_and_no_console(self):
        output = io.StringIO()
        with patch("sys.stderr", output):
            handler = configure_logging(self.directory, level="INFO", console=False)
            logging.getLogger("asyncio").warning("background-warning")
        self.assertEqual(self.root.handlers, [handler])
        self.assertEqual(output.getvalue(), "")
        self.assertIsNotNone(handler.current_path)
        self.assertIn("background-warning", handler.current_path.read_text(encoding="utf-8"))

    def test_console_is_optional_and_absent_when_stderr_is_none(self):
        with patch("sys.stderr", None):
            handler = configure_logging(self.directory, console=True)
        self.assertEqual(self.root.handlers, [handler])
        output = io.StringIO()
        with patch("sys.stderr", output):
            replacement = configure_logging(self.directory, console=True)
            logging.getLogger("test.console").info("console-visible")
        self.assertEqual(len(self.root.handlers), 2)
        self.assertIs(self.root.handlers[0], replacement)
        self.assertIn("console-visible", output.getvalue())

    def test_configuration_closes_replaced_handlers_and_captures_warnings(self):
        closed = []
        class PreviousHandler(logging.Handler):
            def emit(self, record):
                pass
            def close(self):
                closed.append(True)
                super().close()
        previous = PreviousHandler()
        self.root.addHandler(previous)
        handler = configure_logging(self.directory, console=False)
        self.assertEqual(closed, [True])
        with warnings.catch_warnings():
            warnings.simplefilter("always")
            warnings.warn("captured-warning", RuntimeWarning)
        self.assertIn("captured-warning", handler.current_path.read_text(encoding="utf-8"))

    def test_formatter_respects_explicit_date_format(self):
        formatter = HongKongFormatter(datefmt="%Y/%m/%d %H:%M")
        record = self.record("x", "2026-11-17T16:00:00")
        self.assertIn("2026/11/18 00:00", formatter.format(record))

    def test_invalid_level_leaves_existing_handlers_untouched(self):
        existing = logging.NullHandler()
        self.root.addHandler(existing)
        with self.assertRaises(ValueError):
            configure_logging(self.directory, level="NOT-A-LEVEL", console=False)
        self.assertEqual(self.root.handlers, [existing])


if __name__ == "__main__":
    unittest.main()

