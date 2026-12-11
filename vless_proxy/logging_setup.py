"""Daily UTF-8 log files named using the Hong Kong calendar date.

The handler chooses its destination from each record's creation time. A restart
appends to the same day's file, and a record after midnight opens the new day's
file without renaming the previous log.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
import sys
from typing import TextIO

HONG_KONG = timezone(timedelta(hours=8), name="Asia/Hong_Kong")
DEFAULT_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"


class HongKongFormatter(logging.Formatter):
    """Format timestamps independently of the Windows host timezone."""

    def __init__(self, fmt: str = DEFAULT_FORMAT, datefmt: str | None = None):
        super().__init__(fmt=fmt, datefmt=datefmt)

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        local = datetime.fromtimestamp(record.created, HONG_KONG)
        if datefmt is not None:
            return local.strftime(datefmt)
        return local.isoformat(sep=" ", timespec="milliseconds")


class DailyFileHandler(logging.Handler):
    """Append each record to proxy-YYYY-MM-DD.log in Hong Kong time.

    Logging's Handler.handle() serializes emit() calls with the handler lock.
    No historical logs are renamed or deleted.
    """

    def __init__(self, directory: str | Path):
        super().__init__()
        self.directory = Path(directory).expanduser().resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.stream: TextIO | None = None
        self._date: str | None = None
        self._path: Path | None = None
        self._stopped = False
        self.setFormatter(HongKongFormatter())

    @property
    def current_path(self) -> Path | None:
        """The file used by the last emitted record, or None before any record."""
        return self._path

    def emit(self, record: logging.LogRecord) -> None:
        if self._stopped:
            return
        try:
            date = datetime.fromtimestamp(record.created, HONG_KONG).strftime("%Y-%m-%d")
            if self.stream is None or self._date != date:
                self._close_stream()
                path = self.directory / f"proxy-{date}.log"
                self.stream = path.open("a", encoding="utf-8", errors="backslashreplace", newline="\n")
                self._date = date
                self._path = path
            self.stream.write(self.format(record) + "\n")
            self.stream.flush()
        except RecursionError:
            raise
        except Exception:
            self.handleError(record)

    def _close_stream(self) -> None:
        stream, self.stream = self.stream, None
        self._date = None
        if stream is not None:
            stream.close()

    def flush(self) -> None:
        self.acquire()
        try:
            if self.stream is not None and not self.stream.closed:
                self.stream.flush()
        finally:
            self.release()

    def close(self) -> None:
        self.acquire()
        try:
            self._stopped = True
            try:
                self._close_stream()
            finally:
                super().close()
        finally:
            self.release()


def configure_logging(
    directory: str | Path, level: str | int = "INFO", console: bool = True
) -> DailyFileHandler:
    """Replace root handlers with one daily file and optional stderr output."""
    handler = DailyFileHandler(directory)
    formatter = HongKongFormatter()
    handler.setFormatter(formatter)
    # Use the public Logger API to validate the level before disturbing an
    # existing logging configuration.
    try:
        validator = logging.Logger("vless_proxy.logging.validate")
        validator.setLevel(level)
        validated_level = validator.level
    except (TypeError, ValueError):
        handler.close()
        raise
    root = logging.getLogger()
    for previous in tuple(root.handlers):
        root.removeHandler(previous)
        previous.close()
    root.setLevel(validated_level)
    root.addHandler(handler)
    if console and sys.stderr is not None:
        stream = logging.StreamHandler(sys.stderr)
        stream.setFormatter(formatter)
        root.addHandler(stream)
    logging.captureWarnings(True)
    return handler

