"""
logger.py - Writes an activity log so you can see what the program did.

Every important action (enable, disable, block, unblock, errors) is written
to logs/firewall_manager.log with a date and time.
"""

from __future__ import annotations

import logging
from pathlib import Path

from config import LOG_FILE

LOGGER_NAME = "firewall_manager"


def get_logger() -> logging.Logger:
    """Return the shared logger. Safe to call from anywhere, any number of times."""
    logger = logging.getLogger(LOGGER_NAME)
    if not logger.handlers:
        # Without a handler Python may print stray messages. NullHandler = silent.
        logger.addHandler(logging.NullHandler())
    return logger


def setup_logging(log_file: Path = LOG_FILE) -> logging.Logger:
    """Start writing the log to a file. Called once by main.py."""
    logger = get_logger()
    for handler in logger.handlers:
        if isinstance(handler, logging.FileHandler):
            return logger  # already set up

    try:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(log_file, encoding="utf-8")
    except OSError:
        return logger  # cannot write a log file; the program still works

    handler.setFormatter(
        logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s")
    )
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger


def read_recent_log(count: int, log_file: Path = LOG_FILE) -> list:
    """Return the last `count` lines of the log file (empty list if none)."""
    try:
        lines = Path(log_file).read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return lines[-count:] if count > 0 else []
