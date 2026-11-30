"""Logging for HDA.

Library imports do not configure the root logger. :func:`configure_logging`
runs from the console entry point and honors ``HDA_LOG_LEVEL``
(default ``WARNING``).
"""

from __future__ import annotations

import logging
import os

_LOG_FORMAT = "%(levelname)s %(name)s: %(message)s"


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)


def configure_logging() -> None:
    """Install a stderr handler if the root logger does not have one yet."""
    level_name = os.environ.get("HDA_LOG_LEVEL", "WARNING").upper()
    level = getattr(logging, level_name, None)
    if not isinstance(level, int):
        level = logging.WARNING
    root = logging.getLogger()
    root.setLevel(level)
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter(_LOG_FORMAT))
        root.addHandler(handler)
