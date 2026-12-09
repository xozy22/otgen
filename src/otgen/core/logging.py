"""Structured logging setup shared by all otgen components.

All log output is JSON (one object per line) unless ``OTGEN_LOG_FORMAT=console`` is set.
Event names are stable, dotted snake_case identifiers (e.g. ``node.adopted``).
"""

from __future__ import annotations

import logging
import os
import sys
from typing import Any

import structlog

_configured = False


def setup_logging(component: str, level: str | None = None) -> None:
    """Configure stdlib logging and structlog for a component (controller, agent, cli)."""
    global _configured
    level_name = (level or os.environ.get("OTGEN_LOG_LEVEL", "INFO")).upper()
    log_format = os.environ.get("OTGEN_LOG_FORMAT", "json")

    renderer: Any
    if log_format == "console":
        renderer = structlog.dev.ConsoleRenderer(colors=sys.stderr.isatty())
    else:
        renderer = structlog.processors.JSONRenderer()

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(getattr(logging, level_name, logging.INFO)),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
        cache_logger_on_first_use=False,
    )
    structlog.contextvars.bind_contextvars(component=component)
    logging.basicConfig(level=level_name, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s")
    for noisy in ("asyncua", "uvicorn.access", "scapy.runtime", "websockets", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    _configured = True


def set_level(level: str) -> None:
    """Change the log level at runtime (pushed from the controller UI)."""
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(getattr(logging, level.upper())))


def get_logger(name: str | None = None) -> Any:
    return structlog.get_logger(name)
