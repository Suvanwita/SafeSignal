import logging
import sys


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure structured console logging without leaking sensitive payload content."""
    normalized = level.upper().strip()
    numeric_level = getattr(logging, normalized, logging.INFO)

    logging.basicConfig(
        level=numeric_level,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
        stream=sys.stdout,
        force=True,
    )
    return logging.getLogger("safesignal.ai_engine")
