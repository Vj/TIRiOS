import logging
from pathlib import Path
import re
from typing import Optional


_SECRET_REDACTION_PATTERNS = [
    (re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,99}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer\s+)?)[A-Za-z0-9._\-]{12,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(password|passwd|pwd|secret|api_key|access_token)\s*[:=]\s*[^\s,;\"']+"), r"\1=[REDACTED]"),
]


class RedactingFormatter(logging.Formatter):
    """Logging formatter that masks common credential patterns before writing logs."""

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        for pattern, repl in _SECRET_REDACTION_PATTERNS:
            rendered = pattern.sub(repl, rendered)
        return rendered


def configure_logging(
    level: int = logging.INFO,
    log_file: Optional[Path] = None,
) -> logging.Logger:
    """Configures centralized TIRiOS logging with secret redaction and optional audit log file."""
    logger = logging.getLogger("tir_ios")
    logger.setLevel(level)

    formatter = RedactingFormatter(
        fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler) for h in logger.handlers):
        console = logging.StreamHandler()
        console.setLevel(level)
        console.setFormatter(formatter)
        logger.addHandler(console)

    if log_file is not None:
        resolved_log = str(Path(log_file).resolve())
        if not any(isinstance(h, logging.FileHandler) and getattr(h, "baseFilename", None) == resolved_log for h in logger.handlers):
            Path(resolved_log).parent.mkdir(parents=True, exist_ok=True)
            fh = logging.FileHandler(resolved_log, encoding="utf-8")
            fh.setLevel(level)
            fh.setFormatter(formatter)
            logger.addHandler(fh)

    return logger
