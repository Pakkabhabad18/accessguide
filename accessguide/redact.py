"""Remove anything shaped like a GitHub token from text before it is logged.

This is a second line of defence. The code never logs tokens on purpose,
but an exception message or a URL could carry one by accident.
"""

from __future__ import annotations

import logging
import re

# Known GitHub token prefixes:
#   github_pat_  fine grained personal access token
#   ghp_         classic personal access token
#   gho_ ghu_ ghs_ ghr_  OAuth, user to server, server to server, refresh tokens
TOKEN_PATTERN = re.compile(r"\b(github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,})\b")

# An Authorization header value, in case a whole header is ever formatted.
AUTH_HEADER_PATTERN = re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer|token)\s+\S+")

MASK = "[REDACTED]"


def redact(text: str) -> str:
    """Return text with tokens and Authorization header values masked."""
    text = TOKEN_PATTERN.sub(MASK, text)
    text = AUTH_HEADER_PATTERN.sub(lambda m: m.group(1) + m.group(2) + " " + MASK, text)
    return text


class RedactingFilter(logging.Filter):
    """Logging filter that redacts every record's final message."""

    def filter(self, record: logging.LogRecord) -> bool:
        # Format the message with its args first, then redact the result,
        # so a token passed as an argument is also caught.
        record.msg = redact(record.getMessage())
        record.args = ()
        return True


def install_redaction(logger: logging.Logger | None = None) -> None:
    """Attach the filter to every handler of the given (or root) logger."""
    target = logger or logging.getLogger()
    for handler in target.handlers:
        if not any(isinstance(f, RedactingFilter) for f in handler.filters):
            handler.addFilter(RedactingFilter())
