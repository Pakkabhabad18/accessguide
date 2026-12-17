"""Tokens must never appear in log output (SECURITY.md, rule 3)."""

import logging

from accessguide.redact import MASK, RedactingFilter, redact

FINE = "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789"
CLASSIC = "ghp_" + "x" * 36


def test_redact_known_token_shapes():
    for token in (FINE, CLASSIC, "gho_" + "y" * 36, "ghs_" + "z" * 36):
        assert token not in redact(f"failed with {token} in url")
        assert MASK in redact(token)


def test_redact_authorization_header():
    out = redact("Authorization: Bearer abc.def.ghi")
    assert "abc.def.ghi" not in out


def test_plain_text_is_unchanged():
    assert redact("scanned 12 repos for alice") == "scanned 12 repos for alice"


def test_logging_filter_redacts_args(caplog):
    logger = logging.getLogger("accessguide.test")
    handler = logging.Handler()
    records = []
    handler.emit = records.append
    handler.addFilter(RedactingFilter())
    logger.addHandler(handler)
    logger.warning("token was %s", FINE)
    logger.removeHandler(handler)
    assert FINE not in records[0].getMessage()
