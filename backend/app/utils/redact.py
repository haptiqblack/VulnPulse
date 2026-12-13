"""Log and error-detail secret redaction utilities."""

from __future__ import annotations

import logging
import re

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Telegram bot token in URL path
    (re.compile(r"(https?://api\.telegram\.org/bot)[^/\s\"']+", re.IGNORECASE), r"\1***"),
    # Slack webhook path
    (re.compile(r"(https?://hooks\.slack\.com/services/)[^\s\"']+", re.IGNORECASE), r"\1***"),
    # Discord webhook path
    (re.compile(r"(https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/)[^\s\"']+", re.IGNORECASE), r"\1***"),
    # Microsoft Teams / Logic Apps workflows & legacy office webhooks
    (re.compile(r"(https?://[^/\s\"']+\.logic\.azure\.com[^\s\"']*[?&]sig=)[^&\s\"']+", re.IGNORECASE), r"\1***"),
    (re.compile(r"(https?://[^/\s\"']+\.webhook\.office\.com/webhookb2/)[^\s\"']+", re.IGNORECASE), r"\1***"),
    # Authorization headers
    (re.compile(r"(Authorization:\s*(?:Basic|Bearer)\s+)[^\s,;\"']+", re.IGNORECASE), r"\1***"),
    # Sensitive query parameter values
    (re.compile(r"([?&](?:password|token|apikey|api_key|secret|sig|private_key|client_secret|access_token)=)[^&\s\"']+", re.IGNORECASE), r"\1***"),
    # JSON / form / header key-value secrets
    (re.compile(r"([\"']?(?:client_secret|access_token|refresh_token|private_key|apiKey|clientId)[\"']?\s*[:=]\s*[\"']?)[^\"'\s,&}]+", re.IGNORECASE), r"\1***"),
]


def redact_secrets(text: str | None) -> str:
    if not text:
        return ""
    out = str(text)
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out


class RedactingFilter(logging.Filter):
    """Sanitize any sensitive URLs or tokens before log records are emitted."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            redacted = redact_secrets(rendered)
            if redacted != rendered:
                record.msg = redacted
                record.args = ()
            if record.exc_text:
                record.exc_text = redact_secrets(record.exc_text)
        except Exception:
            pass
        return True
