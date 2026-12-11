"""notion-secret-guard: hide passwords, API keys, private keys and IPs before text reaches Notion."""

from .audit import AuditLog, read_log, summarize
from .notion import SecretFoundError, guard_notion, guard_text, redact_notion_payload, text_block
from .redactor import (
    DEFAULT_PLACEHOLDER,
    Finding,
    RedactionResult,
    contains_secrets,
    find_secrets,
    luhn_valid,
    thai_id_valid,
    redact,
    redact_text,
)

__all__ = [
    "DEFAULT_PLACEHOLDER",
    "Finding",
    "RedactionResult",
    "SecretFoundError",
    "AuditLog",
    "contains_secrets",
    "find_secrets",
    "guard_notion",
    "guard_text",
    "luhn_valid",
    "read_log",
    "redact",
    "redact_notion_payload",
    "redact_text",
    "summarize",
    "thai_id_valid",
    "text_block",
]

__version__ = "0.2.0"
