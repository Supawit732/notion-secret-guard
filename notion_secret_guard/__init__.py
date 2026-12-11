"""notion-secret-guard: hide passwords, API keys, private keys and IPs before text reaches Notion."""

from .notion import SecretFoundError, guard_notion, redact_notion_payload, text_block
from .redactor import (
    DEFAULT_PLACEHOLDER,
    Finding,
    RedactionResult,
    contains_secrets,
    find_secrets,
    redact,
    redact_text,
)

__all__ = [
    "DEFAULT_PLACEHOLDER",
    "Finding",
    "RedactionResult",
    "SecretFoundError",
    "contains_secrets",
    "find_secrets",
    "guard_notion",
    "redact",
    "redact_notion_payload",
    "redact_text",
    "text_block",
]

__version__ = "0.1.0"
