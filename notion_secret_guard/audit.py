"""Audit log: one JSON line per guarded write.

Each line records when, which bot, which Notion call and target, what was
done (clean / redacted / blocked), whether the call went through, and the
kinds of secrets found with where they were. Secret values are never written.

    {"ts": "2026-12-11T07:40:00+00:00", "bot": "tutor-bot", "method": "pages.create",
     "target": "database:1a2b...", "action": "redacted", "sent": true,
     "findings": [{"kind": "openai_key", "path": "children[0].paragraph.rich_text[0].text.content"}]}
"""

from __future__ import annotations

import json
import os
import threading
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Union

from .redactor import Finding

_ID_KEYS = ("page_id", "block_id", "database_id", "data_source_id", "comment_id")


def describe_target(args: tuple, kwargs: dict) -> Optional[str]:
    """Best-effort 'kind:id' of what a Notion call writes to (ids are not secrets)."""
    for key in _ID_KEYS:
        if isinstance(kwargs.get(key), str):
            return f"{key[:-3]}:{kwargs[key]}"
    if args and isinstance(args[0], str):
        return f"id:{args[0]}"
    parent = kwargs.get("parent")
    if isinstance(parent, dict):
        for key in _ID_KEYS:
            if isinstance(parent.get(key), str):
                return f"{key[:-3]}:{parent[key]}"
        if parent.get("workspace"):
            return "workspace"
    if isinstance(kwargs.get("path"), str):  # client.request(path=...)
        return f"path:{kwargs['path']}"
    return None


class AuditLog:
    """Appends audit entries as JSON Lines to a file. Thread-safe within one process."""

    def __init__(self, path: Union[str, "os.PathLike[str]"]):
        self.path = os.fspath(path)
        self._lock = threading.Lock()
        folder = os.path.dirname(self.path)
        if folder:
            os.makedirs(folder, exist_ok=True)

    def record(
        self,
        *,
        bot: str,
        method: str,
        target: Optional[str],
        action: str,
        sent: bool,
        findings: Iterable[Finding] = (),
        error: Optional[str] = None,
    ) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "bot": bot,
            "method": method,
            "target": target,
            "action": action,
            "sent": sent,
            # kind and location only, never the value
            "findings": [{"kind": f.kind, "path": f.path} if f.path else {"kind": f.kind} for f in findings],
        }
        if error:
            entry["error"] = error
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock, open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return entry


def read_log(path: Union[str, "os.PathLike[str]"]) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def summarize(entries: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Counts per bot, per action and per secret kind, e.g. for a weekly check."""
    entries = list(entries)
    return {
        "writes": len(entries),
        "by_bot": dict(Counter(e.get("bot") for e in entries)),
        "by_action": dict(Counter(e.get("action") for e in entries)),
        "by_kind": dict(Counter(f["kind"] for e in entries for f in e.get("findings", []))),
    }
