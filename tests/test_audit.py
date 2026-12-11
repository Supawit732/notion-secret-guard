"""Audit log tests: one JSON line per write, never the secret value."""

import asyncio
import json

import pytest

from notion_secret_guard import AuditLog, SecretFoundError, guard_notion, guard_text, read_log, summarize

KEY = "sk-" + "a8F3kQ9zL2xW7pV4mN6bT1cY5rH0dJ"


def rt(text):
    return [{"type": "text", "text": {"content": text}}]


class Pages:
    def __init__(self, fail=False):
        self.fail = fail
        self.sent = []

    def create(self, **kw):
        if self.fail:
            raise ConnectionError("network down")
        self.sent.append(kw)
        return {"id": "new-page"}

    def update(self, page_id, **kw):
        self.sent.append((page_id, kw))
        return {"id": page_id}


class Client:
    def __init__(self, fail=False):
        self.pages = Pages(fail)


def test_log_lines_for_clean_redacted_and_blocked(tmp_path):
    path = tmp_path / "logs" / "audit.jsonl"
    notion = guard_notion(Client(), bot_name="tutor-bot", audit_log=str(path), on_findings=lambda f: None)

    notion.pages.create(parent={"database_id": "db1"}, properties={"Name": {"title": rt("สรุปบทที่ 3")}})
    notion.pages.update("page9", properties={"Notes": {"rich_text": rt(f"key {KEY} card 4111 1111 1111 1111")}})

    strict = guard_notion(Client(), bot_name="invest-bot", audit_log=str(path), mode="block")
    with pytest.raises(SecretFoundError):
        strict.pages.create(parent={"page_id": "p1"}, properties={"Notes": {"rich_text": rt("pwd = hunter22")}})

    raw = path.read_text(encoding="utf-8")
    assert KEY not in raw and "4111" not in raw and "hunter22" not in raw

    entries = read_log(path)
    assert [(e["bot"], e["method"], e["target"], e["action"], e["sent"]) for e in entries] == [
        ("tutor-bot", "pages.create", "database:db1", "clean", True),
        ("tutor-bot", "pages.update", "id:page9", "redacted", True),
        ("invest-bot", "pages.create", "page:p1", "blocked", False),
    ]
    assert {f["kind"] for f in entries[1]["findings"]} == {"openai_key", "card_number"}
    assert entries[1]["findings"][0]["path"] == "properties.Notes.rich_text[0].text.content"
    assert entries[0]["ts"].endswith("+00:00")

    s = summarize(entries)
    assert s["writes"] == 3
    assert s["by_action"] == {"clean": 1, "redacted": 1, "blocked": 1}
    assert s["by_bot"] == {"tutor-bot": 2, "invest-bot": 1}


def test_failed_call_logged_as_not_sent(tmp_path):
    path = tmp_path / "audit.jsonl"
    notion = guard_notion(Client(fail=True), bot_name="b", audit_log=AuditLog(path))
    with pytest.raises(ConnectionError):
        notion.pages.create(parent={"page_id": "p"}, properties={})
    (entry,) = read_log(path)
    assert entry["sent"] is False and entry["error"] == "ConnectionError"


def test_async_client_logged_after_await(tmp_path):
    path = tmp_path / "audit.jsonl"

    class AsyncPages:
        async def create(self, **kw):
            return {"ok": True}

    class AsyncClient:
        pages = AsyncPages()

    notion = guard_notion(AsyncClient(), bot_name="async-bot", audit_log=str(path))
    assert asyncio.run(notion.pages.create(parent={"page_id": "p"}, properties={})) == {"ok": True}
    (entry,) = read_log(path)
    assert entry["bot"] == "async-bot" and entry["sent"] is True


def test_guard_text_logs_and_blocks(tmp_path):
    path = tmp_path / "audit.jsonl"
    assert guard_text("ip 203.0.113.42", bot_name="coder", audit_log=str(path), target="notes") == "ip [REDACTED]"
    with pytest.raises(SecretFoundError):
        guard_text(f"key {KEY}", bot_name="coder", audit_log=str(path), mode="block")
    a, b = read_log(path)
    assert (a["action"], a["target"], a["findings"]) == ("redacted", "notes", [{"kind": "ip_address"}])
    assert (b["action"], b["sent"]) == ("blocked", False)
    assert KEY not in path.read_text(encoding="utf-8")


def test_thai_text_is_kept_readable_in_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    guard_text("ok", bot_name="บอทติว", audit_log=str(path))
    assert "บอทติว" in path.read_text(encoding="utf-8")
    json.loads(path.read_text(encoding="utf-8"))
