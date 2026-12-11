"""Tests for the Notion payload redaction and the client wrapper (no network)."""

import pytest

from notion_secret_guard import SecretFoundError, guard_notion, redact_notion_payload, text_block

R = "[REDACTED]"
KEY = "sk-" + "a8F3kQ9zL2xW7pV4mN6bT1cY5rH0dJ"


def rt(text):
    return [{"type": "text", "text": {"content": text}}]


def page_payload(body_text, title="Bot memory"):
    return {
        "parent": {"database_id": "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d"},
        "properties": {
            "Name": {"title": rt(title)},
            "Notes": {"rich_text": rt(body_text)},
            "Link": {"url": "https://example.com/docs"},
        },
        "children": [
            {"object": "block", "type": "paragraph", "paragraph": {"rich_text": rt(body_text)}},
            {"object": "block", "type": "code", "code": {"language": "bash", "rich_text": rt(f"export OPENAI_API_KEY={KEY}")}},
        ],
    }


def test_payload_redacted_and_original_untouched():
    payload = page_payload(f"server is 203.0.113.42, key {KEY}")
    clean, findings = redact_notion_payload(payload)

    assert clean["properties"]["Notes"]["rich_text"][0]["text"]["content"] == f"server is {R}, key {R}"
    assert clean["children"][1]["code"]["rich_text"][0]["text"]["content"] == f"export OPENAI_API_KEY={R}"
    # structure and ids untouched
    assert clean["parent"] == payload["parent"]
    assert clean["properties"]["Name"]["title"][0]["text"]["content"] == "Bot memory"
    assert clean["properties"]["Link"]["url"] == "https://example.com/docs"
    # original payload not modified
    assert KEY in payload["children"][1]["code"]["rich_text"][0]["text"]["content"]
    paths = {f.path for f in findings}
    assert "children[1].code.rich_text[0].text.content" in paths
    assert len(findings) == 5


def test_url_with_secret_is_removed():
    payload = {"properties": {"Link": {"url": f"https://api.example.com/v1?key={KEY}"}},
               "children": [{"paragraph": {"rich_text": [{"type": "text", "text": {
                   "content": "docs", "link": {"url": "http://203.0.113.42/admin"}}}]}}]}
    clean, findings = redact_notion_payload(payload)
    assert clean["properties"]["Link"]["url"] is None
    assert clean["children"][0]["paragraph"]["rich_text"][0]["text"]["link"]["url"] is None
    assert clean["children"][0]["paragraph"]["rich_text"][0]["text"]["content"] == "docs"
    assert len(findings) == 2


def test_clean_payload_unchanged():
    payload = page_payload("สรุปบทเรียนวันนี้: Normalization และ ER diagram")
    payload["children"].pop()  # drop the code block that holds a key
    clean, findings = redact_notion_payload(payload)
    assert clean == payload and findings == []


# --- wrapper with a fake client ---------------------------------------------

class _Recorder:
    def __init__(self, log):
        self.log = log

    def _rec(self, name):
        def fn(*args, **kwargs):
            self.log.append((name, args, kwargs))
            return {"ok": True}
        return fn


class FakePages(_Recorder):
    def create(self, **kw):
        return self._rec("pages.create")(**kw)

    def update(self, page_id, **kw):
        return self._rec("pages.update")(page_id, **kw)

    def retrieve(self, page_id):
        return self._rec("pages.retrieve")(page_id)


class FakeChildren(_Recorder):
    def append(self, block_id, **kw):
        return self._rec("blocks.children.append")(block_id, **kw)


class FakeBlocks(_Recorder):
    def __init__(self, log):
        super().__init__(log)
        self.children = FakeChildren(log)


class FakeClient:
    def __init__(self):
        self.log = []
        self.pages = FakePages(self.log)
        self.blocks = FakeBlocks(self.log)


def test_guarded_create_and_append():
    raw = FakeClient()
    reported = []
    notion = guard_notion(raw, on_findings=reported.extend)

    notion.pages.create(**page_payload(f"ip 203.0.113.42 key {KEY}"))
    notion.blocks.children.append("block-id-123", children=[text_block("password: hunter22")])

    name, args, kwargs = raw.log[0]
    assert name == "pages.create"
    assert kwargs["properties"]["Notes"]["rich_text"][0]["text"]["content"] == f"ip {R} key {R}"
    name, args, kwargs = raw.log[1]
    assert args == ("block-id-123",)  # ids untouched
    assert kwargs["children"][0]["paragraph"]["rich_text"][0]["text"]["content"] == f"password: {R}"
    assert reported and all(KEY not in repr(f) for f in reported)


def test_guarded_reads_pass_through():
    raw = FakeClient()
    notion = guard_notion(raw)
    assert notion.pages.retrieve("abc") == {"ok": True}
    assert raw.log[0] == ("pages.retrieve", ("abc",), {})


def test_block_mode_raises_and_sends_nothing():
    raw = FakeClient()
    notion = guard_notion(raw, mode="block")
    with pytest.raises(SecretFoundError) as exc:
        notion.pages.update("page-1", properties={"Notes": {"rich_text": rt(f"key {KEY}")}})
    assert raw.log == []
    assert KEY not in str(exc.value)
    assert exc.value.findings[0].kind == "openai_key"


def test_text_block_redacts_and_splits():
    block = text_block("x" * 2500 + " 203.0.113.42", block_type="bulleted_list_item")
    parts = block["bulleted_list_item"]["rich_text"]
    assert len(parts) == 2 and len(parts[0]["text"]["content"]) == 2000
    assert parts[-1]["text"]["content"].endswith(R)


def test_with_real_notion_client():
    notion_client = pytest.importorskip("notion_client")
    raw = notion_client.Client(auth="test-token-not-real")
    sent = []
    raw.request = lambda path, method, query=None, body=None, **kw: sent.append(body) or {}
    notion = guard_notion(raw)
    notion.pages.create(**page_payload(f"key {KEY}"))
    notion.blocks.children.append(block_id="b1", children=[text_block("ssh root@203.0.113.42")])
    assert KEY not in repr(sent[0])
    assert sent[0]["properties"]["Notes"]["rich_text"][0]["text"]["content"] == f"key {R}"
    assert sent[1]["children"][0]["paragraph"]["rich_text"][0]["text"]["content"] == f"ssh root@{R}"
