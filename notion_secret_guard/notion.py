"""Redact Notion API payloads before they are sent.

Works with the official ``notion-client`` package (sync or async) without
importing it, so this module has no hard dependency.

    from notion_client import Client
    from notion_secret_guard import guard_notion

    notion = guard_notion(Client(auth=os.environ["NOTION_TOKEN"]))
    notion.pages.create(parent=..., properties=..., children=...)  # redacted first
"""

from __future__ import annotations

import copy
import inspect
import logging
from typing import Any, Callable, Iterable, List, Optional, Tuple, Union

from .audit import AuditLog, describe_target
from .redactor import DEFAULT_PLACEHOLDER, Finding, redact

log = logging.getLogger("notion_secret_guard")

# String fields in a Notion payload that hold user text.
_TEXT_KEYS = {"content", "expression", "plain_text", "email", "phone_number"}
# Fields that must stay valid URLs: if one holds a secret, it is removed (set to None).
_URL_KEYS = {"url"}
# Write methods on notion-client endpoints (pages.create, blocks.children.append, ...)
# and the raw client.request(path, method, body=...).
_WRITE_METHODS = {"create", "update", "append", "request"}


class SecretFoundError(ValueError):
    """Raised in mode="block" when a payload holds a secret. Carries findings, never values."""

    def __init__(self, findings: List[Finding]):
        self.findings = findings
        kinds = sorted({f.kind for f in findings})
        super().__init__(f"Refused to send to Notion: {len(findings)} secret(s) found ({', '.join(kinds)})")


def redact_notion_payload(payload: Any, **redact_options) -> Tuple[Any, List[Finding]]:
    """Return a redacted deep copy of a Notion payload and the findings.

    Rich text (``title``, ``rich_text``, ``caption``, code blocks, comments),
    equations, emails and phone numbers are redacted. A ``url`` that holds a
    secret is set to ``None`` (Notion rejects a placeholder as a URL).
    Ids, types and other structure are left alone.
    """
    findings: List[Finding] = []
    cleaned = copy.deepcopy(payload)
    _walk(cleaned, "", findings, redact_options)
    return cleaned, findings


def _walk(node: Any, path: str, findings: List[Finding], opts: dict) -> None:
    if isinstance(node, dict):
        for key in list(node.keys()):
            value = node[key]
            child_path = f"{path}.{key}" if path else str(key)
            if isinstance(value, str):
                if key in _TEXT_KEYS:
                    result = redact(value, **opts)
                    if result.findings:
                        node[key] = result.text
                        findings.extend(Finding(f.kind, f.start, f.end, child_path) for f in result.findings)
                elif key in _URL_KEYS:
                    url_opts = {k: v for k, v in opts.items() if k != "placeholder"}
                    result = redact(value, **url_opts)
                    if result.findings:
                        node[key] = None
                        findings.extend(Finding(f.kind, f.start, f.end, child_path) for f in result.findings)
            else:
                _walk(value, child_path, findings, opts)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _walk(item, f"{path}[{i}]", findings, opts)


def _default_report(findings: List[Finding]) -> None:
    for f in findings:
        log.warning("Redacted %s before sending to Notion (at %s)", f.kind, f.path or "text")


class _Guarded:
    """Proxy over a notion-client object. Write methods get their payload redacted."""

    def __init__(self, target: Any, guard: "_GuardConfig", name: str = ""):
        object.__setattr__(self, "_target", target)
        object.__setattr__(self, "_guard", guard)
        object.__setattr__(self, "_name", name)

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._target, name)
        full = f"{self._name}.{name}" if self._name else name
        if callable(attr) and name in _WRITE_METHODS:
            return self._guard.wrap(attr, full)
        if name.startswith("_") or isinstance(attr, (str, bytes, int, float, bool, type(None))) or callable(attr):
            return attr
        return _Guarded(attr, self._guard, full)  # an endpoint group: pages, blocks, blocks.children, ...

    def __repr__(self) -> str:
        return f"Guarded({self._target!r})"


def _as_audit_log(audit_log: Union[None, str, "AuditLog"]) -> Optional[AuditLog]:
    if audit_log is None or isinstance(audit_log, AuditLog):
        return audit_log
    return AuditLog(audit_log)


class _GuardConfig:
    def __init__(self, mode: str, on_findings: Optional[Callable[[List[Finding]], None]], redact_options: dict,
                 bot_name: str = "bot", audit_log: Optional[AuditLog] = None):
        if mode not in ("redact", "block"):
            raise ValueError('mode must be "redact" or "block"')
        self.mode = mode
        self.on_findings = on_findings or _default_report
        self.redact_options = redact_options
        self.bot_name = bot_name
        self.audit_log = audit_log

    def clean(self, args: tuple, kwargs: dict) -> Tuple[tuple, dict, List[Finding]]:
        # Positional args to notion-client write methods are ids; only dicts hold content.
        new_args = []
        all_findings: List[Finding] = []
        for a in args:
            if isinstance(a, (dict, list)):
                a, f = redact_notion_payload(a, **self.redact_options)
                all_findings.extend(f)
            new_args.append(a)
        new_kwargs, f = redact_notion_payload(kwargs, **self.redact_options)
        all_findings.extend(f)
        return tuple(new_args), new_kwargs, all_findings

    def _audit(self, method: str, target, action: str, sent: bool, findings, error=None) -> None:
        if self.audit_log is None:
            return
        try:
            self.audit_log.record(bot=self.bot_name, method=method, target=target, action=action,
                                  sent=sent, findings=findings, error=error)
        except OSError:
            log.exception("Could not write the audit log")  # never stop the bot over logging

    def wrap(self, method: Callable, name: str) -> Callable:
        def guarded(*args, **kwargs):
            target = describe_target(args, kwargs)
            args, kwargs, findings = self.clean(args, kwargs)
            if findings and self.mode == "block":
                self._audit(name, target, "blocked", False, findings)
                raise SecretFoundError(findings)
            if findings:
                self.on_findings(findings)
            action = "redacted" if findings else "clean"
            try:
                result = method(*args, **kwargs)
            except Exception as exc:
                self._audit(name, target, action, False, findings, type(exc).__name__)
                raise
            if inspect.isawaitable(result):  # AsyncClient: log once the request finishes
                async def finish():
                    try:
                        value = await result
                    except Exception as exc:
                        self._audit(name, target, action, False, findings, type(exc).__name__)
                        raise
                    self._audit(name, target, action, True, findings)
                    return value
                return finish()
            self._audit(name, target, action, True, findings)
            return result

        guarded.__name__ = getattr(method, "__name__", "guarded")
        guarded.__doc__ = getattr(method, "__doc__", None)
        return guarded


def guard_notion(
    client: Any,
    *,
    bot_name: str = "bot",
    audit_log: Union[None, str, AuditLog] = None,
    mode: str = "redact",
    on_findings: Optional[Callable[[List[Finding]], None]] = None,
    placeholder: str = DEFAULT_PLACEHOLDER,
    redact_ips: bool = True,
    allow_ips: Iterable[str] = (),
    redact_private_ips: bool = True,
    redact_financial: bool = True,
) -> Any:
    """Wrap a ``notion_client.Client`` (or ``AsyncClient``) so every write is redacted.

    ``bot_name`` and ``audit_log`` (a file path or :class:`AuditLog`) record one
    JSON line per write: time, bot, call, target, clean/redacted/blocked and the
    kinds of secrets found, never their values.
    ``mode="redact"`` (default) hides secrets and sends the rest.
    ``mode="block"`` raises :class:`SecretFoundError` and sends nothing.
    ``on_findings`` is called with the findings (kind/path/position only);
    by default they are logged as warnings. Reads pass through unchanged.
    """
    config = _GuardConfig(
        mode,
        on_findings,
        dict(
            placeholder=placeholder,
            redact_ips=redact_ips,
            allow_ips=tuple(allow_ips),
            redact_private_ips=redact_private_ips,
            redact_financial=redact_financial,
        ),
        bot_name=bot_name,
        audit_log=_as_audit_log(audit_log),
    )
    return _Guarded(client, config)


def guard_text(
    text: str,
    *,
    bot_name: str = "bot",
    audit_log: Union[None, str, AuditLog] = None,
    target: Optional[str] = None,
    mode: str = "redact",
    **redact_options,
) -> str:
    """For bots that don't use notion-client: redact ``text`` and write one audit line.

    Call it right before saving. In ``mode="block"`` it raises
    :class:`SecretFoundError` instead of returning text that held a secret.
    """
    result = redact(text, **redact_options)
    log_file = _as_audit_log(audit_log)
    action = "blocked" if (result.findings and mode == "block") else ("redacted" if result.findings else "clean")
    if log_file is not None:
        log_file.record(bot=bot_name, method="text", target=target, action=action,
                        sent=action != "blocked", findings=result.findings)
    if action == "blocked":
        raise SecretFoundError(result.findings)
    return result.text


def text_block(text: str, block_type: str = "paragraph", **redact_options) -> dict:
    """Build a Notion block from plain text, already redacted. Splits at Notion's 2000-char limit."""
    clean = redact(text, **redact_options).text
    chunks = [clean[i:i + 2000] for i in range(0, len(clean), 2000)] or [""]
    return {
        "object": "block",
        "type": block_type,
        block_type: {"rich_text": [{"type": "text", "text": {"content": c}} for c in chunks]},
    }
