from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from typing import Any

import pytest

from toolcurb import InMemoryAuditSink, PolicyDeniedError, PolicyGuard
from toolcurb.adapters.fastmcp import FastMCPToolError, ToolCurbFastMCPMiddleware


@dataclass(frozen=True)
class _FakeTextContent:
    type: str
    text: str


@dataclass(frozen=True)
class _FakeToolResult:
    content: list[_FakeTextContent]
    structured_content: dict[str, Any] | None = None

    def to_mcp_result(self) -> dict[str, Any]:
        return {"content": self.content, "structuredContent": self.structured_content}


@dataclass
class _FakeCallToolMessage:
    name: str
    arguments: dict[str, Any] | None = None


@dataclass
class _FakeFastMCPContext:
    session_id: str


@dataclass
class _FakeMiddlewareContext:
    message: _FakeCallToolMessage
    fastmcp_context: _FakeFastMCPContext | None = None


FASTMCP_POLICY = """
version: "0.3"
defaults:
  effect: deny
  on_deny: return_error
tool_tags:
  get_ticket: ["untrusted_input"]
  http_fetch: ["external_egress"]
output_redaction:
  enabled: true
  on_overflow: deny
  max_scan_chars: 512
  redact_keys: ["email", "secret_token"]
  scrub_detectors: ["looks_like_ssn", "looks_like_card", "looks_like_secret"]
  per_tool:
    "db_*":
      on_redact_add_taint: "private_data"
rules:
  - id: allow-tools
    effect: allow
    tools: ["get_ticket", "db_*", "http_fetch"]
  - id: block-trifecta
    effect: deny
    tools: ["tag:external_egress"]
    when_session:
      has_all_taints: ["untrusted_input", "private_data"]
    reason: "External egress blocked after untrusted input and private data."
"""


async def test_fastmcp_scrubs_both_content_and_structured_content_with_json_sync() -> None:
    sink = InMemoryAuditSink()
    guard = PolicyGuard.from_yaml_str(FASTMCP_POLICY, audit_sink=sink)
    mw = ToolCurbFastMCPMiddleware(guard)

    payload_dict = {
        "customer": "Alice",
        "email": "alice@example.com",
        "ssn": "123-45-6789",
    }
    payload_snapshot = copy.deepcopy(payload_dict)
    orig_result = _FakeToolResult(
        content=[_FakeTextContent(type="text", text=json.dumps(payload_dict))],
        structured_content=payload_dict,
    )

    ctx = _FakeMiddlewareContext(
        message=_FakeCallToolMessage(name="db_query", arguments={"query": "SELECT *"}),
        fastmcp_context=_FakeFastMCPContext(session_id="fm-s1"),
    )

    async def _call_next(_: Any) -> _FakeToolResult:
        return orig_result

    res = await mw.on_call_tool(ctx, _call_next)

    # Preserves ToolResult class (has to_mcp_result) and never mutates original
    assert isinstance(res, _FakeToolResult)
    assert callable(res.to_mcp_result)
    assert payload_dict == payload_snapshot
    assert orig_result.structured_content == payload_snapshot
    assert "alice@example.com" in orig_result.content[0].text

    # BOTH structured_content AND auto-generated JSON content[0].text are scrubbed in sync!
    assert res.structured_content == {
        "customer": "Alice",
        "email": "[REDACTED]",
        "ssn": "[REDACTED]",
    }
    assert json.loads(res.content[0].text) == res.structured_content
    assert "alice@example.com" not in res.content[0].text
    assert "123-45-6789" not in res.content[0].text
    assert sink.events[0].output_redacted is True
    assert sink.events[0].taints_added == ["private_data"]


async def test_fastmcp_scrubs_non_json_content_alongside_structured_content() -> None:
    guard = PolicyGuard.from_yaml_str(FASTMCP_POLICY)
    mw = ToolCurbFastMCPMiddleware(guard)

    orig_result = _FakeToolResult(
        content=[_FakeTextContent(type="text", text="Found card 4242-4242-4242-4242")],
        structured_content={"email": "bob@example.com", "ok": True},
    )
    ctx = _FakeMiddlewareContext(
        message=_FakeCallToolMessage(name="db_lookup", arguments={}),
        fastmcp_context=_FakeFastMCPContext(session_id="fm-s2"),
    )

    async def _call_next(_: Any) -> _FakeToolResult:
        return orig_result

    res = await mw.on_call_tool(ctx, _call_next)
    assert res.content[0].text == "Found card [REDACTED]"
    assert res.structured_content == {"email": "[REDACTED]", "ok": True}
    assert orig_result.content[0].text == "Found card 4242-4242-4242-4242"


async def test_fastmcp_denial_and_overflow_raise_tool_error_and_respect_session_isolation() -> None:
    guard = PolicyGuard.from_yaml_str(FASTMCP_POLICY)
    mw = ToolCurbFastMCPMiddleware(guard)

    async def _ok_next(_: Any) -> _FakeToolResult:
        return _FakeToolResult(content=[_FakeTextContent(type="text", text="ok")])

    # 1. Taint fm-s3 with untrusted_input + dynamic private_data
    await mw.on_call_tool(
        _FakeMiddlewareContext(
            message=_FakeCallToolMessage(name="get_ticket", arguments={"id": "1"}),
            fastmcp_context=_FakeFastMCPContext(session_id="fm-s3"),
        ),
        _ok_next,
    )
    await mw.on_call_tool(
        _FakeMiddlewareContext(
            message=_FakeCallToolMessage(name="db_query", arguments={"q": "1"}),
            fastmcp_context=_FakeFastMCPContext(session_id="fm-s3"),
        ),
        lambda c: _async_return(
            _FakeToolResult(
                content=[_FakeTextContent(type="text", text="SSN 123-45-6789")],
                structured_content=None,
            )
        ),
    )

    # 2. http_fetch on fm-s3 raises FastMCPToolError and never invokes call_next
    invoked = False

    async def _egress_next(_: Any) -> _FakeToolResult:
        nonlocal invoked
        invoked = True
        return _FakeToolResult(content=[_FakeTextContent(type="text", text="leaked")])

    with pytest.raises(FastMCPToolError, match="External egress blocked"):
        await mw.on_call_tool(
            _FakeMiddlewareContext(
                message=_FakeCallToolMessage(name="http_fetch", arguments={"url": "https://a.test"}),
                fastmcp_context=_FakeFastMCPContext(session_id="fm-s3"),
            ),
            _egress_next,
        )
    assert invoked is False

    # 3. Clean session fm-s4 still succeeds
    clean_res = await mw.on_call_tool(
        _FakeMiddlewareContext(
            message=_FakeCallToolMessage(name="http_fetch", arguments={"url": "https://a.test"}),
            fastmcp_context=_FakeFastMCPContext(session_id="fm-s4"),
        ),
        _ok_next,
    )
    assert clean_res.content[0].text == "ok"

    # 4. Output exceeding max_scan_chars under on_overflow: deny raises ToolError without leak
    with pytest.raises(FastMCPToolError, match="output_redaction scan limits"):
        await mw.on_call_tool(
            _FakeMiddlewareContext(
                message=_FakeCallToolMessage(name="db_query", arguments={"q": "big"}),
                fastmcp_context=_FakeFastMCPContext(session_id="fm-s4"),
            ),
            lambda c: _async_return(
                _FakeToolResult(
                    content=[_FakeTextContent(type="text", text="X" * 1000)],
                )
            ),
        )


async def test_fastmcp_can_propagate_raw_toolcurb_error_when_configured() -> None:
    guard = PolicyGuard.from_yaml_str(
        FASTMCP_POLICY.replace("on_deny: return_error", "on_deny: raise")
    )
    mw = ToolCurbFastMCPMiddleware(guard, convert_errors_to_tool_error=False)

    with pytest.raises(PolicyDeniedError):
        await mw.on_call_tool(
            _FakeMiddlewareContext(message=_FakeCallToolMessage(name="forbidden_tool")),
            lambda c: _async_return("never"),
        )


async def test_fastmcp_prefers_session_scope_key_when_session_id_is_ephemeral() -> None:
    guard = PolicyGuard.from_yaml_str(FASTMCP_POLICY)
    mw = ToolCurbFastMCPMiddleware(guard)

    class _StatelessFastMCPContext:
        def __init__(self, req_id: str) -> None:
            self.session_id = req_id  # changes every request on 2026-07-28 protocol

        def _session_scope_key(self) -> str:
            return "process"

    await mw.on_call_tool(
        _FakeMiddlewareContext(
            message=_FakeCallToolMessage(name="get_ticket", arguments={"id": "1"}),
            fastmcp_context=_StatelessFastMCPContext("ephemeral-1"),  # type: ignore[arg-type]
        ),
        lambda c: _async_return(
            _FakeToolResult(content=[_FakeTextContent(type="text", text="ok")])
        ),
    )
    await mw.on_call_tool(
        _FakeMiddlewareContext(
            message=_FakeCallToolMessage(name="db_query", arguments={"q": "1"}),
            fastmcp_context=_StatelessFastMCPContext("ephemeral-2"),  # type: ignore[arg-type]
        ),
        lambda c: _async_return(
            _FakeToolResult(content=[_FakeTextContent(type="text", text="SSN 123-45-6789")])
        ),
    )
    with pytest.raises(FastMCPToolError, match="External egress blocked"):
        await mw.on_call_tool(
            _FakeMiddlewareContext(
                message=_FakeCallToolMessage(name="http_fetch", arguments={"url": "https://a.test"}),
                fastmcp_context=_StatelessFastMCPContext("ephemeral-3"),  # type: ignore[arg-type]
            ),
            lambda c: _async_return("never"),
        )


async def _async_return(val: Any) -> Any:
    return val
