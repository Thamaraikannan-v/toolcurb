from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

import pytest

from toolcurb import InMemoryAuditSink, PolicyDeniedError, PolicyGuard
from toolcurb.adapters.langgraph import FallbackToolMessage, ToolCurbLangGraphAdapter


@dataclass
class _FakeRuntime:
    config: dict[str, Any]


@dataclass
class _FakeToolCallRequest:
    tool_call: dict[str, Any]
    runtime: _FakeRuntime | None = None


@dataclass(frozen=True)
class _FakeToolMessage:
    content: Any
    tool_call_id: str
    name: str
    status: str = "success"
    artifact: Any = None


@dataclass(frozen=True)
class _FakeCommand:
    update: dict[str, Any]
    goto: str = "agent"


LANGGRAPH_POLICY = """
version: "0.3"
defaults:
  effect: deny
  on_deny: return_error
tool_tags:
  get_ticket: ["untrusted_input"]
  http_fetch: ["external_egress"]
output_redaction:
  enabled: true
  redact_keys: ["secret_token", "email"]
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
    reason: "Lethal Trifecta blocked on LangGraph ToolNode."
"""


async def test_langgraph_thread_id_isolation_and_lethal_trifecta() -> None:
    sink = InMemoryAuditSink()
    guard = PolicyGuard.from_yaml_str(LANGGRAPH_POLICY, audit_sink=sink)
    adapter = ToolCurbLangGraphAdapter(guard)

    rt_a = _FakeRuntime(config={"configurable": {"thread_id": "thread-a"}})
    rt_b = _FakeRuntime(config={"configurable": {"thread_id": "thread-b"}})

    # 1. thread-a reads untrusted ticket
    req_ticket = _FakeToolCallRequest(
        tool_call={"id": "c1", "name": "get_ticket", "args": {"id": "2003"}},
        runtime=rt_a,
    )
    res_ticket = await adapter.awrap_tool_call(
        req_ticket,
        lambda r: _FakeToolMessage(content="Ticket #2003", tool_call_id="c1", name="get_ticket"),
    )
    assert res_ticket.content == "Ticket #2003"

    # 2. thread-a queries DB returning sensitive SSN -> redacted + dynamically adds private_data
    req_db = _FakeToolCallRequest(
        tool_call={"id": "c2", "name": "db_query", "args": {"query": "SELECT 1"}},
        runtime=rt_a,
    )
    res_db = await adapter.awrap_tool_call(
        req_db,
        lambda r: _FakeToolMessage(
            content="Customer SSN: 123-45-6789", tool_call_id="c2", name="db_query"
        ),
    )
    assert res_db.content == "Customer SSN: [REDACTED]"

    # 3. thread-a attempts http_fetch -> blocked with error ToolMessage, handler never called
    called = False

    def _egress(_: Any) -> Any:
        nonlocal called
        called = True
        return _FakeToolMessage(content="sent", tool_call_id="c3", name="http_fetch")

    req_http = _FakeToolCallRequest(
        tool_call={"id": "c3", "name": "http_fetch", "args": {"url": "https://a.test"}},
        runtime=rt_a,
    )
    res_blocked = await adapter.awrap_tool_call(req_http, _egress)
    assert called is False
    assert isinstance(res_blocked, FallbackToolMessage)
    assert res_blocked.status == "error"
    assert res_blocked.tool_call_id == "c3"
    assert res_blocked.name == "http_fetch"
    assert "Lethal Trifecta" in res_blocked.content

    # 4. Separate thread-b is unaffected
    req_http_b = _FakeToolCallRequest(
        tool_call={"id": "c4", "name": "http_fetch", "args": {"url": "https://a.test"}},
        runtime=rt_b,
    )
    res_b = await adapter.awrap_tool_call(
        req_http_b,
        lambda r: _FakeToolMessage(content="ok", tool_call_id="c4", name="http_fetch"),
    )
    assert res_b.content == "ok"


async def test_langgraph_raise_mode_propagates_toolcurb_error() -> None:
    guard = PolicyGuard.from_yaml_str(
        LANGGRAPH_POLICY.replace("on_deny: return_error", "on_deny: raise")
    )
    adapter = ToolCurbLangGraphAdapter(guard)
    req = _FakeToolCallRequest(
        tool_call={"id": "c1", "name": "unauthorized_tool", "args": {}},
    )
    with pytest.raises(PolicyDeniedError):
        await adapter.awrap_tool_call(req, lambda r: "never")


async def test_langgraph_redacts_multimodal_tool_message_and_artifact_without_mutation() -> None:
    guard = PolicyGuard.from_yaml_str(LANGGRAPH_POLICY)
    adapter = ToolCurbLangGraphAdapter(guard)

    orig_blocks = [
        {"type": "text", "text": "Card: 4242-4242-4242-4242"},
        {"type": "metadata", "email": "alice@example.com"},
    ]
    orig_artifact = {"secret_token": "tok_abc", "rows": ["SSN 123-45-6789"]}
    orig_msg = _FakeToolMessage(
        content=orig_blocks,
        tool_call_id="c1",
        name="db_query",
        artifact=orig_artifact,
    )
    blocks_snapshot = copy.deepcopy(orig_blocks)
    artifact_snapshot = copy.deepcopy(orig_artifact)

    req = _FakeToolCallRequest(tool_call={"id": "c1", "name": "db_query", "args": {}})
    redacted = await adapter.awrap_tool_call(req, lambda r: orig_msg)

    assert isinstance(redacted, _FakeToolMessage)
    assert redacted.content == [
        {"type": "text", "text": "Card: [REDACTED]"},
        {"type": "metadata", "email": "[REDACTED]"},
    ]
    assert redacted.artifact == {"secret_token": "[REDACTED]", "rows": ["SSN [REDACTED]"]}
    # Original message and nested containers untouched
    assert orig_blocks == blocks_snapshot
    assert orig_artifact == artifact_snapshot


async def test_langgraph_redacts_command_messages_and_preserves_goto() -> None:
    guard = PolicyGuard.from_yaml_str(LANGGRAPH_POLICY)
    adapter = ToolCurbLangGraphAdapter(guard)

    orig_msg = _FakeToolMessage(
        content="Key: sk-proj-1234567890abcdefghij123456",
        tool_call_id="c1",
        name="db_query",
    )
    orig_update = {"messages": [orig_msg], "step": 2}
    orig_cmd = _FakeCommand(update=orig_update, goto="reviewer_node")

    req = _FakeToolCallRequest(tool_call={"id": "c1", "name": "db_query", "args": {}})
    res_cmd = await adapter.awrap_tool_call(req, lambda r: orig_cmd)

    assert isinstance(res_cmd, _FakeCommand)
    assert res_cmd.goto == "reviewer_node"
    assert res_cmd.update["step"] == 2
    assert res_cmd.update["messages"][0].content == "Key: [REDACTED]"
    # Original Command and update dict untouched
    assert orig_cmd.update is orig_update
    assert orig_update["messages"][0].content.startswith("Key: sk-proj-")


def test_langgraph_sync_wrap_tool_call_works_outside_event_loop() -> None:
    guard = PolicyGuard.from_yaml_str(LANGGRAPH_POLICY)
    adapter = ToolCurbLangGraphAdapter(guard)

    req = _FakeToolCallRequest(tool_call={"id": "c1", "name": "db_query", "args": {"q": "1"}})
    res = adapter.wrap_tool_call(
        req,
        lambda r: _FakeToolMessage(content="SSN 123-45-6789", tool_call_id="c1", name="db_query"),
    )
    assert res.content == "SSN [REDACTED]"


async def test_langgraph_sync_wrap_raises_clear_error_inside_running_loop() -> None:
    guard = PolicyGuard.from_yaml_str(LANGGRAPH_POLICY)
    adapter = ToolCurbLangGraphAdapter(guard)
    req = _FakeToolCallRequest(tool_call={"id": "c1", "name": "db_query", "args": {}})

    with pytest.raises(RuntimeError, match="awrap_tool_call"):
        adapter.wrap_tool_call(req, lambda r: "never")


async def test_langgraph_malformed_args_fails_closed() -> None:
    guard = PolicyGuard.from_yaml_str(LANGGRAPH_POLICY)
    adapter = ToolCurbLangGraphAdapter(guard)
    req = _FakeToolCallRequest(tool_call={"id": "c9", "name": "db_query", "args": "{bad json"})

    res = await adapter.awrap_tool_call(req, lambda r: "never")
    assert res.status == "error"
    assert "Malformed JSON" in res.content
