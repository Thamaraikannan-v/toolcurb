from __future__ import annotations

from typing import Any

import pytest

from toolcurb import (
    CircuitOpenError,
    InMemoryAuditSink,
    PolicyDeniedError,
    PolicyGuard,
    ToolContext,
)
from toolcurb.adapters.mcp import MCPToolGuard

MCP_POLICY_YAML = """
version: "0.1"
defaults:
  effect: deny
  on_deny: raise
circuit_breakers:
  max_calls_per_run: 10
  max_cost_usd_per_run: 0.25
rules:
  - id: allow-mcp-refund
    effect: allow
    tools: ["mcp.billing_refund"]
    roles: ["support_agent"]
    when:
      args.amount_usd: { gt: 0, lte: 50 }
  - id: deny-mcp-sql-drop
    effect: deny
    tools: ["mcp.db_query"]
    when:
      args.query:
        matches: "(?i)\\\\b(DROP|TRUNCATE)\\\\b"
    reason: Destructive MCP SQL query blocked.
"""


class FakeMCPSession:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append((name, arguments))
        return {"content": [{"type": "text", "text": f"ok:{name}"}], "isError": False}


async def test_mcp_wrap_session_allows_and_blocks_calls() -> None:
    sink = InMemoryAuditSink()
    guard = PolicyGuard.from_yaml_str(MCP_POLICY_YAML, audit_sink=sink)
    adapter = MCPToolGuard(guard, tool_prefix="mcp.", cost_by_tool={"mcp.billing_refund": 0.10})

    session = FakeMCPSession()
    ctx = ToolContext(session_id="mcp-s1", actor_role="support_agent", tenant_id="acme")
    guarded = adapter.wrap_session(session, ctx)

    ok = await guarded.call_tool("billing_refund", {"amount_usd": 25})
    assert ok["isError"] is False
    assert session.calls == [("billing_refund", {"amount_usd": 25})]

    # Over-limit refund is denied before reaching the MCP session (cumulative cost: $0.20)
    with pytest.raises(PolicyDeniedError):
        await guarded.call_tool("billing_refund", {"amount_usd": 500})
    assert len(session.calls) == 1

    # Third $0.10 call pushes session cost to $0.30 and trips the $0.25 cost breaker
    with pytest.raises(CircuitOpenError) as exc_info:
        await guarded.call_tool("billing_refund", {"amount_usd": 10})
    assert exc_info.value.decision.breaker_tripped == "max_cost"
    assert len(session.calls) == 1
    assert len(sink.events) == 3


async def test_mcp_error_format_returns_call_tool_result_on_block() -> None:
    yaml_return_err = MCP_POLICY_YAML.replace("on_deny: raise", "on_deny: return_error")
    guard = PolicyGuard.from_yaml_str(yaml_return_err)
    adapter = MCPToolGuard(guard, tool_prefix="mcp.", mcp_error_format=True)

    invoked = False

    @adapter.wrap_tool("db_query")
    async def db_query(query: str) -> dict[str, Any]:
        nonlocal invoked
        invoked = True
        return {"blocked": True, "query": query}

    ctx = ToolContext(session_id="mcp-s2", actor_role="support_agent")
    res = await db_query(query="DROP TABLE invoices;", ctx=ctx)

    assert invoked is False
    assert res["isError"] is True
    assert res["content"] == [{"type": "text", "text": "Destructive MCP SQL query blocked."}]
    assert res["structuredContent"]["rule_id"] == "deny-mcp-sql-drop"


async def test_mcp_error_format_does_not_rewrite_legitimate_tool_return() -> None:
    yaml_return_err = MCP_POLICY_YAML.replace("on_deny: raise", "on_deny: return_error")
    guard = PolicyGuard.from_yaml_str(yaml_return_err)
    adapter = MCPToolGuard(guard, tool_prefix="mcp.", mcp_error_format=True)

    @adapter.wrap_tool("billing_refund")
    def billing_refund(amount_usd: float) -> dict[str, Any]:
        return {"blocked": True, "note": f"fraud-hold:{amount_usd}"}

    ctx = ToolContext(session_id="mcp-s3", actor_role="support_agent")
    res = await billing_refund(amount_usd=20, ctx=ctx)

    # Handler actually ran, so its own dict is preserved verbatim
    assert res == {"blocked": True, "note": "fraud-hold:20"}
