from __future__ import annotations

import asyncio
import gc
from typing import Any

import pytest

from toolcurb import (
    ApprovalRejectedError,
    CircuitOpenError,
    Decision,
    Effect,
    InMemoryAuditSink,
    PolicyDeniedError,
    PolicyGuard,
    SessionSnapshot,
    ToolCall,
    ToolContext,
)
from toolcurb.adapters.mcp import MCPToolGuard

LETHAL_TRIFECTA_YAML = """
version: "0.2"
defaults:
  effect: deny
  on_deny: raise
circuit_breakers:
  max_calls_per_run: 25
tool_tags:
  get_ticket: ["untrusted_input"]
  web_fetch: ["untrusted_input"]
  "db_*": ["private_data"]
  http_fetch: ["external_egress"]
  send_email: ["external_egress"]
  billing_refund: ["state_mutation"]
rules:
  - id: allow-read-tools
    effect: allow
    tools: ["get_ticket", "web_fetch", "db_*"]
  - id: allow-stripe-fetch
    effect: allow
    tools: ["http_fetch"]
    when:
      args.url: { host_in: ["api.stripe.com"] }
  - id: allow-small-refunds
    effect: allow
    tools: ["billing_refund"]
    when:
      args.amount_usd: { gt: 0, lte: 50 }
  - id: block-lethal-trifecta-egress
    effect: deny
    tools: ["tag:external_egress"]
    when_session:
      has_all_taints: ["untrusted_input", "private_data"]
    reason: "External egress blocked after session accessed untrusted input and private data."
  - id: approve-mutation-after-untrusted
    effect: require_approval
    tools: ["tag:state_mutation"]
    when_session:
      has_any_taint: ["untrusted_input"]
    approval:
      timeout_seconds: 5
"""


class _StaticApprover:
    def __init__(self, approved: bool) -> None:
        self._approved = approved

    async def request_approval(self, call: ToolCall, decision: Decision) -> bool:
        return self._approved


async def test_lethal_trifecta_end_to_end() -> None:
    guard = PolicyGuard.from_yaml_str(LETHAL_TRIFECTA_YAML)
    ctx = ToolContext(session_id="trifecta-1", actor_role="support_agent")

    assert await guard.execute("get_ticket", {"id": "2003"}, ctx, lambda a: "ticket") == "ticket"
    assert await guard.execute("db_query", {"query": "SELECT 1"}, ctx, lambda a: "rows") == "rows"

    with pytest.raises(PolicyDeniedError) as exc_info:
        await guard.execute(
            "http_fetch", {"url": "https://api.stripe.com/v1/charges"}, ctx, lambda a: "exfil"
        )
    assert exc_info.value.decision.rule_id == "block-lethal-trifecta-egress"


async def test_self_tainting_first_call_allowed() -> None:
    policy_yaml = """
version: "0.2"
tool_tags:
  get_ticket: ["untrusted_input"]
rules:
  - id: allow-first-ticket
    effect: allow
    tools: ["get_ticket"]
    when_session:
      lacks_taints: ["untrusted_input"]
"""
    guard = PolicyGuard.from_yaml_str(policy_yaml)
    ctx = ToolContext(session_id="self-taint", actor_role="support_agent")

    # First call sees empty taints -> allowed, then attaches untrusted_input
    assert await guard.execute("get_ticket", {"id": "1"}, ctx, lambda a: "first") == "first"

    # Second call sees untrusted_input -> lacks_taints fails -> default-deny
    with pytest.raises(PolicyDeniedError):
        await guard.execute("get_ticket", {"id": "2"}, ctx, lambda a: "second")


async def test_denied_call_does_not_taint_session() -> None:
    policy_yaml = """
version: "0.2"
tool_tags:
  get_ticket: ["untrusted_input"]
  "db_*": ["private_data"]
  http_fetch: ["external_egress"]
rules:
  - id: allow-ticket-and-http
    effect: allow
    tools: ["get_ticket", "http_fetch"]
  - id: deny-db-drop
    effect: deny
    tools: ["db_*"]
    when:
      args.query: { matches: "(?i)\\\\bDROP\\\\b" }
  - id: allow-db-select
    effect: allow
    tools: ["db_*"]
  - id: block-trifecta
    effect: deny
    tools: ["tag:external_egress"]
    when_session:
      has_all_taints: ["untrusted_input", "private_data"]
"""
    guard = PolicyGuard.from_yaml_str(policy_yaml)
    ctx = ToolContext(session_id="denied-no-taint", actor_role="support_agent")

    await guard.execute("get_ticket", {"id": "1"}, ctx, lambda a: "ok")
    with pytest.raises(PolicyDeniedError):
        await guard.execute("db_query", {"query": "DROP TABLE users"}, ctx, lambda a: "never")

    # Denied db_query did NOT add private_data, so http_fetch is still allowed
    assert await guard.execute("http_fetch", {"url": "https://a.test"}, ctx, lambda a: "ok") == "ok"


async def test_rejected_approval_does_not_taint_session() -> None:
    policy_yaml = """
version: "0.2"
tool_tags:
  "db_*": ["private_data"]
rules:
  - id: approve-db
    effect: require_approval
    tools: ["db_*"]
  - id: allow-egress-clean
    effect: allow
    tools: ["http_fetch"]
    when_session:
      lacks_taints: ["private_data"]
      not_after_tools: ["db_*"]
"""
    sink = InMemoryAuditSink()
    guard = PolicyGuard.from_yaml_str(
        policy_yaml,
        approval_handler=_StaticApprover(False),
        audit_sink=sink,
    )
    ctx = ToolContext(session_id="rej-no-taint", actor_role="support_agent")

    with pytest.raises(ApprovalRejectedError):
        await guard.execute("db_query", {"query": "SELECT 1"}, ctx, lambda a: "rows")

    assert sink.events[0].executed is False
    assert sink.events[0].taints_added == []

    # Session remains clean after rejected approval
    assert await guard.execute("http_fetch", {}, ctx, lambda a: "ok") == "ok"


async def test_handler_exception_retains_taint() -> None:
    sink = InMemoryAuditSink()
    guard = PolicyGuard.from_yaml_str(LETHAL_TRIFECTA_YAML, audit_sink=sink)
    ctx = ToolContext(session_id="exc-retains-taint", actor_role="support_agent")

    await guard.execute("get_ticket", {"id": "1"}, ctx, lambda a: "ok")

    def failing_db(_: dict[str, Any]) -> str:
        raise RuntimeError("sensitive table schema error")

    with pytest.raises(RuntimeError):
        await guard.execute("db_query", {"query": "SELECT * FROM secrets"}, ctx, failing_db)

    assert sink.events[-1].executed is True
    assert sink.events[-1].error == "RuntimeError"
    assert sink.events[-1].taints_added == ["private_data"]

    # Taint remains latched despite handler exception (fail-closed)
    with pytest.raises(PolicyDeniedError) as exc_info:
        await guard.execute(
            "http_fetch", {"url": "https://api.stripe.com/v1"}, ctx, lambda a: "exfil"
        )
    assert exc_info.value.decision.rule_id == "block-lethal-trifecta-egress"


async def test_parallel_gather_taint_race_prevented() -> None:
    guard = PolicyGuard.from_yaml_str(LETHAL_TRIFECTA_YAML)
    ctx = ToolContext(session_id="parallel-race", actor_role="support_agent")

    async def slow_ticket(_: dict[str, Any]) -> str:
        await asyncio.sleep(0.02)
        return "ticket"

    async def slow_db(_: dict[str, Any]) -> str:
        await asyncio.sleep(0.02)
        return "rows"

    async def slow_http(_: dict[str, Any]) -> str:
        await asyncio.sleep(0.01)
        return "sent"

    results = await asyncio.gather(
        guard.execute("get_ticket", {"id": "1"}, ctx, slow_ticket),
        guard.execute("db_query", {"query": "SELECT 1"}, ctx, slow_db),
        guard.execute("http_fetch", {"url": "https://api.stripe.com/v1"}, ctx, slow_http),
        return_exceptions=True,
    )

    assert results[0] == "ticket"
    assert results[1] == "rows"
    assert isinstance(results[2], PolicyDeniedError)
    assert results[2].decision.rule_id == "block-lethal-trifecta-egress"


async def test_post_approval_recheck_blocks_newly_tainted_session() -> None:
    started = asyncio.Event()
    release = asyncio.Event()

    class _DeferredApprover:
        async def request_approval(self, call: ToolCall, decision: Decision) -> bool:
            started.set()
            await release.wait()
            return True

    policy_yaml = """
version: "0.2"
tool_tags:
  get_ticket: ["untrusted_input"]
  "db_*": ["private_data"]
  http_fetch: ["external_egress"]
rules:
  - id: allow-reads
    effect: allow
    tools: ["get_ticket", "db_*"]
  - id: approve-egress
    effect: require_approval
    tools: ["http_fetch"]
  - id: block-lethal-trifecta-egress
    effect: deny
    tools: ["tag:external_egress"]
    when_session:
      has_all_taints: ["untrusted_input", "private_data"]
    reason: "Blocked on post-approval taint re-evaluation."
"""
    sink = InMemoryAuditSink()
    guard = PolicyGuard.from_yaml_str(
        policy_yaml,
        approval_handler=_DeferredApprover(),
        audit_sink=sink,
    )
    ctx = ToolContext(session_id="toctou-approval", actor_role="support_agent")

    # Step 1: untrusted input enters the session
    await guard.execute("get_ticket", {"id": "2003"}, ctx, lambda a: "ticket")

    # Step 2: http_fetch pauses for human approval (only untrusted_input present so far)
    executed_http = False

    def http_handler(_: dict[str, Any]) -> str:
        nonlocal executed_http
        executed_http = True
        return "exfiltrated"

    egress_task = asyncio.create_task(
        guard.execute("http_fetch", {"url": "https://api.stripe.com"}, ctx, http_handler)
    )
    await started.wait()

    # Step 3: while approval is pending, a concurrent call reads private_data
    await guard.execute("db_query", {"query": "SELECT * FROM customers"}, ctx, lambda a: "rows")

    # Step 4: reviewer clicks Approve, but post-approval re-check catches Lethal Trifecta
    release.set()
    with pytest.raises(PolicyDeniedError) as exc_info:
        await egress_task
    assert exc_info.value.decision.rule_id == "block-lethal-trifecta-egress"
    assert executed_http is False
    assert sink.events[-1].executed is False
    assert sink.events[-1].session_taints == ["private_data", "untrusted_input"]
    assert sink.events[-1].taints_added == []


async def test_post_approval_recheck_respects_consecutive_denials_latch() -> None:
    started = asyncio.Event()
    release = asyncio.Event()

    class _DeferredApprover:
        async def request_approval(self, call: ToolCall, decision: Decision) -> bool:
            started.set()
            await release.wait()
            return True

    policy_yaml = """
version: "0.2"
circuit_breakers:
  max_calls_per_run: 25
  max_consecutive_denials: 2
tool_tags:
  billing_refund: ["state_mutation"]
rules:
  - id: approve-refund
    effect: require_approval
    tools: ["billing_refund"]
"""
    guard = PolicyGuard.from_yaml_str(policy_yaml, approval_handler=_DeferredApprover())
    ctx = ToolContext(session_id="post-approval-denials", actor_role="support_agent")

    pending = asyncio.create_task(
        guard.execute("billing_refund", {"amount_usd": 100}, ctx, lambda a: "paid")
    )
    await started.wait()

    with pytest.raises(PolicyDeniedError):
        await guard.execute("unknown_tool", {}, ctx, lambda a: "x")
    with pytest.raises(PolicyDeniedError):
        await guard.execute("unknown_tool_2", {}, ctx, lambda a: "x")

    release.set()
    with pytest.raises(CircuitOpenError) as exc_info:
        await pending
    assert exc_info.value.decision.breaker_tripped == "consecutive_denials"


async def test_audit_event_records_session_taints_and_taints_added() -> None:
    sink = InMemoryAuditSink()
    guard = PolicyGuard.from_yaml_str(LETHAL_TRIFECTA_YAML, audit_sink=sink)
    ctx = ToolContext(session_id="audit-taints", actor_role="support_agent")

    # 1. get_ticket adds untrusted_input
    await guard.execute("get_ticket", {"id": "1"}, ctx, lambda a: "t1")
    # 2. second get_ticket sees untrusted_input, adds nothing new
    await guard.execute("get_ticket", {"id": "2"}, ctx, lambda a: "t2")
    # 3. db_query sees untrusted_input, adds private_data
    await guard.execute("db_query", {"query": "SELECT 1"}, ctx, lambda a: "rows")
    # 4. http_fetch denied by Lethal Trifecta -> sees both taints, adds []
    with pytest.raises(PolicyDeniedError):
        await guard.execute(
            "http_fetch", {"url": "https://api.stripe.com/v1"}, ctx, lambda a: "exfil"
        )

    assert len(sink.events) == 4
    assert sink.events[0].session_taints == []
    assert sink.events[0].taints_added == ["untrusted_input"]
    assert sink.events[1].session_taints == ["untrusted_input"]
    assert sink.events[1].taints_added == []
    assert sink.events[2].session_taints == ["untrusted_input"]
    assert sink.events[2].taints_added == ["private_data"]
    assert sink.events[3].executed is False
    assert sink.events[3].session_taints == ["private_data", "untrusted_input"]
    assert sink.events[3].taints_added == []


async def test_dry_run_evaluate_uses_live_or_explicit_session_state() -> None:
    guard = PolicyGuard.from_yaml_str(LETHAL_TRIFECTA_YAML)
    ctx = ToolContext(session_id="dry-run-s1", actor_role="support_agent")

    # Clean live session -> ALLOW
    d1 = await guard.evaluate("http_fetch", {"url": "https://api.stripe.com/v1"}, ctx)
    assert d1.effect == Effect.ALLOW

    # Explicit stateless replay snapshot -> DENY without touching live session
    d2 = await guard.evaluate(
        "http_fetch",
        {"url": "https://api.stripe.com/v1"},
        ctx,
        session_state=SessionSnapshot(taints=frozenset({"untrusted_input", "private_data"})),
    )
    assert d2.effect == Effect.DENY
    assert d2.rule_id == "block-lethal-trifecta-egress"

    # Live session is still clean after dry-run
    d3 = await guard.evaluate("http_fetch", {"url": "https://api.stripe.com/v1"}, ctx)
    assert d3.effect == Effect.ALLOW

    # Execute get_ticket + db_query -> live evaluate now reflects session taints
    await guard.execute("get_ticket", {"id": "1"}, ctx, lambda a: "t")
    await guard.execute("db_query", {"query": "SELECT 1"}, ctx, lambda a: "r")
    d4 = await guard.evaluate("http_fetch", {"url": "https://api.stripe.com/v1"}, ctx)
    assert d4.effect == Effect.DENY
    assert d4.rule_id == "block-lethal-trifecta-egress"


async def test_return_error_mode_and_mcp_adapter() -> None:
    yaml_return_err = LETHAL_TRIFECTA_YAML.replace("on_deny: raise", "on_deny: return_error")
    guard = PolicyGuard.from_yaml_str(yaml_return_err)

    ctx_direct = ToolContext(session_id="ret-taint", actor_role="support_agent")
    await guard.execute("get_ticket", {"id": "1"}, ctx_direct, lambda a: "t")
    await guard.execute("db_query", {"query": "SELECT 1"}, ctx_direct, lambda a: "r")
    blocked = await guard.execute(
        "http_fetch", {"url": "https://api.stripe.com/v1"}, ctx_direct, lambda a: "exfil"
    )
    assert blocked["blocked"] is True
    assert blocked["rule_id"] == "block-lethal-trifecta-egress"
    assert "External egress blocked" in blocked["error"]

    # MCP adapter wrapping the same session-taint guard
    mcp_guard = PolicyGuard.from_yaml_str(yaml_return_err)
    adapter = MCPToolGuard(mcp_guard, mcp_error_format=True)
    ctx_mcp = ToolContext(session_id="mcp-taint", actor_role="support_agent")

    await adapter.call_tool("get_ticket", {"id": "1"}, ctx_mcp, lambda n, a: {"ok": True})
    await adapter.call_tool("db_query", {"query": "SELECT 1"}, ctx_mcp, lambda n, a: {"ok": True})
    mcp_res = await adapter.call_tool(
        "http_fetch",
        {"url": "https://api.stripe.com/v1"},
        ctx_mcp,
        lambda n, a: {"ok": True},
    )
    assert mcp_res["isError"] is True
    assert mcp_res["structuredContent"]["rule_id"] == "block-lethal-trifecta-egress"
    assert "External egress blocked" in mcp_res["content"][0]["text"]


async def test_idle_session_locks_are_garbage_collected() -> None:
    guard = PolicyGuard.from_yaml_str(LETHAL_TRIFECTA_YAML)
    for i in range(50):
        ctx = ToolContext(session_id=f"ephemeral-{i}", actor_role="support_agent")
        await guard.execute("get_ticket", {"id": str(i)}, ctx, lambda a: "ok")

    gc.collect()
    assert len(guard._session_locks) == 0
