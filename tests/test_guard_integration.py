from __future__ import annotations

import asyncio

import pytest

from toolcurb import (
    ApprovalRejectedError,
    Decision,
    InMemoryAuditSink,
    PolicyConfigError,
    PolicyDeniedError,
    PolicyGuard,
    ToolCall,
    ToolContext,
)

POLICY_YAML = """
version: "0.1"
defaults:
  effect: deny
  on_deny: raise
  redact_args: ["api_key", "token"]
rules:
  - id: allow-db
    effect: allow
    tools: ["db.*"]
    roles: ["analyst"]
  - id: deny-destructive-sql
    effect: deny
    tools: ["db.*"]
    when:
      args.query:
        matches: "(?i)\\\\b(DROP|TRUNCATE)\\\\b"
    reason: Destructive SQL is blocked.
  - id: allow-tenant-read
    effect: allow
    tools: ["crm.get_customer"]
    predicates: ["same_tenant"]
  - id: approve-refund
    effect: require_approval
    tools: ["billing.refund"]
    when:
      args.amount_usd: { gt: 50, lte: 500 }
    approval:
      timeout_seconds: 0.05
"""


class StaticApprover:
    def __init__(self, decision: bool, delay_s: float = 0.0) -> None:
        self._decision = decision
        self._delay_s = delay_s

    async def request_approval(self, call: ToolCall, decision: Decision) -> bool:
        if self._delay_s:
            await asyncio.sleep(self._delay_s)
        return self._decision


def same_tenant(call: ToolCall) -> bool:
    return call.args.get("tenant_id") == call.ctx.tenant_id


async def test_deny_overrides_allow_and_redacts_audit() -> None:
    sink = InMemoryAuditSink()
    guard = PolicyGuard.from_yaml_str(
        POLICY_YAML,
        predicates={"same_tenant": same_tenant},
        audit_sink=sink,
    )
    ctx = ToolContext(session_id="s1", actor_role="analyst", tenant_id="acme")

    with pytest.raises(PolicyDeniedError) as exc_info:
        await guard.execute(
            "db.query",
            {"query": "DROP TABLE users;", "stripe_api_key": "sk_live_secret"},
            ctx,
            lambda a: "should-not-run",
        )

    assert exc_info.value.decision.rule_id == "deny-destructive-sql"
    assert len(sink.events) == 1
    assert sink.events[0].executed is False
    assert sink.events[0].redacted_args["stripe_api_key"] == "[REDACTED]"


async def test_custom_predicate_enforces_tenant_isolation() -> None:
    guard = PolicyGuard.from_yaml_str(POLICY_YAML, predicates={"same_tenant": same_tenant})
    ctx = ToolContext(session_id="s2", actor_role="support", tenant_id="acme")

    ok = await guard.execute("crm.get_customer", {"tenant_id": "acme"}, ctx, lambda a: "found")
    assert ok == "found"

    with pytest.raises(PolicyDeniedError):
        await guard.execute("crm.get_customer", {"tenant_id": "other_co"}, ctx, lambda a: "leak")


async def test_approval_approved_rejected_and_timeout() -> None:
    ctx = ToolContext(session_id="s3", actor_role="support")

    guard_ok = PolicyGuard.from_yaml_str(
        POLICY_YAML,
        predicates={"same_tenant": same_tenant},
        approval_handler=StaticApprover(True),
    )
    res = await guard_ok.execute("billing.refund", {"amount_usd": 120}, ctx, lambda a: "refunded")
    assert res == "refunded"

    guard_reject = PolicyGuard.from_yaml_str(
        POLICY_YAML,
        predicates={"same_tenant": same_tenant},
        approval_handler=StaticApprover(False),
    )
    with pytest.raises(ApprovalRejectedError):
        await guard_reject.execute(
            "billing.refund", {"amount_usd": 120}, ctx, lambda a: "refunded"
        )

    guard_timeout = PolicyGuard.from_yaml_str(
        POLICY_YAML,
        predicates={"same_tenant": same_tenant},
        approval_handler=StaticApprover(True, delay_s=0.2),
    )
    with pytest.raises(ApprovalRejectedError):
        await guard_timeout.execute(
            "billing.refund", {"amount_usd": 120}, ctx, lambda a: "refunded"
        )


async def test_return_error_mode_and_protect_decorator() -> None:
    yaml_return_err = POLICY_YAML.replace("on_deny: raise", "on_deny: return_error")
    guard = PolicyGuard.from_yaml_str(yaml_return_err, predicates={"same_tenant": same_tenant})

    @guard.protect("db.query")
    async def run_query(query: str) -> str:
        return f"ran:{query}"

    ctx = ToolContext(session_id="s4", actor_role="analyst")
    assert await run_query(query="SELECT 1;", ctx=ctx) == "ran:SELECT 1;"

    blocked = await run_query(query="TRUNCATE sessions;", ctx=ctx)
    assert blocked["blocked"] is True
    assert blocked["rule_id"] == "deny-destructive-sql"


def test_unregistered_predicate_fails_fast() -> None:
    with pytest.raises(PolicyConfigError):
        PolicyGuard.from_yaml_str(POLICY_YAML)


async def test_return_error_mode_surfaces_per_tool_and_consecutive_denial_breakers() -> None:
    yaml_cfg = """
version: "0.1"
defaults:
  effect: deny
  on_deny: return_error
circuit_breakers:
  max_calls_per_run: 20
  max_calls_per_tool:
    get_ticket: 1
  max_consecutive_denials: 2
rules:
  - id: allow-ticket
    effect: allow
    tools: ["get_ticket"]
"""
    guard = PolicyGuard.from_yaml_str(yaml_cfg)

    ctx_tool = ToolContext(session_id="ret-tool", actor_role="support_agent")
    assert await guard.execute("get_ticket", {"id": "2003"}, ctx_tool, lambda a: "ok") == "ok"
    capped = await guard.execute("get_ticket", {"id": "2002"}, ctx_tool, lambda a: "leak")
    assert capped["blocked"] is True
    assert capped["breaker_tripped"] == "max_tool_calls"

    ctx_deny = ToolContext(session_id="ret-deny", actor_role="support_agent")
    d1 = await guard.execute("billing.refund", {"amount_usd": 750}, ctx_deny, lambda a: "x")
    d2 = await guard.execute(
        "http.fetch", {"url": "https://status.fedex.com"}, ctx_deny, lambda a: "x"
    )
    assert d1["blocked"] is True and d1["breaker_tripped"] is None
    assert d2["blocked"] is True and d2["breaker_tripped"] is None

    halted = await guard.execute("get_ticket", {"id": "2003"}, ctx_deny, lambda a: "ok")
    assert halted["blocked"] is True
    assert halted["breaker_tripped"] == "consecutive_denials"
