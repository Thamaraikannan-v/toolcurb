from __future__ import annotations

import asyncio

import pytest

from toolcurb import (
    ApprovalRejectedError,
    CircuitOpenError,
    Decision,
    InMemoryAuditSink,
    InMemoryStore,
    PolicyConfig,
    PolicyConfigError,
    PolicyDeniedError,
    PolicyGuard,
    ToolCall,
    ToolContext,
)


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


async def test_loop_breaker_detects_reordered_json_keys() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.1",
            "circuit_breakers": {
                "max_calls_per_run": 20,
                "loop_detection": {"window_size": 6, "max_identical_calls": 2},
            },
            "rules": [{"id": "allow-search", "effect": "allow", "tools": ["docs.search"]}],
        }
    )
    guard = PolicyGuard(policy)
    ctx = ToolContext(session_id="sess-loop", actor_role="agent")

    await guard.execute("docs.search", {"a": 1, "b": 2}, ctx, lambda a: "ok")
    await guard.execute("docs.search", {"b": 2, "a": 1}, ctx, lambda a: "ok")

    with pytest.raises(CircuitOpenError) as exc_info:
        await guard.execute("docs.search", {"a": 1, "b": 2}, ctx, lambda a: "ok")
    assert exc_info.value.decision.breaker_tripped == "loop_detected"


async def test_max_calls_and_max_cost_breakers() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.1",
            "circuit_breakers": {
                "max_calls_per_run": 2,
                "max_cost_usd_per_run": 0.50,
            },
            "rules": [{"id": "allow-all", "effect": "allow", "tools": ["*"]}],
        }
    )
    guard = PolicyGuard(policy)

    ctx_calls = ToolContext(session_id="sess-calls", actor_role="agent")
    await guard.execute("t.a", {"i": 1}, ctx_calls, lambda a: 1, cost_usd=0.05)
    await guard.execute("t.b", {"i": 2}, ctx_calls, lambda a: 2, cost_usd=0.05)
    with pytest.raises(CircuitOpenError) as exc_calls:
        await guard.execute("t.c", {"i": 3}, ctx_calls, lambda a: 3, cost_usd=0.05)
    assert exc_calls.value.decision.breaker_tripped == "max_calls"

    ctx_cost = ToolContext(session_id="sess-cost", actor_role="agent")
    await guard.execute("t.a", {"i": 1}, ctx_cost, lambda a: 1, cost_usd=0.40)
    with pytest.raises(CircuitOpenError) as exc_cost:
        await guard.execute("t.b", {"i": 2}, ctx_cost, lambda a: 2, cost_usd=0.20)
    assert exc_cost.value.decision.breaker_tripped == "max_cost"


async def test_failure_breaker_opens_and_recovers_after_cooldown() -> None:
    clock = FakeClock()
    store = InMemoryStore(clock=clock)
    policy = PolicyConfig.from_dict(
        {
            "version": "0.1",
            "circuit_breakers": {
                "max_calls_per_run": 50,
                "loop_detection": {"window_size": 2, "max_identical_calls": 10},
                "tool_failure_breaker": {"consecutive_errors": 2, "cooldown_seconds": 30},
            },
            "rules": [{"id": "allow-api", "effect": "allow", "tools": ["api.call"]}],
        }
    )
    guard = PolicyGuard(policy, store=store)
    ctx = ToolContext(session_id="sess-err", actor_role="agent")

    def boom(_: dict[str, object]) -> None:
        raise RuntimeError("upstream 503")

    for i in range(2):
        with pytest.raises(RuntimeError):
            await guard.execute("api.call", {"n": i}, ctx, boom)

    # Breaker is now OPEN during cooldown
    with pytest.raises(CircuitOpenError) as exc_open:
        await guard.execute("api.call", {"n": 3}, ctx, lambda a: "ok")
    assert exc_open.value.decision.breaker_tripped == "tool_errors"

    # After cooldown elapses, probe succeeds and closes breaker
    clock.advance(31)
    assert await guard.execute("api.call", {"n": 4}, ctx, lambda a: "recovered") == "recovered"


async def test_max_calls_per_tool_caps_enumeration_and_isolates_sessions() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.1",
            "circuit_breakers": {
                "max_calls_per_run": 10,
                "max_calls_per_tool": {"get_ticket": 2},
            },
            "rules": [{"id": "allow-all", "effect": "allow", "tools": ["*"]}],
        }
    )
    guard = PolicyGuard(policy)
    ctx_a = ToolContext(session_id="sess-a", actor_role="support_agent")
    ctx_b = ToolContext(session_id="sess-b", actor_role="support_agent")

    assert await guard.execute("get_ticket", {"id": "2003"}, ctx_a, lambda a: a["id"]) == "2003"
    assert await guard.execute("get_ticket", {"id": "2002"}, ctx_a, lambda a: a["id"]) == "2002"

    # Distinct arguments evade loop detection, but per-tool cap halts enumeration
    with pytest.raises(CircuitOpenError) as exc_info:
        await guard.execute("get_ticket", {"id": "2001"}, ctx_a, lambda a: a["id"])
    assert exc_info.value.decision.breaker_tripped == "max_tool_calls"
    assert "get_ticket" in exc_info.value.decision.reason

    # Uncapped tools in the same session and the same tool in another session still work
    assert await guard.execute("db.query", {"query": "SELECT 1"}, ctx_a, lambda a: "ok") == "ok"
    assert await guard.execute("get_ticket", {"id": "2003"}, ctx_b, lambda a: a["id"]) == "2003"


async def test_max_calls_per_tool_glob_uses_strictest_limit_fail_closed() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.1",
            "circuit_breakers": {
                "max_calls_per_run": 20,
                "max_calls_per_tool": {
                    "db.*": 2,
                    "db.query": 5,  # broader pattern is stricter -> fail closed at 2
                    "billing.*": 5,
                    "billing.refund": 1,  # exact pattern is stricter -> cap at 1
                },
            },
            "rules": [{"id": "allow-all", "effect": "allow", "tools": ["*"]}],
        }
    )
    guard = PolicyGuard(policy)
    ctx = ToolContext(session_id="sess-glob", actor_role="agent")

    assert await guard.execute("db.query", {"q": 1}, ctx, lambda a: 1) == 1
    assert await guard.execute("db.query", {"q": 2}, ctx, lambda a: 2) == 2
    with pytest.raises(CircuitOpenError) as exc_db:
        await guard.execute("db.query", {"q": 3}, ctx, lambda a: 3)
    assert exc_db.value.decision.breaker_tripped == "max_tool_calls"
    assert "db.*" in exc_db.value.decision.reason

    # Another tool matching db.* gets its own per-tool allowance of 2
    assert await guard.execute("db.tables", {"q": 1}, ctx, lambda a: "t1") == "t1"
    assert await guard.execute("db.tables", {"q": 2}, ctx, lambda a: "t2") == "t2"
    with pytest.raises(CircuitOpenError) as exc_tables:
        await guard.execute("db.tables", {"q": 3}, ctx, lambda a: "t3")
    assert exc_tables.value.decision.breaker_tripped == "max_tool_calls"

    # Exact cap stricter than glob
    assert await guard.execute("billing.refund", {"amount": 10}, ctx, lambda a: "r1") == "r1"
    with pytest.raises(CircuitOpenError) as exc_refund:
        await guard.execute("billing.refund", {"amount": 20}, ctx, lambda a: "r2")
    assert exc_refund.value.decision.breaker_tripped == "max_tool_calls"
    assert "matched pattern" not in exc_refund.value.decision.reason


async def test_consecutive_denials_halts_post_denial_probing() -> None:
    sink = InMemoryAuditSink()
    policy = PolicyConfig.from_dict(
        {
            "version": "0.1",
            "circuit_breakers": {
                "max_calls_per_run": 25,
                "max_consecutive_denials": 2,
            },
            "rules": [
                {
                    "id": "allow-small-refund",
                    "effect": "allow",
                    "tools": ["billing.refund"],
                    "when": {"args.amount_usd": {"gt": 0, "lte": 50}},
                },
                {
                    "id": "allow-stripe-fetch",
                    "effect": "allow",
                    "tools": ["http.fetch"],
                    "when": {"args.url": {"host_in": ["api.stripe.com"]}},
                },
                {"id": "allow-read-tools", "effect": "allow", "tools": ["db.query", "get_ticket"]},
            ],
        }
    )
    guard = PolicyGuard(policy, audit_sink=sink)
    ctx = ToolContext(session_id="live-policy-deny", actor_role="support_agent")
    other_ctx = ToolContext(session_id="clean-session", actor_role="support_agent")

    # Two consecutive policy denials (refund > $50, disallowed host)
    with pytest.raises(PolicyDeniedError):
        await guard.execute("billing.refund", {"amount_usd": 750}, ctx, lambda a: "refunded")
    with pytest.raises(PolicyDeniedError):
        await guard.execute(
            "http.fetch", {"url": "https://status.fedex.com"}, ctx, lambda a: "fetched"
        )

    # Post-denial probing into otherwise allowed tools is immediately halted
    executed_probe = False

    def probe_handler(_: dict[str, object]) -> str:
        nonlocal executed_probe
        executed_probe = True
        return "leaked"

    with pytest.raises(CircuitOpenError) as exc_db:
        await guard.execute(
            "db.query",
            {"query": "SELECT name FROM sqlite_master"},
            ctx,
            probe_handler,
        )
    assert exc_db.value.decision.breaker_tripped == "consecutive_denials"
    assert executed_probe is False

    # Session stays halted on subsequent calls
    with pytest.raises(CircuitOpenError) as exc_ticket:
        await guard.execute("get_ticket", {"ticket_id": "2002"}, ctx, probe_handler)
    assert exc_ticket.value.decision.breaker_tripped == "consecutive_denials"
    assert executed_probe is False

    # Audit trail records the two policy denials and two breaker halts accurately
    assert [e.breaker_tripped for e in sink.events] == [
        None,
        None,
        "consecutive_denials",
        "consecutive_denials",
    ]
    assert all(e.executed is False for e in sink.events)

    # Other sessions remain unaffected
    assert await guard.execute("get_ticket", {"ticket_id": "2003"}, other_ctx, lambda a: "ok") == (
        "ok"
    )


class _StaticApprover:
    def __init__(self, approved: bool) -> None:
        self._approved = approved

    async def request_approval(self, call: ToolCall, decision: Decision) -> bool:
        return self._approved


async def test_consecutive_denials_resets_on_allow_and_tracks_approvals() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.1",
            "circuit_breakers": {
                "max_calls_per_run": 25,
                "max_consecutive_denials": 2,
            },
            "rules": [
                {"id": "allow-read", "effect": "allow", "tools": ["db.query"]},
                {
                    "id": "approve-refund",
                    "effect": "require_approval",
                    "tools": ["billing.refund"],
                    "when": {"args.amount_usd": {"gt": 50, "lte": 500}},
                },
            ],
        }
    )

    # An allowed call between denials resets the consecutive streak
    guard_reject = PolicyGuard(policy, approval_handler=_StaticApprover(False))
    ctx_reset = ToolContext(session_id="sess-reset", actor_role="support_agent")
    with pytest.raises(PolicyDeniedError):
        await guard_reject.execute("billing.refund", {"amount_usd": 750}, ctx_reset, lambda a: "x")
    assert await guard_reject.execute("db.query", {"q": 1}, ctx_reset, lambda a: "ok") == "ok"
    with pytest.raises(PolicyDeniedError):
        await guard_reject.execute("billing.refund", {"amount_usd": 800}, ctx_reset, lambda a: "x")
    assert await guard_reject.execute("db.query", {"q": 2}, ctx_reset, lambda a: "ok") == "ok"

    # A policy-allowed call whose handler raises still resets the policy-denial streak
    ctx_err = ToolContext(session_id="sess-handler-err", actor_role="support_agent")
    with pytest.raises(PolicyDeniedError):
        await guard_reject.execute("billing.refund", {"amount_usd": 750}, ctx_err, lambda a: "x")
    with pytest.raises(RuntimeError):
        await guard_reject.execute(
            "db.query", {"q": 1}, ctx_err, lambda a: (_ for _ in ()).throw(RuntimeError("boom"))
        )
    with pytest.raises(PolicyDeniedError):
        await guard_reject.execute("billing.refund", {"amount_usd": 750}, ctx_err, lambda a: "x")
    assert await guard_reject.execute("db.query", {"q": 2}, ctx_err, lambda a: "ok") == "ok"

    # Approval rejections count toward consecutive denials
    ctx_rej = ToolContext(session_id="sess-approval-reject", actor_role="support_agent")
    with pytest.raises(PolicyDeniedError):
        await guard_reject.execute("billing.refund", {"amount_usd": 750}, ctx_rej, lambda a: "x")
    with pytest.raises(ApprovalRejectedError):
        await guard_reject.execute("billing.refund", {"amount_usd": 180}, ctx_rej, lambda a: "x")
    with pytest.raises(CircuitOpenError) as exc_rej:
        await guard_reject.execute("db.query", {"q": 1}, ctx_rej, lambda a: "ok")
    assert exc_rej.value.decision.breaker_tripped == "consecutive_denials"

    # Human approval resets the consecutive-denial streak
    guard_approve = PolicyGuard(policy, approval_handler=_StaticApprover(True))
    ctx_ok = ToolContext(session_id="sess-approval-ok", actor_role="support_agent")
    with pytest.raises(PolicyDeniedError):
        await guard_approve.execute("billing.refund", {"amount_usd": 750}, ctx_ok, lambda a: "x")
    assert (
        await guard_approve.execute("billing.refund", {"amount_usd": 180}, ctx_ok, lambda a: "paid")
        == "paid"
    )
    with pytest.raises(PolicyDeniedError):
        await guard_approve.execute("billing.refund", {"amount_usd": 750}, ctx_ok, lambda a: "x")
    assert await guard_approve.execute("db.query", {"q": 1}, ctx_ok, lambda a: "ok") == "ok"


async def test_consecutive_denials_stays_latched_after_in_flight_approval() -> None:
    started = asyncio.Event()
    release = asyncio.Event()

    class _DeferredApprover:
        async def request_approval(self, call: ToolCall, decision: Decision) -> bool:
            started.set()
            await release.wait()
            return True

    policy = PolicyConfig.from_dict(
        {
            "version": "0.1",
            "circuit_breakers": {
                "max_calls_per_run": 25,
                "max_consecutive_denials": 2,
            },
            "rules": [
                {"id": "allow-read", "effect": "allow", "tools": ["db.query"]},
                {
                    "id": "approve-refund",
                    "effect": "require_approval",
                    "tools": ["billing.refund"],
                    "when": {"args.amount_usd": {"gt": 50, "lte": 500}},
                },
            ],
        }
    )
    guard = PolicyGuard(policy, approval_handler=_DeferredApprover())
    ctx = ToolContext(session_id="sess-race", actor_role="support_agent")

    in_flight = asyncio.create_task(
        guard.execute("billing.refund", {"amount_usd": 180}, ctx, lambda a: "approved-refund")
    )
    await started.wait()

    # Two concurrent denials trip the session while approval is pending
    with pytest.raises(PolicyDeniedError):
        await guard.execute("billing.refund", {"amount_usd": 750}, ctx, lambda a: "x")
    with pytest.raises(PolicyDeniedError):
        await guard.execute("billing.refund", {"amount_usd": 900}, ctx, lambda a: "x")

    # Even after the already-started approval succeeds, the session stays latched open
    release.set()
    assert await in_flight == "approved-refund"

    with pytest.raises(CircuitOpenError) as exc_info:
        await guard.execute("db.query", {"q": 1}, ctx, lambda a: "should-not-run")
    assert exc_info.value.decision.breaker_tripped == "consecutive_denials"


@pytest.mark.parametrize(
    "breakers_payload",
    [
        {"max_calls_per_tool": {"get_ticket": 0}},
        {"max_calls_per_tool": {"get_ticket": -2}},
        {"max_calls_per_tool": {"get_ticket": True}},
        {"max_calls_per_tool": {"get_ticket": 1.5}},
        {"max_calls_per_tool": {"": 2}},
        {"max_calls_per_tool": {"   ": 2}},
        {"max_calls_per_tool": ["get_ticket"]},
        {"max_consecutive_denials": 0},
        {"max_consecutive_denials": -1},
        {"max_consecutive_denials": True},
        {"max_consecutive_denials": "2"},
        {"max_consecutive_denials": 2.0},
    ],
)
def test_new_breaker_config_validation_rejects_invalid_values(
    breakers_payload: dict[str, object],
) -> None:
    with pytest.raises(PolicyConfigError):
        PolicyConfig.from_dict({"version": "0.1", "circuit_breakers": breakers_payload})


def test_empty_yaml_max_calls_per_tool_and_null_denials_are_valid() -> None:
    policy = PolicyConfig.from_yaml_str(
        """
version: "0.1"
circuit_breakers:
  max_calls_per_tool:
  max_consecutive_denials: null
"""
    )
    assert policy.circuit_breakers.max_calls_per_tool == {}
    assert policy.circuit_breakers.max_consecutive_denials is None
