from __future__ import annotations

import pytest

from toolcurb import CircuitOpenError, InMemoryStore, PolicyConfig, PolicyGuard, ToolContext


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
