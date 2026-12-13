from __future__ import annotations

from collections import deque

import pytest

from toolcurb import InMemoryStore, PolicyConfig, PolicyGuard, ToolContext


class LegacyV02Store:
    """Minimal v0.2.0 StateStore without session taint methods."""

    def __init__(self) -> None:
        self._calls: dict[str, int] = {}
        self._tool_calls: dict[tuple[str, str], int] = {}
        self._cost: dict[str, float] = {}
        self._hashes: dict[str, deque[str]] = {}
        self._denials: dict[str, int] = {}

    async def incr_calls(self, session_id: str) -> int:
        self._calls[session_id] = self._calls.get(session_id, 0) + 1
        return self._calls[session_id]

    async def incr_tool_calls(self, session_id: str, tool: str) -> int:
        key = (session_id, tool)
        self._tool_calls[key] = self._tool_calls.get(key, 0) + 1
        return self._tool_calls[key]

    async def add_cost(self, session_id: str, cost_usd: float) -> float:
        self._cost[session_id] = self._cost.get(session_id, 0.0) + cost_usd
        return self._cost[session_id]

    async def record_call_hash(self, session_id: str, call_hash: str, window_size: int) -> int:
        dq = self._hashes.setdefault(session_id, deque(maxlen=window_size))
        dq.append(call_hash)
        return sum(1 for item in dq if item == call_hash)

    async def is_tool_open(self, tool: str) -> bool:
        return False

    async def record_tool_outcome(
        self, tool: str, ok: bool, threshold: int, cooldown_seconds: float
    ) -> int:
        return 0

    async def get_consecutive_denials(self, session_id: str) -> int:
        return self._denials.get(session_id, 0)

    async def record_policy_outcome(self, session_id: str, allowed: bool, threshold: int) -> int:
        cur = self._denials.get(session_id, 0)
        if cur >= threshold:
            return cur
        self._denials[session_id] = 0 if allowed else cur + 1
        return self._denials[session_id]


async def test_session_isolation() -> None:
    store = InMemoryStore()
    await store.record_session_execution("session-a", "get_ticket", frozenset({"untrusted_input"}))

    snap_a = await store.get_session_snapshot("session-a")
    snap_b = await store.get_session_snapshot("session-b")

    assert snap_a.taints == frozenset({"untrusted_input"})
    assert snap_a.seen_tools == frozenset({"get_ticket"})
    assert snap_a.tool_history == ("get_ticket",)

    assert snap_b.taints == frozenset()
    assert snap_b.seen_tools == frozenset()
    assert snap_b.tool_history == ()


async def test_taints_are_monotonic() -> None:
    store = InMemoryStore()
    await store.record_session_execution("s1", "get_ticket", frozenset({"untrusted_input"}))
    await store.record_session_execution("s1", "noop", frozenset())
    await store.record_session_execution("s1", "db_query", frozenset({"private_data"}))

    snap = await store.get_session_snapshot("s1")
    assert snap.taints == frozenset({"untrusted_input", "private_data"})
    assert snap.tool_history == ("get_ticket", "noop", "db_query")


async def test_seen_tools_survives_history_limit() -> None:
    store = InMemoryStore()
    for i in range(1, 4):
        snap = await store.record_session_execution(
            "s-bounded",
            f"tool_{i}",
            frozenset({f"tag_{i}"}),
            history_limit=3,
        )
        assert snap.history_truncated is False

    # Calls 4 and 5 exceed history_limit=3 -> history_truncated becomes True,
    # while seen_tools and taints retain every tool and tag.
    await store.record_session_execution(
        "s-bounded", "tool_4", frozenset({"tag_4"}), history_limit=3
    )
    snap = await store.record_session_execution(
        "s-bounded", "tool_5", frozenset(), history_limit=3
    )

    assert snap.history_truncated is True
    assert snap.tool_history == ("tool_1", "tool_2", "tool_3")
    assert snap.seen_tools == frozenset({"tool_1", "tool_2", "tool_3", "tool_4", "tool_5"})
    assert snap.taints == frozenset({"tag_1", "tag_2", "tag_3", "tag_4"})


async def test_custom_v02_store_works_when_session_unused() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.1",
            "rules": [{"id": "allow-ping", "effect": "allow", "tools": ["ping"]}],
        }
    )
    assert policy.uses_session_state is False

    guard = PolicyGuard(policy, store=LegacyV02Store())
    ctx = ToolContext(session_id="legacy-s1", actor_role="agent")
    assert await guard.execute("ping", {}, ctx, lambda a: "pong") == "pong"


def test_custom_v02_store_fails_closed_when_session_used() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.2",
            "tool_tags": {"get_ticket": ["untrusted_input"]},
            "rules": [{"id": "allow-ticket", "effect": "allow", "tools": ["get_ticket"]}],
        }
    )
    assert policy.uses_session_state is True

    with pytest.raises(TypeError, match="get_session_snapshot"):
        PolicyGuard(policy, store=LegacyV02Store())
