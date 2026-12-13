from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import json
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from toolcurb.models import Decision, Effect, SessionSnapshot, ToolCall
from toolcurb.policy import CircuitBreakersConfig


def canonical_call_hash(tool: str, args: dict[str, Any]) -> str:
    """Produce a deterministic SHA-256 hash regardless of dict key order."""
    payload = json.dumps(
        {"tool": tool, "args": args},
        sort_keys=True,
        separators=(",", ":"),
        default=repr,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class StateStore(Protocol):
    async def incr_calls(self, session_id: str) -> int: ...
    async def incr_tool_calls(self, session_id: str, tool: str) -> int: ...
    async def add_cost(self, session_id: str, cost_usd: float) -> float: ...
    async def record_call_hash(
        self, session_id: str, call_hash: str, window_size: int
    ) -> int: ...
    async def is_tool_open(self, tool: str) -> bool: ...
    async def record_tool_outcome(
        self, tool: str, ok: bool, threshold: int, cooldown_seconds: float
    ) -> int: ...
    async def get_consecutive_denials(self, session_id: str) -> int: ...
    async def record_policy_outcome(
        self, session_id: str, allowed: bool, threshold: int
    ) -> int: ...


class SessionStateStore(StateStore, Protocol):
    async def get_session_snapshot(self, session_id: str) -> SessionSnapshot:
        """Return an immutable snapshot of taints and executed tools for session_id."""
        ...

    async def record_session_execution(
        self,
        session_id: str,
        tool: str,
        taints: frozenset[str],
        *,
        history_limit: int = 1024,
    ) -> SessionSnapshot:
        """Atomically union taints, record tool in seen_tools and bounded tool_history."""
        ...

    async def add_session_taints(
        self,
        session_id: str,
        taints: frozenset[str],
    ) -> SessionSnapshot:
        """Atomically union additional monotonic taints without appending to tool_history."""
        ...


@dataclass(slots=True)
class _SessionActivity:
    taints: set[str] = field(default_factory=set)
    seen_tools: set[str] = field(default_factory=set)
    tool_history: list[str] = field(default_factory=list)
    history_truncated: bool = False
    snapshot: SessionSnapshot = field(default_factory=SessionSnapshot)


class InMemoryStore:
    """Process-local async StateStore with an injectable clock for deterministic testing."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = asyncio.Lock()
        self._session_calls: dict[str, int] = {}
        self._session_tool_calls: dict[tuple[str, str], int] = {}
        self._session_cost: dict[str, float] = {}
        self._session_hashes: dict[str, deque[str]] = {}
        self._session_consecutive_denials: dict[str, int] = {}
        self._session_activity: dict[str, _SessionActivity] = {}
        self._tool_errors: dict[str, int] = {}
        self._tool_open_until: dict[str, float] = {}

    async def incr_calls(self, session_id: str) -> int:
        async with self._lock:
            count = self._session_calls.get(session_id, 0) + 1
            self._session_calls[session_id] = count
            return count

    async def incr_tool_calls(self, session_id: str, tool: str) -> int:
        async with self._lock:
            key = (session_id, tool)
            count = self._session_tool_calls.get(key, 0) + 1
            self._session_tool_calls[key] = count
            return count

    async def add_cost(self, session_id: str, cost_usd: float) -> float:
        async with self._lock:
            total = self._session_cost.get(session_id, 0.0) + max(0.0, cost_usd)
            self._session_cost[session_id] = total
            return total

    async def record_call_hash(
        self, session_id: str, call_hash: str, window_size: int
    ) -> int:
        async with self._lock:
            dq = self._session_hashes.get(session_id)
            if dq is None or dq.maxlen != window_size:
                dq = deque(dq or (), maxlen=window_size)
                self._session_hashes[session_id] = dq
            dq.append(call_hash)
            return sum(1 for item in dq if item == call_hash)

    async def is_tool_open(self, tool: str) -> bool:
        async with self._lock:
            open_until = self._tool_open_until.get(tool)
            return open_until is not None and self._clock() < open_until

    async def record_tool_outcome(
        self, tool: str, ok: bool, threshold: int, cooldown_seconds: float
    ) -> int:
        async with self._lock:
            if ok:
                self._tool_errors[tool] = 0
                self._tool_open_until.pop(tool, None)
                return 0

            errors = self._tool_errors.get(tool, 0) + 1
            self._tool_errors[tool] = errors
            if errors >= threshold:
                self._tool_open_until[tool] = self._clock() + cooldown_seconds
            return errors

    async def get_consecutive_denials(self, session_id: str) -> int:
        async with self._lock:
            return self._session_consecutive_denials.get(session_id, 0)

    async def record_policy_outcome(
        self, session_id: str, allowed: bool, threshold: int
    ) -> int:
        async with self._lock:
            current = self._session_consecutive_denials.get(session_id, 0)
            if current >= threshold:
                # Latch open once the consecutive-denial threshold is reached.
                return current
            if allowed:
                self._session_consecutive_denials[session_id] = 0
                return 0
            denials = current + 1
            self._session_consecutive_denials[session_id] = denials
            return denials

    async def get_session_snapshot(self, session_id: str) -> SessionSnapshot:
        async with self._lock:
            activity = self._session_activity.get(session_id)
            if activity is None:
                return SessionSnapshot()
            return activity.snapshot

    async def record_session_execution(
        self,
        session_id: str,
        tool: str,
        taints: frozenset[str],
        *,
        history_limit: int = 1024,
    ) -> SessionSnapshot:
        async with self._lock:
            activity = self._session_activity.get(session_id)
            if activity is None:
                activity = _SessionActivity()
                self._session_activity[session_id] = activity

            taints_changed = bool(taints and not taints.issubset(activity.taints))
            if taints_changed:
                activity.taints.update(taints)

            seen_changed = tool not in activity.seen_tools
            if seen_changed:
                activity.seen_tools.add(tool)

            history_changed = False
            truncated_changed = False
            if len(activity.tool_history) < history_limit:
                activity.tool_history.append(tool)
                history_changed = True
            elif not activity.history_truncated:
                activity.history_truncated = True
                truncated_changed = True

            if taints_changed or seen_changed or history_changed or truncated_changed:
                prev = activity.snapshot
                activity.snapshot = SessionSnapshot(
                    taints=frozenset(activity.taints) if taints_changed else prev.taints,
                    seen_tools=frozenset(activity.seen_tools) if seen_changed else prev.seen_tools,
                    tool_history=(
                        tuple(activity.tool_history) if history_changed else prev.tool_history
                    ),
                    history_truncated=activity.history_truncated,
                )
            return activity.snapshot

    async def add_session_taints(
        self,
        session_id: str,
        taints: frozenset[str],
    ) -> SessionSnapshot:
        async with self._lock:
            activity = self._session_activity.get(session_id)
            if activity is None:
                activity = _SessionActivity()
                self._session_activity[session_id] = activity
            if taints and not taints.issubset(activity.taints):
                activity.taints.update(taints)
                prev = activity.snapshot
                activity.snapshot = SessionSnapshot(
                    taints=frozenset(activity.taints),
                    seen_tools=prev.seen_tools,
                    tool_history=prev.tool_history,
                    history_truncated=prev.history_truncated,
                )
            return activity.snapshot


class CircuitBreakerManager:
    def __init__(self, config: CircuitBreakersConfig, store: StateStore) -> None:
        self.config = config
        self.store = store

    def _resolve_tool_call_limit(self, tool: str) -> tuple[str, int] | None:
        if not self.config.max_calls_per_tool:
            return None
        matched: tuple[str, int] | None = None
        for pattern, limit in self.config.max_calls_per_tool.items():
            if fnmatch.fnmatchcase(tool, pattern):
                if (
                    matched is None
                    or limit < matched[1]
                    or (limit == matched[1] and pattern == tool and matched[0] != tool)
                ):
                    matched = (pattern, limit)
        return matched

    async def check_consecutive_denials(self, session_id: str) -> Decision | None:
        max_denials = self.config.max_consecutive_denials
        if max_denials is None:
            return None
        denials = await self.store.get_consecutive_denials(session_id)
        if denials >= max_denials:
            return Decision(
                effect=Effect.DENY,
                rule_id=None,
                reason=(
                    f"Session '{session_id}' halted after {denials} consecutive "
                    f"policy denials (limit: {max_denials})."
                ),
                breaker_tripped="consecutive_denials",
            )
        return None

    async def check_pre_call(
        self, call: ToolCall, call_hash: str, cost_usd: float = 0.0
    ) -> Decision | None:
        denial_decision = await self.check_consecutive_denials(call.ctx.session_id)
        if denial_decision is not None:
            return denial_decision

        if await self.store.is_tool_open(call.tool):
            return Decision(
                effect=Effect.DENY,
                rule_id=None,
                reason=f"Tool '{call.tool}' circuit breaker is open due to consecutive failures.",
                breaker_tripped="tool_errors",
            )

        calls = await self.store.incr_calls(call.ctx.session_id)
        if calls > self.config.max_calls_per_run:
            return Decision(
                effect=Effect.DENY,
                rule_id=None,
                reason=(
                    f"Session '{call.ctx.session_id}' exceeded max_calls_per_run "
                    f"({self.config.max_calls_per_run})."
                ),
                breaker_tripped="max_calls",
            )

        tool_limit = self._resolve_tool_call_limit(call.tool)
        if tool_limit is not None:
            matched_pattern, max_for_tool = tool_limit
            tool_calls = await self.store.incr_tool_calls(call.ctx.session_id, call.tool)
            if tool_calls > max_for_tool:
                scope = (
                    f"({max_for_tool})"
                    if matched_pattern == call.tool
                    else f"({max_for_tool}, matched pattern '{matched_pattern}')"
                )
                return Decision(
                    effect=Effect.DENY,
                    rule_id=None,
                    reason=(
                        f"Session '{call.ctx.session_id}' exceeded max_calls_per_tool "
                        f"for '{call.tool}' {scope}."
                    ),
                    breaker_tripped="max_tool_calls",
                )

        total_cost = await self.store.add_cost(call.ctx.session_id, cost_usd)
        if total_cost > self.config.max_cost_usd_per_run:
            return Decision(
                effect=Effect.DENY,
                rule_id=None,
                reason=(
                    f"Session '{call.ctx.session_id}' exceeded max_cost_usd_per_run "
                    f"(${self.config.max_cost_usd_per_run:.2f})."
                ),
                breaker_tripped="max_cost",
            )

        loop_cfg = self.config.loop_detection
        seen = await self.store.record_call_hash(
            call.ctx.session_id, call_hash, loop_cfg.window_size
        )
        if seen > loop_cfg.max_identical_calls:
            return Decision(
                effect=Effect.DENY,
                rule_id=None,
                reason=(
                    f"Loop detected for tool '{call.tool}': identical call repeated "
                    f"{seen} times in window of {loop_cfg.window_size}."
                ),
                breaker_tripped="loop_detected",
            )

        return None

    async def record_policy_outcome(self, session_id: str, allowed: bool) -> None:
        max_denials = self.config.max_consecutive_denials
        if max_denials is None:
            return
        await self.store.record_policy_outcome(
            session_id=session_id,
            allowed=allowed,
            threshold=max_denials,
        )

    async def record_outcome(self, tool: str, ok: bool) -> None:
        fb = self.config.tool_failure_breaker
        await self.store.record_tool_outcome(
            tool=tool,
            ok=ok,
            threshold=fb.consecutive_errors,
            cooldown_seconds=fb.cooldown_seconds,
        )
