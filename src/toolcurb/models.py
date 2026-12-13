from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol


class Effect(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class OnDenyMode(StrEnum):
    RAISE = "raise"
    RETURN_ERROR = "return_error"


@dataclass(frozen=True)
class ToolContext:
    session_id: str
    actor_role: str
    tenant_id: str | None = None
    env: str = "prod"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolCall:
    tool: str
    args: dict[str, Any]
    ctx: ToolContext


@dataclass(frozen=True)
class Decision:
    effect: Effect
    rule_id: str | None
    reason: str
    breaker_tripped: str | None = None


@dataclass(frozen=True, slots=True)
class SessionSnapshot:
    """Immutable view of a session's taint and execution history at evaluation time."""

    taints: frozenset[str] = field(default_factory=frozenset)
    seen_tools: frozenset[str] = field(default_factory=frozenset)
    tool_history: tuple[str, ...] = ()
    history_truncated: bool = False


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    session_id: str
    actor_role: str
    tenant_id: str | None
    tool: str
    effect: str
    rule_id: str | None
    breaker_tripped: str | None
    reason: str
    args_hash: str
    redacted_args: dict[str, Any]
    duration_ms: float
    executed: bool
    error: str | None = None
    session_taints: list[str] = field(default_factory=list)
    taints_added: list[str] = field(default_factory=list)
    output_redacted: bool = False
    redacted_detectors: list[str] = field(default_factory=list)


PredicateFn = Callable[[ToolCall], bool]


class ApprovalHandler(Protocol):
    async def request_approval(self, call: ToolCall, decision: Decision) -> bool: ...
