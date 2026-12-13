from __future__ import annotations

import asyncio
import functools
import inspect
import time
import weakref
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from toolcurb.audit import AuditSink, redact_value
from toolcurb.breakers import (
    CircuitBreakerManager,
    InMemoryStore,
    SessionStateStore,
    StateStore,
    canonical_call_hash,
)
from toolcurb.exceptions import (
    ApprovalRejectedError,
    CircuitOpenError,
    PolicyDeniedError,
    ToolCurbError,
)
from toolcurb.models import (
    ApprovalHandler,
    AuditEvent,
    Decision,
    Effect,
    OnDenyMode,
    PredicateFn,
    SessionSnapshot,
    ToolCall,
    ToolContext,
)
from toolcurb.pii import Detector, ObjectRedactor, redact_output_value
from toolcurb.policy import PolicyConfig, PolicyEngine, RuleConfig


class _BlockedResult(dict[str, Any]):
    """Internal dict subclass tagging block payloads produced by PolicyGuard."""


@dataclass(slots=True)
class ExecutionTicket:
    """State token linking ``pre_execute`` and ``post_execute`` for a single tool invocation."""

    call: ToolCall
    decision: Decision
    args_hash: str
    start_ns: int
    session_taints: list[str] = field(default_factory=list)
    taints_added: list[str] = field(default_factory=list)
    cost_usd: float = 0.0
    output_redacted: bool = False
    redacted_detectors: list[str] = field(default_factory=list)
    output_blocked: bool = False
    completed: bool = False

    @property
    def tool(self) -> str:
        return self.call.tool

    @property
    def args(self) -> dict[str, Any]:
        return self.call.args

    @property
    def ctx(self) -> ToolContext:
        return self.call.ctx


class PolicyGuard:
    def __init__(
        self,
        policy: PolicyConfig,
        *,
        store: StateStore | None = None,
        approval_handler: ApprovalHandler | None = None,
        predicates: Mapping[str, PredicateFn] | None = None,
        detectors: Mapping[str, Detector] | None = None,
        audit_sink: AuditSink | None = None,
    ) -> None:
        self.policy = policy
        self.engine = PolicyEngine(policy, predicates=predicates, detectors=detectors)
        resolved_store = store or InMemoryStore()
        self._store: StateStore = resolved_store
        self._session_store: SessionStateStore | None = None
        if policy.uses_session_state:
            has_core = callable(getattr(resolved_store, "get_session_snapshot", None)) and callable(
                getattr(resolved_store, "record_session_execution", None)
            )
            if not has_core:
                raise TypeError(
                    "Policy uses session state (tool_tags, when_session, or "
                    "on_redact_add_taint), but the provided store does not implement "
                    "get_session_snapshot and record_session_execution."
                )
            if policy._redaction_taint_names() and not callable(
                getattr(resolved_store, "add_session_taints", None)
            ):
                raise TypeError(
                    "Policy uses output_redaction on_redact_add_taint, but the provided "
                    "store does not implement add_session_taints."
                )
            self._session_store = cast(SessionStateStore, resolved_store)
        self._uses_output_redaction = policy.uses_output_redaction
        self._session_locks: weakref.WeakValueDictionary[str, asyncio.Lock] = (
            weakref.WeakValueDictionary()
        )
        self.breakers = CircuitBreakerManager(policy.circuit_breakers, resolved_store)
        self._approval_handler = approval_handler
        self._audit_sink = audit_sink

    @classmethod
    def from_yaml(
        cls,
        path: str | Path,
        *,
        store: StateStore | None = None,
        approval_handler: ApprovalHandler | None = None,
        predicates: Mapping[str, PredicateFn] | None = None,
        detectors: Mapping[str, Detector] | None = None,
        audit_sink: AuditSink | None = None,
    ) -> PolicyGuard:
        return cls(
            PolicyConfig.from_yaml_file(path),
            store=store,
            approval_handler=approval_handler,
            predicates=predicates,
            detectors=detectors,
            audit_sink=audit_sink,
        )

    @classmethod
    def from_yaml_str(
        cls,
        raw_yaml: str,
        *,
        store: StateStore | None = None,
        approval_handler: ApprovalHandler | None = None,
        predicates: Mapping[str, PredicateFn] | None = None,
        detectors: Mapping[str, Detector] | None = None,
        audit_sink: AuditSink | None = None,
    ) -> PolicyGuard:
        return cls(
            PolicyConfig.from_yaml_str(raw_yaml),
            store=store,
            approval_handler=approval_handler,
            predicates=predicates,
            detectors=detectors,
            audit_sink=audit_sink,
        )

    def _get_session_lock(self, session_id: str) -> asyncio.Lock:
        lock = self._session_locks.get(session_id)
        if lock is None:
            lock = asyncio.Lock()
            self._session_locks[session_id] = lock
        return lock

    async def evaluate(
        self,
        tool: str,
        args: dict[str, Any],
        ctx: ToolContext,
        *,
        session_state: SessionSnapshot | None = None,
    ) -> Decision:
        """Dry-run policy evaluation without mutating circuit-breaker or session counters."""
        snapshot: SessionSnapshot | None = session_state
        if snapshot is None and self._session_store is not None:
            snapshot = await self._session_store.get_session_snapshot(ctx.session_id)
        decision, _ = self.engine.evaluate(
            ToolCall(tool=tool, args=args, ctx=ctx),
            session_state=snapshot,
        )
        return decision

    async def _emit_audit(
        self,
        call: ToolCall,
        decision: Decision,
        args_hash: str,
        start_ns: int,
        *,
        executed: bool,
        error: str | None = None,
        session_taints: list[str] | None = None,
        taints_added: list[str] | None = None,
        output_redacted: bool = False,
        redacted_detectors: list[str] | None = None,
    ) -> None:
        if self._audit_sink is None:
            return
        duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        redacted = redact_value(call.args, self.policy.defaults.redact_args)
        event = AuditEvent(
            timestamp=datetime.now(UTC).isoformat(),
            session_id=call.ctx.session_id,
            actor_role=call.ctx.actor_role,
            tenant_id=call.ctx.tenant_id,
            tool=call.tool,
            effect=decision.effect.value,
            rule_id=decision.rule_id,
            breaker_tripped=decision.breaker_tripped,
            reason=decision.reason,
            args_hash=args_hash,
            redacted_args=redacted if isinstance(redacted, dict) else {"value": redacted},
            duration_ms=round(duration_ms, 3),
            executed=executed,
            error=error,
            session_taints=session_taints if session_taints is not None else [],
            taints_added=taints_added if taints_added is not None else [],
            output_redacted=output_redacted,
            redacted_detectors=redacted_detectors if redacted_detectors is not None else [],
        )
        res = self._audit_sink.emit(event)
        if inspect.isawaitable(res):
            await res

    def _handle_block(self, decision: Decision, exc_cls: type[ToolCurbError]) -> dict[str, Any]:
        if self.policy.defaults.on_deny == OnDenyMode.RETURN_ERROR:
            return _BlockedResult(
                {
                    "blocked": True,
                    "error": decision.reason,
                    "rule_id": decision.rule_id,
                    "breaker_tripped": decision.breaker_tripped,
                }
            )
        raise exc_cls(decision)

    async def _request_approval(
        self,
        call: ToolCall,
        decision: Decision,
        matched_rule: RuleConfig | None,
    ) -> str | None:
        if self._approval_handler is None:
            return "Approval required but no approval_handler is configured."
        timeout_s = (
            matched_rule.approval.timeout_seconds
            if matched_rule and matched_rule.approval
            else 300.0
        )
        try:
            approved = await asyncio.wait_for(
                self._approval_handler.request_approval(call, decision),
                timeout=timeout_s,
            )
        except TimeoutError:
            return f"Approval timed out after {timeout_s}s."
        except Exception as exc:
            return f"Approval handler error: {type(exc).__name__}."
        if approved is not True:
            return "Human reviewer rejected tool execution."
        return None

    async def _pre_execute_with_session(
        self,
        call: ToolCall,
        args_hash: str,
        start_ns: int,
        cost_usd: float,
        session_store: SessionStateStore,
    ) -> tuple[ExecutionTicket | None, dict[str, Any] | None]:
        session_id = call.ctx.session_id
        session_lock = self._get_session_lock(session_id)
        session_taints: list[str] = []
        taints_added: list[str] = []
        blocked: tuple[Decision, type[ToolCurbError]] | None = None
        decision: Decision | None = None
        matched_rule: RuleConfig | None = None

        async with session_lock:
            breaker_decision = await self.breakers.check_pre_call(
                call, args_hash, cost_usd=cost_usd
            )
            snapshot = await session_store.get_session_snapshot(session_id)
            session_taints = sorted(snapshot.taints)

            if breaker_decision is not None:
                blocked = (breaker_decision, CircuitOpenError)
            else:
                decision, matched_rule = self.engine.evaluate(call, session_state=snapshot)
                if decision.effect == Effect.DENY:
                    await self.breakers.record_policy_outcome(session_id, allowed=False)
                    blocked = (decision, PolicyDeniedError)
                elif decision.effect == Effect.ALLOW:
                    call_taints = self.engine.resolve_tool_tags(call.tool)
                    taints_added = sorted(call_taints - snapshot.taints)
                    await session_store.record_session_execution(
                        session_id,
                        call.tool,
                        call_taints,
                        history_limit=self.policy.session_history_limit,
                    )
                    await self.breakers.record_policy_outcome(session_id, allowed=True)

        if blocked is not None:
            await self._emit_audit(
                call,
                blocked[0],
                args_hash,
                start_ns,
                executed=False,
                session_taints=session_taints,
                taints_added=[],
            )
            return None, self._handle_block(blocked[0], blocked[1])

        assert decision is not None
        if decision.effect == Effect.REQUIRE_APPROVAL:
            denied_reason = await self._request_approval(call, decision, matched_rule)
            if denied_reason is not None:
                denied = Decision(
                    effect=Effect.DENY,
                    rule_id=decision.rule_id,
                    reason=denied_reason,
                )
                async with session_lock:
                    await self.breakers.record_policy_outcome(session_id, allowed=False)
                    fresh_snap = await session_store.get_session_snapshot(session_id)
                    session_taints = sorted(fresh_snap.taints)
                await self._emit_audit(
                    call,
                    denied,
                    args_hash,
                    start_ns,
                    executed=False,
                    session_taints=session_taints,
                    taints_added=[],
                )
                return None, self._handle_block(denied, ApprovalRejectedError)

            post_block: tuple[Decision, type[ToolCurbError]] | None = None
            async with session_lock:
                denial_breaker = await self.breakers.check_consecutive_denials(session_id)
                fresh_snap = await session_store.get_session_snapshot(session_id)
                session_taints = sorted(fresh_snap.taints)
                if denial_breaker is not None:
                    post_block = (denial_breaker, CircuitOpenError)
                else:
                    recheck_decision, _ = self.engine.evaluate(call, session_state=fresh_snap)
                    if recheck_decision.effect == Effect.DENY:
                        await self.breakers.record_policy_outcome(session_id, allowed=False)
                        post_block = (recheck_decision, PolicyDeniedError)
                    else:
                        call_taints = self.engine.resolve_tool_tags(call.tool)
                        taints_added = sorted(call_taints - fresh_snap.taints)
                        await session_store.record_session_execution(
                            session_id,
                            call.tool,
                            call_taints,
                            history_limit=self.policy.session_history_limit,
                        )
                        await self.breakers.record_policy_outcome(session_id, allowed=True)
                        decision = Decision(
                            effect=Effect.ALLOW,
                            rule_id=decision.rule_id,
                            reason=f"Approved by human reviewer ({decision.rule_id}).",
                        )

            if post_block is not None:
                await self._emit_audit(
                    call,
                    post_block[0],
                    args_hash,
                    start_ns,
                    executed=False,
                    session_taints=session_taints,
                    taints_added=[],
                )
                return None, self._handle_block(post_block[0], post_block[1])

        return (
            ExecutionTicket(
                call=call,
                decision=decision,
                args_hash=args_hash,
                start_ns=start_ns,
                session_taints=session_taints,
                taints_added=taints_added,
                cost_usd=cost_usd,
            ),
            None,
        )

    async def pre_execute(
        self,
        tool: str,
        args: dict[str, Any],
        ctx: ToolContext,
        *,
        cost_usd: float = 0.0,
    ) -> tuple[ExecutionTicket | None, dict[str, Any] | None]:
        """Phase 1: run breakers, policy/taint checks, approval gate, and static taint commit.

        Returns ``(ticket, None)`` when execution is authorized. When blocked, raises
        ``ToolCurbError`` in ``on_deny="raise"`` mode or returns ``(None, blocked_payload)`` in
        ``on_deny="return_error"`` mode.
        """
        start_ns = time.perf_counter_ns()
        call = ToolCall(tool=tool, args=args, ctx=ctx)
        args_hash = canonical_call_hash(tool, args)

        if self._session_store is not None:
            return await self._pre_execute_with_session(
                call, args_hash, start_ns, cost_usd, self._session_store
            )

        breaker_decision = await self.breakers.check_pre_call(call, args_hash, cost_usd=cost_usd)
        if breaker_decision is not None:
            await self._emit_audit(call, breaker_decision, args_hash, start_ns, executed=False)
            return None, self._handle_block(breaker_decision, CircuitOpenError)

        decision, matched_rule = self.engine.evaluate(call)

        if decision.effect == Effect.DENY:
            await self.breakers.record_policy_outcome(ctx.session_id, allowed=False)
            await self._emit_audit(call, decision, args_hash, start_ns, executed=False)
            return None, self._handle_block(decision, PolicyDeniedError)

        if decision.effect == Effect.REQUIRE_APPROVAL:
            denied_reason = await self._request_approval(call, decision, matched_rule)
            if denied_reason is not None:
                denied = Decision(
                    effect=Effect.DENY,
                    rule_id=decision.rule_id,
                    reason=denied_reason,
                )
                await self.breakers.record_policy_outcome(ctx.session_id, allowed=False)
                await self._emit_audit(call, denied, args_hash, start_ns, executed=False)
                return None, self._handle_block(denied, ApprovalRejectedError)

            decision = Decision(
                effect=Effect.ALLOW,
                rule_id=decision.rule_id,
                reason=f"Approved by human reviewer ({decision.rule_id}).",
            )

        await self.breakers.record_policy_outcome(ctx.session_id, allowed=True)
        return (
            ExecutionTicket(
                call=call,
                decision=decision,
                args_hash=args_hash,
                start_ns=start_ns,
                cost_usd=cost_usd,
            ),
            None,
        )

    async def post_execute(
        self,
        ticket: ExecutionTicket,
        *,
        output: Any = None,
        error: BaseException | None = None,
        output_object_redactor: ObjectRedactor | None = None,
    ) -> Any:
        """Phase 2: record tool outcome, scrub output, commit dynamic taints, and emit audit."""
        if ticket.completed:
            raise RuntimeError("post_execute() has already been called for this ExecutionTicket.")
        ticket.completed = True

        call = ticket.call
        if error is not None:
            await self.breakers.record_outcome(call.tool, ok=False)
            await self._emit_audit(
                call,
                ticket.decision,
                ticket.args_hash,
                ticket.start_ns,
                executed=True,
                error=type(error).__name__,
                session_taints=ticket.session_taints,
                taints_added=ticket.taints_added,
            )
            return None

        await self.breakers.record_outcome(call.tool, ok=True)

        result = output
        output_redacted = False
        redacted_detectors: list[str] = []
        final_taints_added = list(ticket.taints_added)

        if self._uses_output_redaction:
            effective = self.engine.resolve_output_redaction(call.tool)
            if effective is not None and effective.enabled:
                redacted_val, redaction_info = redact_output_value(
                    result,
                    redact_keys=effective.redact_keys,
                    detectors=effective.detectors,
                    replacement=effective.replacement,
                    max_depth=effective.max_depth,
                    max_scan_chars=effective.max_scan_chars,
                    on_overflow=effective.on_overflow,
                    object_redactor=output_object_redactor,
                )
                redacted_detectors = list(redaction_info.matched_detectors)
                if redaction_info.overflowed and effective.on_overflow == "deny":
                    overflow_decision = Decision(
                        effect=Effect.DENY,
                        rule_id=None,
                        reason=(
                            f"Tool '{call.tool}' output exceeded output_redaction scan limits "
                            "and was blocked fail-closed."
                        ),
                    )
                    ticket.output_redacted = True
                    ticket.redacted_detectors = redacted_detectors
                    ticket.output_blocked = True
                    if self._session_store is not None:
                        async with self._get_session_lock(call.ctx.session_id):
                            await self.breakers.record_policy_outcome(
                                call.ctx.session_id, allowed=False
                            )
                    else:
                        await self.breakers.record_policy_outcome(
                            call.ctx.session_id, allowed=False
                        )
                    await self._emit_audit(
                        call,
                        overflow_decision,
                        ticket.args_hash,
                        ticket.start_ns,
                        executed=True,
                        session_taints=ticket.session_taints,
                        taints_added=final_taints_added,
                        output_redacted=True,
                        redacted_detectors=redacted_detectors,
                    )
                    return self._handle_block(overflow_decision, PolicyDeniedError)

                result = redacted_val
                output_redacted = redaction_info.redacted

                if (
                    output_redacted
                    and effective.taints_to_add
                    and self._session_store is not None
                ):
                    session_lock = self._get_session_lock(call.ctx.session_id)
                    async with session_lock:
                        pre_snap = await self._session_store.get_session_snapshot(
                            call.ctx.session_id
                        )
                        await self._session_store.add_session_taints(
                            call.ctx.session_id, effective.taints_to_add
                        )
                    newly_added = effective.taints_to_add - pre_snap.taints
                    if newly_added:
                        final_taints_added = sorted(set(final_taints_added) | newly_added)

        ticket.output_redacted = output_redacted
        ticket.redacted_detectors = redacted_detectors
        ticket.taints_added = final_taints_added

        await self._emit_audit(
            call,
            ticket.decision,
            ticket.args_hash,
            ticket.start_ns,
            executed=True,
            session_taints=ticket.session_taints,
            taints_added=final_taints_added,
            output_redacted=output_redacted,
            redacted_detectors=redacted_detectors,
        )
        return result

    async def execute(
        self,
        tool: str,
        args: dict[str, Any],
        ctx: ToolContext,
        handler: Callable[[dict[str, Any]], Any],
        *,
        cost_usd: float = 0.0,
        output_object_redactor: ObjectRedactor | None = None,
    ) -> Any:
        ticket, blocked = await self.pre_execute(tool, args, ctx, cost_usd=cost_usd)
        if ticket is None:
            return blocked

        try:
            result = handler(args)
            if inspect.isawaitable(result):
                result = await result
        except Exception as exc:
            await self.post_execute(ticket, error=exc)
            raise

        return await self.post_execute(
            ticket,
            output=result,
            output_object_redactor=output_object_redactor,
        )

    def protect(
        self, tool: str, *, cost_usd: float = 0.0
    ) -> Callable[[Callable[..., Any]], Callable[..., Awaitable[Any]]]:
        """Decorator wrapping an async or sync tool function with PolicyGuard."""

        def decorator(fn: Callable[..., Any]) -> Callable[..., Awaitable[Any]]:
            params = inspect.signature(fn).parameters
            accepts_ctx = "ctx" in params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )

            @functools.wraps(fn)
            async def wrapper(*, ctx: ToolContext, **kwargs: Any) -> Any:
                if not isinstance(ctx, ToolContext):
                    raise TypeError("Protected tool calls require keyword argument ctx=ToolContext")

                def _dispatch(a: dict[str, Any]) -> Any:
                    if accepts_ctx:
                        return fn(**a, ctx=ctx)
                    return fn(**a)

                return await self.execute(
                    tool=tool,
                    args=kwargs,
                    ctx=ctx,
                    handler=_dispatch,
                    cost_usd=cost_usd,
                )

            return wrapper

        return decorator
