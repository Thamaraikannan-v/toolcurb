from __future__ import annotations

import asyncio
import functools
import inspect
import time
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from toolcurb.audit import AuditSink, redact_value
from toolcurb.breakers import CircuitBreakerManager, InMemoryStore, StateStore, canonical_call_hash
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
    ToolCall,
    ToolContext,
)
from toolcurb.policy import PolicyConfig, PolicyEngine


class PolicyGuard:
    def __init__(
        self,
        policy: PolicyConfig,
        *,
        store: StateStore | None = None,
        approval_handler: ApprovalHandler | None = None,
        predicates: Mapping[str, PredicateFn] | None = None,
        audit_sink: AuditSink | None = None,
    ) -> None:
        self.policy = policy
        self.engine = PolicyEngine(policy, predicates=predicates)
        self.breakers = CircuitBreakerManager(policy.circuit_breakers, store or InMemoryStore())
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
        audit_sink: AuditSink | None = None,
    ) -> PolicyGuard:
        return cls(
            PolicyConfig.from_yaml_file(path),
            store=store,
            approval_handler=approval_handler,
            predicates=predicates,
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
        audit_sink: AuditSink | None = None,
    ) -> PolicyGuard:
        return cls(
            PolicyConfig.from_yaml_str(raw_yaml),
            store=store,
            approval_handler=approval_handler,
            predicates=predicates,
            audit_sink=audit_sink,
        )

    async def evaluate(self, tool: str, args: dict[str, Any], ctx: ToolContext) -> Decision:
        """Dry-run policy evaluation without mutating circuit-breaker counters."""
        decision, _ = self.engine.evaluate(ToolCall(tool=tool, args=args, ctx=ctx))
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
        )
        res = self._audit_sink.emit(event)
        if inspect.isawaitable(res):
            await res

    def _handle_block(self, decision: Decision, exc_cls: type[ToolCurbError]) -> dict[str, Any]:
        if self.policy.defaults.on_deny == OnDenyMode.RETURN_ERROR:
            return {
                "blocked": True,
                "error": decision.reason,
                "rule_id": decision.rule_id,
                "breaker_tripped": decision.breaker_tripped,
            }
        raise exc_cls(decision)

    async def execute(
        self,
        tool: str,
        args: dict[str, Any],
        ctx: ToolContext,
        handler: Callable[[dict[str, Any]], Any],
        *,
        cost_usd: float = 0.0,
    ) -> Any:
        start_ns = time.perf_counter_ns()
        call = ToolCall(tool=tool, args=args, ctx=ctx)
        args_hash = canonical_call_hash(tool, args)

        breaker_decision = await self.breakers.check_pre_call(call, args_hash, cost_usd=cost_usd)
        if breaker_decision is not None:
            await self._emit_audit(call, breaker_decision, args_hash, start_ns, executed=False)
            return self._handle_block(breaker_decision, CircuitOpenError)

        decision, matched_rule = self.engine.evaluate(call)

        if decision.effect == Effect.DENY:
            await self._emit_audit(call, decision, args_hash, start_ns, executed=False)
            return self._handle_block(decision, PolicyDeniedError)

        if decision.effect == Effect.REQUIRE_APPROVAL:
            if self._approval_handler is None:
                denied = Decision(
                    effect=Effect.DENY,
                    rule_id=decision.rule_id,
                    reason="Approval required but no approval_handler is configured.",
                )
                await self._emit_audit(call, denied, args_hash, start_ns, executed=False)
                return self._handle_block(denied, ApprovalRejectedError)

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
                denied = Decision(
                    effect=Effect.DENY,
                    rule_id=decision.rule_id,
                    reason=f"Approval timed out after {timeout_s}s.",
                )
                await self._emit_audit(call, denied, args_hash, start_ns, executed=False)
                return self._handle_block(denied, ApprovalRejectedError)
            except Exception as exc:
                denied = Decision(
                    effect=Effect.DENY,
                    rule_id=decision.rule_id,
                    reason=f"Approval handler error: {type(exc).__name__}.",
                )
                await self._emit_audit(call, denied, args_hash, start_ns, executed=False)
                return self._handle_block(denied, ApprovalRejectedError)

            if approved is not True:
                denied = Decision(
                    effect=Effect.DENY,
                    rule_id=decision.rule_id,
                    reason="Human reviewer rejected tool execution.",
                )
                await self._emit_audit(call, denied, args_hash, start_ns, executed=False)
                return self._handle_block(denied, ApprovalRejectedError)

            decision = Decision(
                effect=Effect.ALLOW,
                rule_id=decision.rule_id,
                reason=f"Approved by human reviewer ({decision.rule_id}).",
            )

        try:
            result = handler(args)
            if inspect.isawaitable(result):
                result = await result
        except Exception as exc:
            await self.breakers.record_outcome(tool, ok=False)
            await self._emit_audit(
                call, decision, args_hash, start_ns, executed=True, error=type(exc).__name__
            )
            raise

        await self.breakers.record_outcome(tool, ok=True)
        await self._emit_audit(call, decision, args_hash, start_ns, executed=True)
        return result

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
