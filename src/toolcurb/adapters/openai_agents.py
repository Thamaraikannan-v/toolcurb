from __future__ import annotations

import importlib
import time
import warnings
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from toolcurb.adapters._common import (
    ContextResolver,
    copy_with_updates,
    parse_tool_arguments,
    require_optional_dependency,
    resolve_cost,
    resolve_tool_name,
    serialize_for_model,
)
from toolcurb.exceptions import ToolCurbError
from toolcurb.guard import ExecutionTicket, PolicyGuard, _BlockedResult
from toolcurb.models import OnDenyMode, ToolContext
from toolcurb.pii import redact_output_value

_INPUT_GUARDRAIL_NAME = "toolcurb_input"
_OUTPUT_GUARDRAIL_NAME = "toolcurb_output"


@dataclass(frozen=True)
class FallbackGuardrailOutput:
    """Duck-typed ToolGuardrailFunctionOutput used when openai-agents is not installed."""

    behavior: dict[str, Any]
    output_info: Any = None

    @classmethod
    def allow(cls, output_info: Any = None) -> FallbackGuardrailOutput:
        return cls(behavior={"type": "allow"}, output_info=output_info)

    @classmethod
    def reject_content(
        cls, message: str, output_info: Any = None
    ) -> FallbackGuardrailOutput:
        return cls(
            behavior={"type": "reject_content", "message": message},
            output_info=output_info,
        )

    @classmethod
    def raise_exception(cls, output_info: Any = None) -> FallbackGuardrailOutput:
        return cls(behavior={"type": "raise_exception"}, output_info=output_info)


@dataclass(frozen=True)
class _FallbackToolGuardrail:
    guardrail_function: Callable[[Any], Any]
    name: str
    _toolcurb_marker: str


def _try_import_agents() -> Any | None:
    try:
        return importlib.import_module("agents")
    except ImportError:
        return None


def _get_output_cls(explicit_cls: Any | None) -> Any:
    if explicit_cls is not None:
        return explicit_cls
    agents_mod = _try_import_agents()
    if agents_mod is not None and hasattr(agents_mod, "ToolGuardrailFunctionOutput"):
        return agents_mod.ToolGuardrailFunctionOutput
    return FallbackGuardrailOutput


def _extract_default_session_id(data: Any) -> str:
    ctx = getattr(data, "context", None)
    for candidate in (ctx, getattr(ctx, "context", None)):
        if candidate is None:
            continue
        if isinstance(candidate, Mapping):
            for key in ("session_id", "thread_id"):
                val = candidate.get(key)
                if val is not None and str(val).strip():
                    return str(val)
        else:
            for attr in ("session_id", "thread_id"):
                val = getattr(candidate, attr, None)
                if val is not None and str(val).strip():
                    return str(val)

    agent = getattr(data, "agent", None)
    if agent is not None:
        agent_name = getattr(agent, "name", None)
        return f"agent:{agent_name}" if agent_name else f"agent:{id(agent)}"
    return "default"


def _ticket_key(data: Any) -> tuple[str, Any]:
    ctx = getattr(data, "context", None)
    call_id = getattr(ctx, "tool_call_id", None)
    if call_id is not None and str(call_id).strip():
        return ("call_id", str(call_id))
    return ("ctx_id", id(ctx))


def _has_toolcurb_guardrail(guardrails: list[Any], marker: str, name: str) -> bool:
    for item in guardrails:
        if getattr(item, "_toolcurb_marker", None) == marker:
            return True
        if getattr(item, "name", None) == name:
            return True
    return False


class ToolCurbOpenAIAdapter:
    """OpenAI Agents SDK tool guardrail adapter powered by PolicyGuard's 2-phase seam."""

    def __init__(
        self,
        guard: PolicyGuard,
        *,
        context_resolver: ContextResolver | None = None,
        default_role: str = "agent",
        default_env: str = "prod",
        tool_prefix: str = "",
        cost_by_tool: Mapping[str, float] | None = None,
        default_cost_usd: float = 0.0,
        ticket_ttl_seconds: float = 600.0,
        max_pending_tickets: int = 4096,
        clock: Callable[[], float] = time.monotonic,
        output_cls: Any | None = None,
    ) -> None:
        self.guard = guard
        self._context_resolver = context_resolver
        self._default_role = default_role
        self._default_env = default_env
        self.tool_prefix = tool_prefix
        self._cost_by_tool = dict(cost_by_tool or {})
        self._default_cost_usd = default_cost_usd
        self._ticket_ttl_seconds = ticket_ttl_seconds
        self._max_pending_tickets = max_pending_tickets
        self._clock = clock
        self._output_cls = output_cls
        self._pending_tickets: OrderedDict[tuple[str, Any], tuple[float, ExecutionTicket]] = (
            OrderedDict()
        )
        self._adapter_marker = f"toolcurb:{id(self)}"

    def _resolve_context(self, data: Any) -> ToolContext:
        if self._context_resolver is not None:
            return self._context_resolver(data)
        return ToolContext(
            session_id=_extract_default_session_id(data),
            actor_role=self._default_role,
            env=self._default_env,
        )

    def _evict_expired_tickets(self, now: float) -> None:
        cutoff = now - self._ticket_ttl_seconds
        while self._pending_tickets:
            _, (ts, _) = next(iter(self._pending_tickets.items()))
            if ts < cutoff:
                self._pending_tickets.popitem(last=False)
            else:
                break
        while len(self._pending_tickets) >= self._max_pending_tickets:
            self._pending_tickets.popitem(last=False)

    def _stash_ticket(self, key: tuple[str, Any], ticket: ExecutionTicket) -> None:
        now = self._clock()
        self._evict_expired_tickets(now)
        self._pending_tickets[key] = (now, ticket)
        self._pending_tickets.move_to_end(key)

    def _pop_ticket(self, key: tuple[str, Any]) -> ExecutionTicket | None:
        entry = self._pending_tickets.pop(key, None)
        if entry is None:
            return None
        return entry[1]

    async def input_guardrail_fn(self, data: Any) -> Any:
        """Async function backing ToolInputGuardrail: runs PolicyGuard.pre_execute()."""
        output_cls = _get_output_cls(self._output_cls)
        sdk_ctx = getattr(data, "context", None)
        raw_name = getattr(sdk_ctx, "tool_name", None)
        if not isinstance(raw_name, str) or not raw_name:
            err_msg = "Missing tool_name on ToolInputGuardrailData.context."
            if self.guard.policy.defaults.on_deny == OnDenyMode.RETURN_ERROR:
                return output_cls.reject_content(
                    message=err_msg, output_info={"blocked": True, "error": err_msg}
                )
            return output_cls.raise_exception(output_info={"blocked": True, "error": err_msg})

        raw_args = getattr(sdk_ctx, "tool_arguments", None)
        parsed_args, parse_err = parse_tool_arguments(raw_args)
        if parse_err is not None or parsed_args is None:
            reason = parse_err or "Malformed tool arguments."
            info = {"blocked": True, "error": reason}
            if self.guard.policy.defaults.on_deny == OnDenyMode.RETURN_ERROR:
                return output_cls.reject_content(message=reason, output_info=info)
            return output_cls.raise_exception(output_info=info)

        policy_tool = resolve_tool_name(raw_name, self.tool_prefix)
        ctx = self._resolve_context(data)
        cost_usd = resolve_cost(
            raw_name,
            policy_tool,
            self._cost_by_tool,
            self._default_cost_usd,
        )

        try:
            ticket, blocked = await self.guard.pre_execute(
                tool=policy_tool,
                args=parsed_args,
                ctx=ctx,
                cost_usd=cost_usd,
            )
        except ToolCurbError as exc:
            return output_cls.raise_exception(
                output_info={
                    "blocked": True,
                    "error": exc.decision.reason,
                    "rule_id": exc.decision.rule_id,
                    "breaker_tripped": exc.decision.breaker_tripped,
                }
            )

        if ticket is None:
            assert blocked is not None
            return output_cls.reject_content(
                message=str(blocked["error"]),
                output_info=dict(blocked),
            )

        self._stash_ticket(_ticket_key(data), ticket)
        return output_cls.allow()

    async def output_guardrail_fn(self, data: Any) -> Any:
        """Async function backing ToolOutputGuardrail: runs PolicyGuard.post_execute()."""
        output_cls = _get_output_cls(self._output_cls)
        raw_output = getattr(data, "output", None)
        ticket = self._pop_ticket(_ticket_key(data))

        if ticket is None:
            # Standalone output guardrail fallback: still scrub output if configured.
            if self.guard.policy.uses_output_redaction:
                sdk_ctx = getattr(data, "context", None)
                raw_name = str(getattr(sdk_ctx, "tool_name", ""))
                policy_tool = resolve_tool_name(raw_name, self.tool_prefix)
                effective = self.guard.engine.resolve_output_redaction(policy_tool)
                if effective is not None and effective.enabled:
                    redacted_val, info = redact_output_value(
                        raw_output,
                        redact_keys=effective.redact_keys,
                        detectors=effective.detectors,
                        replacement=effective.replacement,
                        max_depth=effective.max_depth,
                        max_scan_chars=effective.max_scan_chars,
                        on_overflow=effective.on_overflow,
                    )
                    if info.overflowed and effective.on_overflow == "deny":
                        reason = (
                            f"Tool '{policy_tool}' output exceeded output_redaction scan limits "
                            "and was blocked fail-closed."
                        )
                        if self.guard.policy.defaults.on_deny == OnDenyMode.RETURN_ERROR:
                            return output_cls.reject_content(
                                message=reason, output_info={"blocked": True, "error": reason}
                            )
                        return output_cls.raise_exception(
                            output_info={"blocked": True, "error": reason}
                        )
                    if info.redacted:
                        return output_cls.reject_content(
                            message=serialize_for_model(redacted_val),
                            output_info={
                                "redacted": True,
                                "detectors": list(info.matched_detectors),
                            },
                        )
            return output_cls.allow()

        try:
            final_output = await self.guard.post_execute(ticket, output=raw_output)
        except ToolCurbError as exc:
            return output_cls.raise_exception(
                output_info={
                    "blocked": True,
                    "error": exc.decision.reason,
                    "rule_id": exc.decision.rule_id,
                    "breaker_tripped": exc.decision.breaker_tripped,
                }
            )

        if isinstance(final_output, _BlockedResult):
            return output_cls.reject_content(
                message=str(final_output["error"]),
                output_info=dict(final_output),
            )

        if ticket.output_redacted:
            return output_cls.reject_content(
                message=serialize_for_model(final_output),
                output_info={
                    "redacted": True,
                    "detectors": list(ticket.redacted_detectors),
                },
            )

        return output_cls.allow()

    def input_guardrail(self) -> Any:
        """Build a native OpenAI Agents SDK ``ToolInputGuardrail`` (requires ``openai-agents``)."""
        agents_mod = require_optional_dependency("agents", "openai-agents")
        guardrail = agents_mod.ToolInputGuardrail(
            guardrail_function=self.input_guardrail_fn,
            name=_INPUT_GUARDRAIL_NAME,
        )
        try:
            guardrail._toolcurb_marker = f"{self._adapter_marker}:in"
        except (AttributeError, TypeError):
            pass
        return guardrail

    def output_guardrail(self) -> Any:
        """Build a native OpenAI Agents SDK ``ToolOutputGuardrail`` (requires ``openai-agents``)."""
        agents_mod = require_optional_dependency("agents", "openai-agents")
        guardrail = agents_mod.ToolOutputGuardrail(
            guardrail_function=self.output_guardrail_fn,
            name=_OUTPUT_GUARDRAIL_NAME,
        )
        try:
            guardrail._toolcurb_marker = f"{self._adapter_marker}:out"
        except (AttributeError, TypeError):
            pass
        return guardrail

    def tool_guardrails(self) -> dict[str, list[Any]]:
        """Keyword arguments for ``@function_tool(**adapter.tool_guardrails())``."""
        return {
            "tool_input_guardrails": [self.input_guardrail()],
            "tool_output_guardrails": [self.output_guardrail()],
        }

    def _build_guardrail_pair(self) -> tuple[Any, Any]:
        agents_mod = _try_import_agents()
        if agents_mod is not None and hasattr(agents_mod, "ToolInputGuardrail"):
            return self.input_guardrail(), self.output_guardrail()
        return (
            _FallbackToolGuardrail(
                guardrail_function=self.input_guardrail_fn,
                name=_INPUT_GUARDRAIL_NAME,
                _toolcurb_marker=f"{self._adapter_marker}:in",
            ),
            _FallbackToolGuardrail(
                guardrail_function=self.output_guardrail_fn,
                name=_OUTPUT_GUARDRAIL_NAME,
                _toolcurb_marker=f"{self._adapter_marker}:out",
            ),
        )

    def guard_agent(self, agent: Any) -> Any:
        """Return a shallow-cloned Agent with toolcurb guardrails attached to all FunctionTools."""
        mcp_servers = getattr(agent, "mcp_servers", None)
        if mcp_servers:
            warnings.warn(
                "Agent has mcp_servers configured; guard_agent() only guards FunctionTools. "
                "Use ToolCurbFastMCPMiddleware or MCPToolGuard to protect MCP servers.",
                UserWarning,
                stacklevel=2,
            )

        tools = getattr(agent, "tools", None)
        if not tools:
            return copy_with_updates(agent, {})

        in_gr, out_gr = self._build_guardrail_pair()
        in_marker = f"{self._adapter_marker}:in"
        out_marker = f"{self._adapter_marker}:out"

        new_tools: list[Any] = []
        for tool in tools:
            if hasattr(tool, "tool_input_guardrails") and hasattr(tool, "tool_output_guardrails"):
                existing_in = list(getattr(tool, "tool_input_guardrails", None) or [])
                existing_out = list(getattr(tool, "tool_output_guardrails", None) or [])
                if not _has_toolcurb_guardrail(existing_in, in_marker, _INPUT_GUARDRAIL_NAME):
                    existing_in.append(in_gr)
                if not _has_toolcurb_guardrail(existing_out, out_marker, _OUTPUT_GUARDRAIL_NAME):
                    existing_out.append(out_gr)
                new_tools.append(
                    copy_with_updates(
                        tool,
                        {
                            "tool_input_guardrails": existing_in,
                            "tool_output_guardrails": existing_out,
                        },
                    )
                )
            else:
                new_tools.append(tool)

        return copy_with_updates(agent, {"tools": new_tools})
