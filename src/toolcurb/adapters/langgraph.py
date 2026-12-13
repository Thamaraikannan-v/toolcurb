from __future__ import annotations

import asyncio
import importlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from toolcurb.adapters._common import (
    ContextResolver,
    copy_with_updates,
    parse_tool_arguments,
    resolve_cost,
    resolve_tool_name,
)
from toolcurb.exceptions import PolicyDeniedError
from toolcurb.guard import PolicyGuard, _BlockedResult
from toolcurb.models import Decision, Effect, OnDenyMode, ToolContext


@dataclass(frozen=True)
class FallbackToolMessage:
    """Duck-typed ToolMessage fallback used when langchain_core is not installed."""

    content: Any
    tool_call_id: str
    name: str
    status: str = "error"


def _is_tool_message_like(obj: Any) -> bool:
    return (
        not isinstance(obj, Mapping)
        and hasattr(obj, "tool_call_id")
        and hasattr(obj, "content")
    )


def _is_command_like(obj: Any) -> bool:
    return (
        not isinstance(obj, Mapping)
        and hasattr(obj, "update")
        and (
            hasattr(obj, "goto")
            or hasattr(obj, "graph")
            or type(obj).__name__ == "Command"
        )
    )


def redact_langgraph_object(obj: Any, walk: Callable[[Any], Any]) -> tuple[Any, bool]:
    """Non-mutating object redactor for LangGraph ToolMessage and Command outputs."""
    if _is_tool_message_like(obj):
        updates: dict[str, Any] = {"content": walk(obj.content)}
        artifact = getattr(obj, "artifact", None)
        if artifact is not None:
            updates["artifact"] = walk(artifact)
        return copy_with_updates(obj, updates), True

    if _is_command_like(obj):
        update = getattr(obj, "update", None)
        if isinstance(update, Mapping) and "messages" in update:
            new_update = dict(update)
            new_update["messages"] = walk(update["messages"])
            return copy_with_updates(obj, {"update": new_update}), True
        return obj, True

    return obj, False


def _extract_thread_id(request: Any) -> str:
    for container in (getattr(request, "runtime", None), request):
        if container is None:
            continue
        config = getattr(container, "config", None)
        if isinstance(config, Mapping):
            configurable = config.get("configurable")
            if isinstance(configurable, Mapping):
                thread_id = configurable.get("thread_id")
                if thread_id is not None and str(thread_id).strip():
                    return str(thread_id)
    return "default"


class ToolCurbLangGraphAdapter:
    """Zero-core-dependency LangGraph ToolNode and LangChain AgentMiddleware adapter."""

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
        tool_message_factory: Callable[..., Any] | None = None,
    ) -> None:
        self.guard = guard
        self._context_resolver = context_resolver
        self._default_role = default_role
        self._default_env = default_env
        self.tool_prefix = tool_prefix
        self._cost_by_tool = dict(cost_by_tool or {})
        self._default_cost_usd = default_cost_usd
        self._tool_message_factory = tool_message_factory

    def _resolve_context(self, request: Any) -> ToolContext:
        if self._context_resolver is not None:
            return self._context_resolver(request)
        return ToolContext(
            session_id=_extract_thread_id(request),
            actor_role=self._default_role,
            env=self._default_env,
        )

    def _build_error_message(self, *, content: str, tool_call_id: str, name: str) -> Any:
        if self._tool_message_factory is not None:
            return self._tool_message_factory(
                content=content,
                tool_call_id=tool_call_id,
                name=name,
                status="error",
            )
        try:
            messages_mod = importlib.import_module("langchain_core.messages")
            tool_msg_cls = messages_mod.ToolMessage
        except ImportError:
            return FallbackToolMessage(
                content=content,
                tool_call_id=tool_call_id,
                name=name,
                status="error",
            )
        return tool_msg_cls(
            content=content,
            tool_call_id=tool_call_id,
            name=name,
            status="error",
        )

    async def awrap_tool_call(
        self,
        request: Any,
        handler: Callable[[Any], Any],
    ) -> Any:
        """Async ToolNode / AgentMiddleware interceptor guarding tool inputs and outputs."""
        tool_call = getattr(request, "tool_call", None)
        if not isinstance(tool_call, Mapping) or "name" not in tool_call:
            raise TypeError(
                "LangGraph ToolCallRequest must expose a mapping 'tool_call' with 'name'."
            )

        raw_name = str(tool_call["name"])
        call_id = str(tool_call.get("id", ""))
        policy_tool = resolve_tool_name(raw_name, self.tool_prefix)
        ctx = self._resolve_context(request)

        parsed_args, parse_err = parse_tool_arguments(tool_call.get("args"))
        if parse_err is not None or parsed_args is None:
            reason = parse_err or "Invalid tool arguments."
            if self.guard.policy.defaults.on_deny == OnDenyMode.RETURN_ERROR:
                return self._build_error_message(
                    content=reason,
                    tool_call_id=call_id,
                    name=raw_name,
                )
            raise PolicyDeniedError(Decision(effect=Effect.DENY, rule_id=None, reason=reason))

        cost_usd = resolve_cost(
            raw_name,
            policy_tool,
            self._cost_by_tool,
            self._default_cost_usd,
        )

        def _dispatch(_: dict[str, Any]) -> Any:
            return handler(request)

        result = await self.guard.execute(
            tool=policy_tool,
            args=parsed_args,
            ctx=ctx,
            handler=_dispatch,
            cost_usd=cost_usd,
            output_object_redactor=redact_langgraph_object,
        )
        if isinstance(result, _BlockedResult):
            return self._build_error_message(
                content=str(result["error"]),
                tool_call_id=call_id,
                name=raw_name,
            )
        return result

    def wrap_tool_call(
        self,
        request: Any,
        handler: Callable[[Any], Any],
    ) -> Any:
        """Sync ToolNode interceptor; raises clearly if invoked inside a running event loop."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.awrap_tool_call(request, handler))
        raise RuntimeError(
            "ToolCurbLangGraphAdapter.wrap_tool_call() cannot be called inside an already "
            "running asyncio event loop; attach awrap_tool_call instead."
        )
