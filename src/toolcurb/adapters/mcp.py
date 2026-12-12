from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Protocol

from toolcurb.guard import PolicyGuard
from toolcurb.models import ToolContext

MCPToolHandler = Callable[[str, dict[str, Any]], Any]


class MCPClientSession(Protocol):
    """Duck-typed protocol matching ``mcp.ClientSession.call_tool``."""

    async def call_tool(
        self, name: str, arguments: dict[str, Any] | None = None
    ) -> Any: ...


def format_mcp_block_result(block_payload: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a PolicyGuard return_error payload into an MCP CallToolResult dict."""
    error_message = str(block_payload.get("error", "Tool execution blocked by policy."))
    return {
        "isError": True,
        "content": [{"type": "text", "text": error_message}],
        "structuredContent": dict(block_payload),
    }


class GuardedMCPSession:
    """Thin wrapper around an MCP client session that enforces PolicyGuard before dispatch."""

    def __init__(
        self,
        session: MCPClientSession,
        adapter: MCPToolGuard,
        default_ctx: ToolContext,
    ) -> None:
        self._session = session
        self._adapter = adapter
        self._default_ctx = default_ctx

    async def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        ctx: ToolContext | None = None,
        cost_usd: float | None = None,
    ) -> Any:
        return await self._adapter.call_tool(
            name=name,
            arguments=arguments,
            ctx=ctx or self._default_ctx,
            handler=self._session.call_tool,
            cost_usd=cost_usd,
        )


class MCPToolGuard:
    """Zero-dependency MCP tool-boundary adapter for PolicyGuard.

    Supports both client-side interception (``wrap_session``) and server-side tool
    dispatch (``call_tool`` / ``wrap_tool``) without importing third-party MCP packages.
    """

    def __init__(
        self,
        guard: PolicyGuard,
        *,
        tool_prefix: str = "",
        cost_by_tool: Mapping[str, float] | None = None,
        default_cost_usd: float = 0.0,
        mcp_error_format: bool = False,
    ) -> None:
        self.guard = guard
        self.tool_prefix = tool_prefix
        self._cost_by_tool = dict(cost_by_tool or {})
        self._default_cost_usd = default_cost_usd
        self._mcp_error_format = mcp_error_format

    def resolve_tool_name(self, name: str) -> str:
        """Apply optional prefix (e.g. 'mcp.') when mapping an MCP tool name to policy rules."""
        if self.tool_prefix and not name.startswith(self.tool_prefix):
            return f"{self.tool_prefix}{name}"
        return name

    def _resolve_cost(self, raw_name: str, policy_name: str, cost_usd: float | None) -> float:
        if cost_usd is not None:
            return cost_usd
        if policy_name in self._cost_by_tool:
            return self._cost_by_tool[policy_name]
        if raw_name in self._cost_by_tool:
            return self._cost_by_tool[raw_name]
        return self._default_cost_usd

    async def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None,
        ctx: ToolContext,
        handler: MCPToolHandler,
        *,
        cost_usd: float | None = None,
    ) -> Any:
        """Evaluate policy and circuit breakers before invoking an MCP tool handler."""
        policy_tool = self.resolve_tool_name(name)
        args = dict(arguments) if arguments is not None else {}
        resolved_cost = self._resolve_cost(name, policy_tool, cost_usd)
        handler_invoked = False

        def _dispatch(validated_args: dict[str, Any]) -> Any:
            nonlocal handler_invoked
            handler_invoked = True
            return handler(name, validated_args)

        result = await self.guard.execute(
            tool=policy_tool,
            args=args,
            ctx=ctx,
            handler=_dispatch,
            cost_usd=resolved_cost,
        )
        if (
            self._mcp_error_format
            and not handler_invoked
            and isinstance(result, Mapping)
            and result.get("blocked") is True
        ):
            return format_mcp_block_result(result)
        return result

    def wrap_session(
        self, session: MCPClientSession, ctx: ToolContext
    ) -> GuardedMCPSession:
        """Wrap an MCP ClientSession so every ``call_tool`` passes through PolicyGuard."""
        return GuardedMCPSession(session=session, adapter=self, default_ctx=ctx)

    def wrap_tool(
        self, name: str | None = None, *, cost_usd: float | None = None
    ) -> Callable[[Callable[..., Any]], Callable[..., Awaitable[Any]]]:
        """Decorator wrapping an MCP server tool function with prefix & MCP error handling."""

        def decorator(fn: Callable[..., Any]) -> Callable[..., Awaitable[Any]]:
            tool_name = name or fn.__name__
            params = inspect.signature(fn).parameters
            accepts_ctx = "ctx" in params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )

            @functools.wraps(fn)
            async def wrapper(*, ctx: ToolContext, **kwargs: Any) -> Any:
                if not isinstance(ctx, ToolContext):
                    raise TypeError("Guarded MCP tools require keyword argument ctx=ToolContext")

                def _invoke(_: str, validated_args: dict[str, Any]) -> Any:
                    if accepts_ctx:
                        return fn(**validated_args, ctx=ctx)
                    return fn(**validated_args)

                return await self.call_tool(
                    name=tool_name,
                    arguments=kwargs,
                    ctx=ctx,
                    handler=_invoke,
                    cost_usd=cost_usd,
                )

            return wrapper

        return decorator
