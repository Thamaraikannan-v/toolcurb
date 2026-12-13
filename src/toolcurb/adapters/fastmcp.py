from __future__ import annotations

import importlib
import json
from collections.abc import Awaitable, Callable, Mapping
from typing import TYPE_CHECKING, Any

from toolcurb.adapters._common import (
    ContextResolver,
    copy_with_updates,
    parse_tool_arguments,
    resolve_cost,
    resolve_tool_name,
)
from toolcurb.exceptions import ToolCurbError
from toolcurb.guard import PolicyGuard, _BlockedResult
from toolcurb.models import ToolContext


class FastMCPToolError(Exception):
    """Fallback ToolError raised when fastmcp is not installed."""


def _make_fastmcp_tool_error(reason: str) -> Exception:
    try:
        exc_mod = importlib.import_module("fastmcp.exceptions")
        tool_error_cls = exc_mod.ToolError
        return tool_error_cls(reason)  # type: ignore[no-any-return]
    except ImportError:
        return FastMCPToolError(reason)


def _load_fastmcp_middleware_base() -> type[Any]:
    try:
        mod = importlib.import_module("fastmcp.server.middleware")
        base = getattr(mod, "Middleware", None)
        if isinstance(base, type):
            return base
    except ImportError:
        pass

    class _FallbackMiddleware:
        async def __call__(self, context: Any, call_next: Any) -> Any:
            return await call_next(context)

    return _FallbackMiddleware


if TYPE_CHECKING:

    class _FastMCPMiddlewareBase:
        async def __call__(self, context: Any, call_next: Any) -> Any: ...
else:
    _FastMCPMiddlewareBase = _load_fastmcp_middleware_base()


def _is_text_content(obj: Any) -> bool:
    return getattr(obj, "type", None) == "text" and isinstance(getattr(obj, "text", None), str)


def redact_fastmcp_object(obj: Any, walk: Callable[[Any], Any]) -> tuple[Any, bool]:
    """Non-mutating redactor for FastMCP ToolResult (content + structured_content) & TextContent."""
    if _is_text_content(obj):
        return copy_with_updates(obj, {"text": walk(obj.text)}), True

    has_content = hasattr(obj, "content") and isinstance(
        getattr(obj, "content", None), (list, tuple)
    )
    has_structured = hasattr(obj, "structured_content") or hasattr(obj, "structuredContent")
    if not (has_content or has_structured):
        return obj, False

    updates: dict[str, Any] = {}
    structured_attr = (
        "structured_content" if hasattr(obj, "structured_content") else "structuredContent"
    )
    orig_structured = getattr(obj, structured_attr, None) if has_structured else None
    new_structured: Any = None
    if orig_structured is not None:
        new_structured = walk(orig_structured)
        updates[structured_attr] = new_structured

    if has_content:
        orig_content = obj.content
        synced_json = False
        if (
            orig_structured is not None
            and len(orig_content) == 1
            and _is_text_content(orig_content[0])
        ):
            try:
                parsed_text = json.loads(orig_content[0].text)
            except (TypeError, json.JSONDecodeError):
                parsed_text = None
            if parsed_text == orig_structured:
                synced_item = copy_with_updates(
                    orig_content[0],
                    {"text": json.dumps(new_structured, default=str)},
                )
                updates["content"] = (
                    (synced_item,) if isinstance(orig_content, tuple) else [synced_item]
                )
                synced_json = True
        if not synced_json:
            updates["content"] = walk(orig_content)

    return copy_with_updates(obj, updates), True


def _extract_fastmcp_session_id(context: Any) -> str:
    fm_ctx = getattr(context, "fastmcp_context", None)
    if fm_ctx is not None:
        # FastMCP 4.x (2026-07-28 stateless protocol) generates a new session_id UUID per request;
        # prefer _session_scope_key() when available so cross-turn taints and caps stay scoped to
        # the same client/user across requests, falling back to session_id on legacy transports.
        scope_key_fn = getattr(fm_ctx, "_session_scope_key", None)
        if callable(scope_key_fn):
            try:
                scope_key = scope_key_fn()
                if scope_key is not None and str(scope_key).strip():
                    return str(scope_key)
            except Exception:
                return "default"
        try:
            session_id = getattr(fm_ctx, "session_id", None)
            if session_id is not None and str(session_id).strip():
                return str(session_id)
        except Exception:
            # FastMCP raises if fastmcp_context.session_id is read outside an active request.
            return "default"
    return "default"


class ToolCurbFastMCPMiddleware(_FastMCPMiddlewareBase):
    """FastMCP server Middleware enforcing PolicyGuard on every tools/call invocation.

    Note: FastMCP middleware state does not automatically cross mounted child-server boundaries,
    whereas sharing a single ``PolicyGuard`` instance across middleware keeps session taints and
    circuit breakers centralized by ``session_id``.
    """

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
        convert_errors_to_tool_error: bool = True,
    ) -> None:
        super().__init__()
        self.guard = guard
        self._context_resolver = context_resolver
        self._default_role = default_role
        self._default_env = default_env
        self.tool_prefix = tool_prefix
        self._cost_by_tool = dict(cost_by_tool or {})
        self._default_cost_usd = default_cost_usd
        self._convert_errors_to_tool_error = convert_errors_to_tool_error

    def _resolve_context(self, context: Any) -> ToolContext:
        if self._context_resolver is not None:
            return self._context_resolver(context)
        return ToolContext(
            session_id=_extract_fastmcp_session_id(context),
            actor_role=self._default_role,
            env=self._default_env,
        )

    async def on_call_tool(
        self,
        context: Any,
        call_next: Callable[[Any], Awaitable[Any]],
    ) -> Any:
        message = getattr(context, "message", None)
        raw_name = getattr(message, "name", None)
        if not isinstance(raw_name, str) or not raw_name:
            raise TypeError("FastMCP MiddlewareContext.message must expose a non-empty 'name'.")

        raw_args = getattr(message, "arguments", None)
        parsed_args, parse_err = parse_tool_arguments(raw_args)
        if parse_err is not None or parsed_args is None:
            raise _make_fastmcp_tool_error(parse_err or "Invalid tool arguments.")

        policy_tool = resolve_tool_name(raw_name, self.tool_prefix)
        ctx = self._resolve_context(context)
        cost_usd = resolve_cost(
            raw_name,
            policy_tool,
            self._cost_by_tool,
            self._default_cost_usd,
        )

        async def _dispatch(_: dict[str, Any]) -> Any:
            return await call_next(context)

        try:
            result = await self.guard.execute(
                tool=policy_tool,
                args=parsed_args,
                ctx=ctx,
                handler=_dispatch,
                cost_usd=cost_usd,
                output_object_redactor=redact_fastmcp_object,
            )
        except ToolCurbError as exc:
            if self._convert_errors_to_tool_error:
                raise _make_fastmcp_tool_error(exc.decision.reason) from exc
            raise

        if isinstance(result, _BlockedResult):
            raise _make_fastmcp_tool_error(str(result["error"]))
        return result
