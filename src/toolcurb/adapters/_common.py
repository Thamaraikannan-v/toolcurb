from __future__ import annotations

import copy
import dataclasses
import importlib
import json
from collections.abc import Callable, Mapping
from typing import Any

from toolcurb.models import ToolContext

ContextResolver = Callable[[Any], ToolContext]


def require_optional_dependency(module_name: str, extra_name: str) -> Any:
    """Lazily import an optional framework module or raise a clear install hint."""
    try:
        return importlib.import_module(module_name)
    except ImportError as exc:
        raise ImportError(
            f"Optional dependency '{module_name}' is required for this adapter. "
            f"Install with: pip install toolcurb[{extra_name}]"
        ) from exc


def copy_with_updates(obj: Any, updates: Mapping[str, Any]) -> Any:
    """Return a non-mutating shallow copy of Pydantic, dataclass, or plain Python objects."""
    if hasattr(obj, "model_copy") and callable(obj.model_copy):
        return obj.model_copy(update=dict(updates))
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.replace(obj, **updates)
    cloned = copy.copy(obj)
    for attr, val in updates.items():
        setattr(cloned, attr, val)
    return cloned


def parse_tool_arguments(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Defensively normalize tool arguments from dict or JSON string; fail closed on invalid."""
    if raw is None:
        return {}, None
    if isinstance(raw, Mapping):
        return dict(raw), None
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return {}, None
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            return None, "Malformed JSON in tool arguments."
        if not isinstance(parsed, dict):
            return None, "Tool arguments JSON must decode to an object."
        return parsed, None
    return None, f"Unsupported tool arguments type: {type(raw).__name__}."


def serialize_for_model(value: Any) -> str:
    """Convert a redacted tool output into a deterministic string payload for the model."""
    if isinstance(value, str):
        return value
    return json.dumps(value, default=str)


def resolve_tool_name(name: str, prefix: str) -> str:
    if prefix and not name.startswith(prefix):
        return f"{prefix}{name}"
    return name


def resolve_cost(
    raw_name: str,
    policy_name: str,
    cost_by_tool: Mapping[str, float],
    default_cost_usd: float,
    override: float | None = None,
) -> float:
    if override is not None:
        return override
    if policy_name in cost_by_tool:
        return cost_by_tool[policy_name]
    if raw_name in cost_by_tool:
        return cost_by_tool[raw_name]
    return default_cost_usd
