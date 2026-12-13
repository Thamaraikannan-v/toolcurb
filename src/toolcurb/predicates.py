from __future__ import annotations

import math
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from toolcurb.models import Effect, ToolCall
from toolcurb.pii import BUILTIN_DETECTORS, scan_value_for_detectors

PII_OPERATORS: frozenset[str] = frozenset(BUILTIN_DETECTORS.keys())

SUPPORTED_OPERATORS: frozenset[str] = frozenset(
    {
        "eq",
        "neq",
        "lt",
        "lte",
        "gt",
        "gte",
        "in",
        "not_in",
        "matches",
        "host_in",
        "path_under",
        *PII_OPERATORS,
    }
)


def resolve_field(call: ToolCall, field_path: str) -> tuple[bool, Any]:
    """Resolve dotted paths like 'args.amount_usd' or 'ctx.tenant_id'."""
    parts = field_path.split(".")
    if len(parts) < 2:
        return False, None

    root_name, *rest = parts
    current: Any
    if root_name == "args":
        current = call.args
    elif root_name == "ctx":
        current = {
            "session_id": call.ctx.session_id,
            "actor_role": call.ctx.actor_role,
            "tenant_id": call.ctx.tenant_id,
            "env": call.ctx.env,
            "metadata": call.ctx.metadata,
        }
    else:
        return False, None

    for segment in rest:
        if isinstance(current, Mapping) and segment in current:
            current = current[segment]
        else:
            return False, None
    return True, current


def _as_finite_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    fval = float(value)
    return fval if math.isfinite(fval) else None


def _strict_eq(left: Any, right: Any) -> bool:
    if isinstance(left, bool) != isinstance(right, bool):
        return False
    return bool(left == right)


def _check_host_in(value: Any, allowed_hosts: list[str]) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if "\\" in value or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in value):
        return False

    try:
        parsed = urlsplit(value)
    except ValueError:
        return False

    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False

    hostname = parsed.hostname
    if not hostname or hostname.endswith("."):
        return False

    normalized_allowlist = {h.strip().lower() for h in allowed_hosts if h.strip()}
    return hostname.lower() in normalized_allowlist


def _check_path_under(value: Any, allowed_root: str) -> bool:
    if not isinstance(value, str) or not value or "\x00" in value:
        return False

    target_raw = Path(value)
    if not target_raw.is_absolute():
        return False

    try:
        resolved_base = Path(allowed_root).resolve(strict=False)
        resolved_target = target_raw.resolve(strict=False)
    except (OSError, RuntimeError):
        return False

    return resolved_target.is_relative_to(resolved_base)


def evaluate_operator(
    operator: str,
    value: Any,
    expected: Any,
    *,
    effect: Effect | None = None,
) -> bool:
    """Evaluate a single hardened predicate operator. Fails closed on type mismatches."""
    if operator == "eq":
        return _strict_eq(value, expected)
    if operator == "neq":
        return not _strict_eq(value, expected)

    if operator in {"lt", "lte", "gt", "gte"}:
        num = _as_finite_number(value)
        bound = _as_finite_number(expected)
        if num is None or bound is None:
            return False
        if operator == "lt":
            return num < bound
        if operator == "lte":
            return num <= bound
        if operator == "gt":
            return num > bound
        return num >= bound

    if operator in BUILTIN_DETECTORS:
        if not isinstance(expected, bool):
            return False
        if not isinstance(value, (str, Mapping, list, tuple)):
            return False
        detector = BUILTIN_DETECTORS[operator]
        scan = scan_value_for_detectors(value, [detector], unquote_urls=True)
        if scan.overflowed:
            if effect is None:
                return expected is True
            return effect != Effect.ALLOW
        return bool(scan.matched_detectors) is expected

    if operator == "in":
        if not isinstance(expected, list):
            return False
        return any(_strict_eq(value, item) for item in expected)

    if operator == "not_in":
        if not isinstance(expected, list):
            return False
        return not any(_strict_eq(value, item) for item in expected)

    if operator == "matches":
        if not isinstance(value, str) or not isinstance(expected, str):
            return False
        return re.search(expected, value) is not None

    if operator == "host_in":
        if not isinstance(expected, list):
            return False
        return _check_host_in(value, expected)

    if operator == "path_under":
        if not isinstance(expected, str):
            return False
        return _check_path_under(value, expected)

    return False


def matches_when(
    call: ToolCall,
    when: Mapping[str, Mapping[str, Any]],
    *,
    effect: Effect | None = None,
) -> bool:
    """Return True only if every field and operator constraint matches."""
    for field_path, checks in when.items():
        found, value = resolve_field(call, field_path)
        if not found:
            return False
        for operator, expected in checks.items():
            if not evaluate_operator(operator, value, expected, effect=effect):
                return False
    return True
