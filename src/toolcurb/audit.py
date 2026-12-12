from __future__ import annotations

import json
import sys
from collections.abc import Awaitable, Iterable
from dataclasses import asdict
from pathlib import Path
from typing import Any, Protocol, TextIO

from toolcurb.models import AuditEvent

REDACTED_PLACEHOLDER = "[REDACTED]"


def redact_value(value: Any, redact_keys: Iterable[str]) -> Any:
    """Recursively mask dict entries whose key contains any configured sensitive keyword."""
    lowered = tuple(k.lower() for k in redact_keys if k)

    def _walk(obj: Any) -> Any:
        if isinstance(obj, dict):
            cleaned: dict[str, Any] = {}
            for key, val in obj.items():
                key_str = str(key).lower()
                if any(token in key_str for token in lowered):
                    cleaned[str(key)] = REDACTED_PLACEHOLDER
                else:
                    cleaned[str(key)] = _walk(val)
            return cleaned
        if isinstance(obj, list):
            return [_walk(item) for item in obj]
        if isinstance(obj, tuple):
            return [_walk(item) for item in obj]
        return obj

    return _walk(value)


class AuditSink(Protocol):
    def emit(self, event: AuditEvent) -> None | Awaitable[None]: ...


class JsonlAuditSink:
    def __init__(self, target: TextIO | str | Path = sys.stdout) -> None:
        self._target = target

    def emit(self, event: AuditEvent) -> None:
        line = json.dumps(asdict(event), default=str) + "\n"
        if isinstance(self._target, (str, Path)):
            with Path(self._target).open("a", encoding="utf-8") as fh:
                fh.write(line)
        else:
            self._target.write(line)
            self._target.flush()


class InMemoryAuditSink:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def emit(self, event: AuditEvent) -> None:
        self.events.append(event)
