from __future__ import annotations

from toolcurb.models import Decision


class PolicyConfigError(ValueError):
    """Raised when policy YAML or configuration is invalid."""


class ToolCurbError(Exception):
    """Base error raised when a tool invocation is blocked."""

    def __init__(self, decision: Decision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


class PolicyDeniedError(ToolCurbError):
    """Raised when deterministic policy evaluation denies a tool call."""


class CircuitOpenError(ToolCurbError):
    """Raised when a circuit breaker halts execution."""


class ApprovalRejectedError(ToolCurbError):
    """Raised when human approval is rejected, timed out, or unconfigured."""
