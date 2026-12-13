from __future__ import annotations

import fnmatch
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from toolcurb.exceptions import PolicyConfigError
from toolcurb.models import Decision, Effect, OnDenyMode, PredicateFn, ToolCall
from toolcurb.predicates import SUPPORTED_OPERATORS, matches_when


class LoopDetectionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    window_size: int = Field(default=8, ge=1)
    max_identical_calls: int = Field(default=3, ge=1)


class ToolFailureBreakerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consecutive_errors: int = Field(default=4, ge=1)
    cooldown_seconds: float = Field(default=60.0, gt=0)


class CircuitBreakersConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_calls_per_run: int = Field(default=25, ge=1)
    max_cost_usd_per_run: float = Field(default=2.0, gt=0)
    max_calls_per_tool: dict[str, int] = Field(default_factory=dict)
    max_consecutive_denials: int | None = Field(default=None, ge=1)
    loop_detection: LoopDetectionConfig = Field(default_factory=LoopDetectionConfig)
    tool_failure_breaker: ToolFailureBreakerConfig = Field(
        default_factory=ToolFailureBreakerConfig
    )

    @field_validator("max_consecutive_denials", mode="before")
    @classmethod
    def _validate_max_consecutive_denials_raw(cls, value: Any) -> Any:
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
            raise ValueError("max_consecutive_denials must be an integer >= 1.")
        return value

    @field_validator("max_calls_per_tool", mode="before")
    @classmethod
    def _validate_max_calls_per_tool_raw(cls, value: Any) -> Any:
        if value is None:
            return {}
        if not isinstance(value, Mapping):
            raise ValueError(
                "max_calls_per_tool must be a mapping of tool pattern to integer >= 1."
            )
        validated: dict[str, int] = {}
        for pattern, limit in value.items():
            if not isinstance(pattern, str) or not pattern.strip():
                raise ValueError("max_calls_per_tool keys must be non-empty tool patterns.")
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
                raise ValueError(
                    f"max_calls_per_tool limit for '{pattern}' must be an integer >= 1."
                )
            validated[pattern] = limit
        return validated


class DefaultsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    effect: Effect = Effect.DENY
    on_deny: OnDenyMode = OnDenyMode.RAISE
    redact_args: list[str] = Field(
        default_factory=lambda: ["api_key", "password", "token", "secret", "authorization"]
    )


class ApprovalConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timeout_seconds: float = Field(default=300.0, gt=0)
    channel: str = "default"


class RuleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    description: str = ""
    effect: Effect
    tools: list[str] = Field(min_length=1)
    roles: list[str] | None = None
    envs: list[str] | None = None
    when: dict[str, dict[str, Any]] = Field(default_factory=dict)
    predicates: list[str] = Field(default_factory=list)
    approval: ApprovalConfig | None = None
    reason: str = ""

    @model_validator(mode="after")
    def _validate_when_operators(self) -> RuleConfig:
        for field_path, checks in self.when.items():
            if not checks:
                raise ValueError(f"Rule '{self.id}': empty predicate map for '{field_path}'")
            for op, expected in checks.items():
                if op not in SUPPORTED_OPERATORS:
                    raise ValueError(f"Rule '{self.id}': unsupported operator '{op}'")
                if op == "matches":
                    if not isinstance(expected, str):
                        raise ValueError(f"Rule '{self.id}': 'matches' expects a regex string")
                    try:
                        re.compile(expected)
                    except re.error as exc:
                        raise ValueError(
                            f"Rule '{self.id}': invalid regex for '{field_path}': {exc}"
                        ) from exc
        return self


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal["0.1"] = "0.1"
    defaults: DefaultsConfig = Field(default_factory=DefaultsConfig)
    circuit_breakers: CircuitBreakersConfig = Field(default_factory=CircuitBreakersConfig)
    rules: list[RuleConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_unique_rule_ids(self) -> PolicyConfig:
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"Duplicate rule id: '{rule.id}'")
            seen.add(rule.id)
        return self

    @classmethod
    def from_yaml_str(cls, raw_yaml: str) -> PolicyConfig:
        try:
            data = yaml.safe_load(raw_yaml)
        except yaml.YAMLError as exc:
            raise PolicyConfigError(f"Invalid YAML syntax: {exc}") from exc
        if not isinstance(data, dict):
            raise PolicyConfigError("Policy YAML root must be a mapping.")
        return cls.from_dict(data)

    @classmethod
    def from_yaml_file(cls, path: str | Path) -> PolicyConfig:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            raise PolicyConfigError(f"Failed to read policy file '{path}': {exc}") from exc
        return cls.from_yaml_str(text)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PolicyConfig:
        try:
            return cls.model_validate(data)
        except ValidationError as exc:
            raise PolicyConfigError(f"Policy validation failed: {exc}") from exc


class PolicyEngine:
    def __init__(
        self,
        policy: PolicyConfig,
        predicates: Mapping[str, PredicateFn] | None = None,
    ) -> None:
        self.policy = policy
        self._predicates: dict[str, PredicateFn] = dict(predicates or {})

        for rule in policy.rules:
            for pred_name in rule.predicates:
                if pred_name not in self._predicates:
                    raise PolicyConfigError(
                        f"Rule '{rule.id}' references unregistered predicate '{pred_name}'"
                    )

    def _rule_matches(self, rule: RuleConfig, call: ToolCall) -> bool:
        if not any(fnmatch.fnmatchcase(call.tool, pattern) for pattern in rule.tools):
            return False
        if rule.roles is not None and call.ctx.actor_role not in rule.roles:
            return False
        if rule.envs is not None and call.ctx.env not in rule.envs:
            return False
        if rule.when and not matches_when(call, rule.when):
            return False
        for pred_name in rule.predicates:
            try:
                if self._predicates[pred_name](call) is not True:
                    return False
            except Exception:
                # Fail closed if a custom predicate raises unexpectedly.
                return False
        return True

    def evaluate(self, call: ToolCall) -> tuple[Decision, RuleConfig | None]:
        matched_approval: RuleConfig | None = None
        matched_allow: RuleConfig | None = None

        for rule in self.policy.rules:
            if not self._rule_matches(rule, call):
                continue

            if rule.effect == Effect.DENY:
                return (
                    Decision(
                        effect=Effect.DENY,
                        rule_id=rule.id,
                        reason=rule.reason or f"Denied by rule '{rule.id}'.",
                    ),
                    rule,
                )
            if rule.effect == Effect.REQUIRE_APPROVAL and matched_approval is None:
                matched_approval = rule
            elif rule.effect == Effect.ALLOW and matched_allow is None:
                matched_allow = rule

        if matched_approval is not None:
            return (
                Decision(
                    effect=Effect.REQUIRE_APPROVAL,
                    rule_id=matched_approval.id,
                    reason=matched_approval.reason
                    or f"Human approval required by rule '{matched_approval.id}'.",
                ),
                matched_approval,
            )

        if matched_allow is not None:
            return (
                Decision(
                    effect=Effect.ALLOW,
                    rule_id=matched_allow.id,
                    reason=matched_allow.reason or f"Allowed by rule '{matched_allow.id}'.",
                ),
                matched_allow,
            )

        default_effect = self.policy.defaults.effect
        return (
            Decision(
                effect=default_effect,
                rule_id=None,
                reason=f"No matching rule; default policy '{default_effect.value}' applied.",
            ),
            None,
        )
