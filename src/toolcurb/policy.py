from __future__ import annotations

import fnmatch
import functools
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from toolcurb.exceptions import PolicyConfigError
from toolcurb.models import Decision, Effect, OnDenyMode, PredicateFn, SessionSnapshot, ToolCall
from toolcurb.predicates import SUPPORTED_OPERATORS, matches_when

TAG_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$")
TAG_SELECTOR_PREFIX = "tag:"
_EMPTY_SESSION_SNAPSHOT = SessionSnapshot()
_EMPTY_TAGS: frozenset[str] = frozenset()


def _validate_strict_str_list(
    values: list[Any] | None,
    *,
    field_name: str,
    is_tag: bool = False,
    reject_tag_prefix: bool = False,
) -> list[str] | None:
    if values is None:
        return None
    if len(values) == 0:
        raise ValueError(f"{field_name} must not be empty when specified")
    cleaned: list[str] = []
    for item in values:
        # Reject PyYAML bool/int coercion (e.g., unquoted yes/no/on/off).
        if not isinstance(item, str) or isinstance(item, bool):
            raise ValueError(f"{field_name} entries must be strings")
        if not item or item != item.strip():
            raise ValueError(
                f"{field_name} entries must not be blank or have surrounding whitespace"
            )
        if is_tag and not TAG_NAME_RE.match(item):
            raise ValueError(f"Invalid tag name {item!r} in {field_name}")
        if reject_tag_prefix and item.startswith(TAG_SELECTOR_PREFIX):
            raise ValueError(
                f"{field_name} does not support 'tag:' selectors ({item!r}); "
                "use has_any_taint, has_all_taints, or lacks_taints instead"
            )
        cleaned.append(item)
    return cleaned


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


class SessionCondition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    has_all_taints: list[str] | None = None
    has_any_taint: list[str] | None = None
    lacks_taints: list[str] | None = None
    after_tools: list[str] | None = None
    after_all_tools: list[str] | None = None
    not_after_tools: list[str] | None = None
    after_sequence: list[str] | None = None

    @field_validator("has_all_taints", "has_any_taint", "lacks_taints", mode="before")
    @classmethod
    def _check_taint_lists(cls, value: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, list):
            raise ValueError("taint condition must be a list of tag strings")
        return _validate_strict_str_list(value, field_name="taint list", is_tag=True)

    @field_validator(
        "after_tools", "after_all_tools", "not_after_tools", "after_sequence", mode="before"
    )
    @classmethod
    def _check_tool_lists(cls, value: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, list):
            raise ValueError("tool sequence condition must be a list of tool patterns")
        return _validate_strict_str_list(
            value, field_name="tool list", is_tag=False, reject_tag_prefix=True
        )

    @model_validator(mode="after")
    def _require_non_empty(self) -> SessionCondition:
        if not any(
            getattr(self, field_name) is not None
            for field_name in (
                "has_all_taints",
                "has_any_taint",
                "lacks_taints",
                "after_tools",
                "after_all_tools",
                "not_after_tools",
                "after_sequence",
            )
        ):
            raise ValueError("when_session must specify at least one condition")
        return self


class RuleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    description: str = ""
    effect: Effect
    tools: list[str] = Field(min_length=1)
    roles: list[str] | None = None
    envs: list[str] | None = None
    when: dict[str, dict[str, Any]] = Field(default_factory=dict)
    when_session: SessionCondition | None = None
    predicates: list[str] = Field(default_factory=list)
    approval: ApprovalConfig | None = None
    reason: str = ""

    @field_validator("tools", mode="before")
    @classmethod
    def _validate_tools_raw(cls, value: Any) -> Any:
        if not isinstance(value, list):
            raise ValueError("tools must be a non-empty list of tool patterns or tag selectors")
        return _validate_strict_str_list(value, field_name="tools", is_tag=False)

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

    version: Literal["0.1", "0.2"] = "0.2"
    defaults: DefaultsConfig = Field(default_factory=DefaultsConfig)
    circuit_breakers: CircuitBreakersConfig = Field(default_factory=CircuitBreakersConfig)
    tool_tags: dict[str, list[str]] = Field(default_factory=dict)
    session_history_limit: int = Field(default=1024, ge=1, le=100_000)
    rules: list[RuleConfig] = Field(default_factory=list)

    @property
    def uses_session_state(self) -> bool:
        return bool(self.tool_tags) or any(rule.when_session is not None for rule in self.rules)

    @field_validator("session_history_limit", mode="before")
    @classmethod
    def _validate_session_history_limit_raw(cls, value: Any) -> Any:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("session_history_limit must be an integer between 1 and 100000.")
        return value

    @field_validator("tool_tags", mode="before")
    @classmethod
    def _validate_tool_tags_raw(cls, value: Any) -> Any:
        if value is None:
            return {}
        if not isinstance(value, Mapping):
            raise ValueError("tool_tags must be a mapping of tool pattern to tag list.")
        validated: dict[str, list[str]] = {}
        for pattern, raw_tags in value.items():
            if not isinstance(pattern, str) or isinstance(pattern, bool):
                raise ValueError("tool_tags keys must be strings.")
            if not pattern or pattern != pattern.strip():
                raise ValueError("tool_tags keys must not be blank or have surrounding whitespace.")
            if pattern.startswith(TAG_SELECTOR_PREFIX):
                raise ValueError(
                    f"tool_tags key {pattern!r} must be a tool name or glob, not a 'tag:' selector."
                )
            if not isinstance(raw_tags, list):
                raise ValueError(f"tool_tags[{pattern!r}] must be a non-empty list of tag strings.")
            tags = _validate_strict_str_list(
                raw_tags, field_name=f"tool_tags[{pattern!r}]", is_tag=True
            )
            assert tags is not None
            validated[pattern] = tags
        return validated

    @model_validator(mode="after")
    def _validate_unique_rule_ids_and_tags(self) -> PolicyConfig:
        seen: set[str] = set()
        declared_tags = {tag for tags in self.tool_tags.values() for tag in tags}
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"Duplicate rule id: '{rule.id}'")
            seen.add(rule.id)

            for selector in rule.tools:
                if selector.startswith(TAG_SELECTOR_PREFIX):
                    tag_name = selector[len(TAG_SELECTOR_PREFIX) :]
                    if not tag_name or tag_name not in declared_tags:
                        raise ValueError(
                            f"Rule {rule.id!r} references undeclared tag {tag_name!r}"
                        )

            if rule.when_session is not None:
                for field_name in ("has_all_taints", "has_any_taint", "lacks_taints"):
                    tag_list = getattr(rule.when_session, field_name)
                    if tag_list is not None:
                        for tag_name in tag_list:
                            if tag_name not in declared_tags:
                                raise ValueError(
                                    f"Rule {rule.id!r} references undeclared tag {tag_name!r} "
                                    f"in when_session.{field_name}"
                                )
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


def _matches_subsequence(patterns: list[str], history: tuple[str, ...]) -> bool:
    idx = 0
    for executed_tool in history:
        if fnmatch.fnmatchcase(executed_tool, patterns[idx]):
            idx += 1
            if idx == len(patterns):
                return True
    return False


def _match_session(cond: SessionCondition, snap: SessionSnapshot, *, effect: Effect) -> bool:
    if cond.has_all_taints is not None and not all(t in snap.taints for t in cond.has_all_taints):
        return False
    if cond.has_any_taint is not None and not any(t in snap.taints for t in cond.has_any_taint):
        return False
    if cond.lacks_taints is not None and not all(t not in snap.taints for t in cond.lacks_taints):
        return False
    if cond.after_tools is not None and not any(
        fnmatch.fnmatchcase(seen, pat) for pat in cond.after_tools for seen in snap.seen_tools
    ):
        return False
    if cond.after_all_tools is not None and not all(
        any(fnmatch.fnmatchcase(seen, pat) for seen in snap.seen_tools)
        for pat in cond.after_all_tools
    ):
        return False
    if cond.not_after_tools is not None and any(
        fnmatch.fnmatchcase(seen, pat) for pat in cond.not_after_tools for seen in snap.seen_tools
    ):
        return False
    if cond.after_sequence is not None:
        if snap.history_truncated:
            # Fail closed on truncated history: deny/approval rules assume match, allow denies.
            if effect == Effect.ALLOW:
                return False
        elif not _matches_subsequence(cond.after_sequence, snap.tool_history):
            return False
    return True


def _tool_matches(rule_pattern: str, tool: str, call_tags: frozenset[str]) -> bool:
    if rule_pattern.startswith(TAG_SELECTOR_PREFIX):
        return rule_pattern[len(TAG_SELECTOR_PREFIX) :] in call_tags
    return fnmatch.fnmatchcase(tool, rule_pattern)


class PolicyEngine:
    def __init__(
        self,
        policy: PolicyConfig,
        predicates: Mapping[str, PredicateFn] | None = None,
    ) -> None:
        self.policy = policy
        self._predicates: dict[str, PredicateFn] = dict(predicates or {})

        compiled_tool_tags: tuple[tuple[str, frozenset[str]], ...] = tuple(
            (pattern, frozenset(tags)) for pattern, tags in policy.tool_tags.items()
        )
        if compiled_tool_tags:

            @functools.lru_cache(maxsize=1024)
            def _resolve_tags(tool: str) -> frozenset[str]:
                matched: set[str] = set()
                for pattern, tags in compiled_tool_tags:
                    if fnmatch.fnmatchcase(tool, pattern):
                        matched.update(tags)
                return frozenset(matched)

            self._resolve_tags_fn: Callable[[str], frozenset[str]] | None = _resolve_tags
        else:
            self._resolve_tags_fn = None

        for rule in policy.rules:
            for pred_name in rule.predicates:
                if pred_name not in self._predicates:
                    raise PolicyConfigError(
                        f"Rule '{rule.id}' references unregistered predicate '{pred_name}'"
                    )

    def resolve_tool_tags(self, tool: str) -> frozenset[str]:
        if self._resolve_tags_fn is None:
            return _EMPTY_TAGS
        return self._resolve_tags_fn(tool)

    def _rule_matches(
        self,
        rule: RuleConfig,
        call: ToolCall,
        call_tags: frozenset[str],
        session_state: SessionSnapshot,
    ) -> bool:
        if not any(_tool_matches(pattern, call.tool, call_tags) for pattern in rule.tools):
            return False
        if rule.roles is not None and call.ctx.actor_role not in rule.roles:
            return False
        if rule.envs is not None and call.ctx.env not in rule.envs:
            return False
        if rule.when_session is not None and not _match_session(
            rule.when_session, session_state, effect=rule.effect
        ):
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

    def evaluate(
        self,
        call: ToolCall,
        session_state: SessionSnapshot | None = None,
    ) -> tuple[Decision, RuleConfig | None]:
        snap = session_state if session_state is not None else _EMPTY_SESSION_SNAPSHOT
        call_tags = self.resolve_tool_tags(call.tool)
        matched_approval: RuleConfig | None = None
        matched_allow: RuleConfig | None = None

        for rule in self.policy.rules:
            if not self._rule_matches(rule, call, call_tags, snap):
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
