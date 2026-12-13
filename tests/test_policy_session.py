from __future__ import annotations

import pytest
from pydantic import ValidationError

from toolcurb import (
    Effect,
    PolicyConfig,
    PolicyConfigError,
    PolicyEngine,
    SessionSnapshot,
    ToolCall,
    ToolContext,
)


def _ctx(session_id: str = "s1", role: str = "support_agent") -> ToolContext:
    return ToolContext(session_id=session_id, actor_role=role, tenant_id="acme")


def test_v01_config_still_valid_without_session_fields() -> None:
    policy = PolicyConfig.from_yaml_str(
        """
version: "0.1"
defaults:
  effect: deny
rules:
  - id: allow-read
    effect: allow
    tools: ["docs.search"]
"""
    )
    assert policy.version == "0.1"
    assert policy.uses_session_state is False
    assert policy.tool_tags == {}


def test_undeclared_tag_in_tools_rejected() -> None:
    raw = {
        "version": "0.2",
        "tool_tags": {"http_fetch": ["external_egress"]},
        "rules": [
            {
                "id": "bad-tag-selector",
                "effect": "deny",
                "tools": ["tag:typo"],
            }
        ],
    }
    with pytest.raises(ValidationError, match="undeclared tag 'typo'"):
        PolicyConfig.model_validate(raw)
    with pytest.raises(PolicyConfigError, match="undeclared tag 'typo'"):
        PolicyConfig.from_dict(raw)


@pytest.mark.parametrize("field_name", ["has_all_taints", "has_any_taint", "lacks_taints"])
def test_undeclared_tag_in_when_session_rejected(field_name: str) -> None:
    raw = {
        "version": "0.2",
        "tool_tags": {"get_ticket": ["untrusted_input"]},
        "rules": [
            {
                "id": "bad-session-tag",
                "effect": "deny",
                "tools": ["http_fetch"],
                "when_session": {field_name: ["untrusted_inputs"]},
            }
        ],
    }
    with pytest.raises(ValidationError, match="undeclared tag 'untrusted_inputs'"):
        PolicyConfig.model_validate(raw)
    with pytest.raises(PolicyConfigError, match="undeclared tag 'untrusted_inputs'"):
        PolicyConfig.from_dict(raw)


def test_empty_when_session_rejected() -> None:
    raw = {
        "version": "0.2",
        "rules": [
            {
                "id": "empty-cond",
                "effect": "deny",
                "tools": ["http_fetch"],
                "when_session": {},
            }
        ],
    }
    with pytest.raises(ValidationError, match="at least one condition"):
        PolicyConfig.model_validate(raw)
    with pytest.raises(PolicyConfigError):
        PolicyConfig.from_dict(raw)


@pytest.mark.parametrize(
    "raw_yaml",
    [
        # Unquoted YAML 1.1 booleans / ints in tool_tags
        """
version: "0.2"
tool_tags:
  get_ticket: [true]
""",
        """
version: "0.2"
tool_tags:
  get_ticket: [123]
""",
        # Unquoted boolean in when_session taint list
        """
version: "0.2"
tool_tags:
  get_ticket: ["untrusted_input"]
rules:
  - id: r1
    effect: deny
    tools: ["http_fetch"]
    when_session:
      has_any_taint: [false]
""",
        # Unquoted boolean or int in when_session tool list
        """
version: "0.2"
rules:
  - id: r1
    effect: deny
    tools: ["db_query"]
    when_session:
      after_sequence: [true, "get_ticket"]
""",
        """
version: "0.2"
rules:
  - id: r1
    effect: deny
    tools: [123]
""",
        # Invalid tag name characters / blank / surrounding whitespace
        """
version: "0.2"
tool_tags:
  get_ticket: [" untrusted_input "]
""",
        """
version: "0.2"
tool_tags:
  get_ticket: ["123bad"]
""",
    ],
)
def test_yaml_bool_coercion_rejected_in_tags_and_tools(raw_yaml: str) -> None:
    with pytest.raises(PolicyConfigError):
        PolicyConfig.from_yaml_str(raw_yaml)


def test_tag_prefix_rejected_in_tool_tags_keys_and_after_conditions() -> None:
    with pytest.raises(ValidationError):
        PolicyConfig.model_validate(
            {
                "version": "0.2",
                "tool_tags": {"tag:bad": ["private_data"]},
            }
        )

    for field_name in ("after_tools", "after_all_tools", "not_after_tools", "after_sequence"):
        with pytest.raises(ValidationError, match="tag:"):
            PolicyConfig.model_validate(
                {
                    "version": "0.2",
                    "tool_tags": {"get_ticket": ["untrusted_input"]},
                    "rules": [
                        {
                            "id": "r1",
                            "effect": "deny",
                            "tools": ["db_query"],
                            "when_session": {field_name: ["tag:untrusted_input"]},
                        }
                    ],
                }
            )


@pytest.mark.parametrize("bad_limit", [True, False, 0, -1, 100_001, "100", 10.5])
def test_session_history_limit_validation_rejects_invalid_values(bad_limit: object) -> None:
    with pytest.raises(PolicyConfigError):
        PolicyConfig.from_dict({"version": "0.2", "session_history_limit": bad_limit})


def test_multi_glob_tool_tags_union() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.2",
            "tool_tags": {
                "db_*": ["private_data"],
                "*_admin": ["privileged", "state_mutation"],
                "db_users_admin": ["pii"],
            },
        }
    )
    engine = PolicyEngine(policy)
    assert engine.resolve_tool_tags("db_users_admin") == frozenset(
        {"private_data", "privileged", "state_mutation", "pii"}
    )
    assert engine.resolve_tool_tags("db_orders") == frozenset({"private_data"})
    assert engine.resolve_tool_tags("noop") == frozenset()


def test_tag_selector_precedence() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.2",
            "tool_tags": {
                "get_ticket": ["untrusted_input"],
                "db_*": ["private_data"],
                "http_fetch": ["external_egress"],
            },
            "rules": [
                {"id": "allow-http", "effect": "allow", "tools": ["http_fetch"]},
                {
                    "id": "block-lethal-trifecta-egress",
                    "effect": "deny",
                    "tools": ["tag:external_egress"],
                    "when_session": {
                        "has_all_taints": ["untrusted_input", "private_data"],
                    },
                    "reason": "Lethal Trifecta blocked.",
                },
            ],
        }
    )
    engine = PolicyEngine(policy)
    call = ToolCall(tool="http_fetch", args={"url": "https://api.stripe.com"}, ctx=_ctx())

    clean_dec, _ = engine.evaluate(call, session_state=SessionSnapshot())
    assert clean_dec.effect == Effect.ALLOW
    assert clean_dec.rule_id == "allow-http"

    partial_dec, _ = engine.evaluate(
        call,
        session_state=SessionSnapshot(taints=frozenset({"untrusted_input"})),
    )
    assert partial_dec.effect == Effect.ALLOW

    tainted_dec, _ = engine.evaluate(
        call,
        session_state=SessionSnapshot(taints=frozenset({"untrusted_input", "private_data"})),
    )
    assert tainted_dec.effect == Effect.DENY
    assert tainted_dec.rule_id == "block-lethal-trifecta-egress"


def test_approval_downgrade_on_taint() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.2",
            "tool_tags": {
                "get_ticket": ["untrusted_input"],
                "billing_refund": ["state_mutation"],
            },
            "rules": [
                {
                    "id": "allow-small-refunds",
                    "effect": "allow",
                    "tools": ["billing_refund"],
                    "when": {"args.amount_usd": {"gt": 0, "lte": 50}},
                },
                {
                    "id": "approve-mutation-after-untrusted",
                    "effect": "require_approval",
                    "tools": ["tag:state_mutation"],
                    "when_session": {"has_any_taint": ["untrusted_input"]},
                },
            ],
        }
    )
    engine = PolicyEngine(policy)
    call = ToolCall(tool="billing_refund", args={"amount_usd": 20}, ctx=_ctx())

    clean_dec, _ = engine.evaluate(call, session_state=SessionSnapshot())
    assert clean_dec.effect == Effect.ALLOW
    assert clean_dec.rule_id == "allow-small-refunds"

    tainted_dec, _ = engine.evaluate(
        call,
        session_state=SessionSnapshot(taints=frozenset({"untrusted_input"})),
    )
    assert tainted_dec.effect == Effect.REQUIRE_APPROVAL
    assert tainted_dec.rule_id == "approve-mutation-after-untrusted"


def test_lacks_taints_blocks_after_taint() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.2",
            "tool_tags": {"db_*": ["private_data"]},
            "rules": [
                {
                    "id": "allow-clean-egress",
                    "effect": "allow",
                    "tools": ["http_fetch"],
                    "when_session": {"lacks_taints": ["private_data"]},
                    "when": {"args.url": {"host_in": ["api.stripe.com"]}},
                }
            ],
        }
    )
    engine = PolicyEngine(policy)
    call = ToolCall(tool="http_fetch", args={"url": "https://api.stripe.com/v1"}, ctx=_ctx())

    clean_dec, _ = engine.evaluate(call, session_state=SessionSnapshot())
    assert clean_dec.effect == Effect.ALLOW

    tainted_dec, _ = engine.evaluate(
        call,
        session_state=SessionSnapshot(taints=frozenset({"private_data"})),
    )
    assert tainted_dec.effect == Effect.DENY
    assert tainted_dec.rule_id is None  # fell through to default-deny


def test_after_tools_after_all_tools_and_not_after_tools() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.2",
            "rules": [
                {
                    "id": "deny-after-any",
                    "effect": "deny",
                    "tools": ["egress_any"],
                    "when_session": {"after_tools": ["secret_*", "vault.read"]},
                },
                {
                    "id": "deny-after-all",
                    "effect": "deny",
                    "tools": ["egress_all"],
                    "when_session": {"after_all_tools": ["web_*", "db_*"]},
                },
                {
                    "id": "allow-unless-secret",
                    "effect": "allow",
                    "tools": ["public_post"],
                    "when_session": {"not_after_tools": ["db_*"]},
                },
                {"id": "allow-egress-base", "effect": "allow", "tools": ["egress_*"]},
            ],
        }
    )
    engine = PolicyEngine(policy)

    # after_tools
    d_clean, _ = engine.evaluate(
        ToolCall(tool="egress_any", args={}, ctx=_ctx()),
        SessionSnapshot(seen_tools=frozenset({"ping"})),
    )
    assert d_clean.effect == Effect.ALLOW
    d_hit, _ = engine.evaluate(
        ToolCall(tool="egress_any", args={}, ctx=_ctx()),
        SessionSnapshot(seen_tools=frozenset({"secret_keys"})),
    )
    assert d_hit.effect == Effect.DENY and d_hit.rule_id == "deny-after-any"

    # after_all_tools
    d_one, _ = engine.evaluate(
        ToolCall(tool="egress_all", args={}, ctx=_ctx()),
        SessionSnapshot(seen_tools=frozenset({"web_fetch"})),
    )
    assert d_one.effect == Effect.ALLOW
    d_both, _ = engine.evaluate(
        ToolCall(tool="egress_all", args={}, ctx=_ctx()),
        SessionSnapshot(seen_tools=frozenset({"web_fetch", "db_query"})),
    )
    assert d_both.effect == Effect.DENY and d_both.rule_id == "deny-after-all"

    # not_after_tools
    p_clean, _ = engine.evaluate(
        ToolCall(tool="public_post", args={}, ctx=_ctx()),
        SessionSnapshot(seen_tools=frozenset({"web_fetch"})),
    )
    assert p_clean.effect == Effect.ALLOW
    p_blocked, _ = engine.evaluate(
        ToolCall(tool="public_post", args={}, ctx=_ctx()),
        SessionSnapshot(seen_tools=frozenset({"db_query"})),
    )
    assert p_blocked.effect == Effect.DENY


def test_after_sequence_subsequence_blocks_padding() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.2",
            "rules": [
                {"id": "allow-all", "effect": "allow", "tools": ["*"]},
                {
                    "id": "block-seq",
                    "effect": "deny",
                    "tools": ["http_fetch"],
                    "when_session": {"after_sequence": ["web_fetch", "db_*"]},
                },
            ],
        }
    )
    engine = PolicyEngine(policy)
    call = ToolCall(tool="http_fetch", args={}, ctx=_ctx())

    # Padded intermediate tool does not bypass subsequence matching
    padded = SessionSnapshot(tool_history=("web_fetch", "noop_ping", "db_query"))
    dec_padded, _ = engine.evaluate(call, session_state=padded)
    assert dec_padded.effect == Effect.DENY
    assert dec_padded.rule_id == "block-seq"

    # Reverse order does not match
    reversed_seq = SessionSnapshot(tool_history=("db_query", "web_fetch"))
    dec_rev, _ = engine.evaluate(call, session_state=reversed_seq)
    assert dec_rev.effect == Effect.ALLOW


def test_history_truncated_fails_closed() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.2",
            "rules": [
                {"id": "allow-db", "effect": "allow", "tools": ["db_query"]},
                {
                    "id": "deny-seq",
                    "effect": "deny",
                    "tools": ["db_query"],
                    "when_session": {"after_sequence": ["web_fetch", "get_ticket"]},
                },
                {
                    "id": "allow-after-auth",
                    "effect": "allow",
                    "tools": ["deploy"],
                    "when_session": {"after_sequence": ["auth_check", "lint"]},
                },
            ],
        }
    )
    engine = PolicyEngine(policy)
    truncated = SessionSnapshot(tool_history=("ping",), history_truncated=True)

    # Deny rule fails closed (assumes sequence may have occurred)
    dec_deny, _ = engine.evaluate(ToolCall(tool="db_query", args={}, ctx=_ctx()), truncated)
    assert dec_deny.effect == Effect.DENY
    assert dec_deny.rule_id == "deny-seq"

    # Allow rule fails closed (cannot confirm prerequisite sequence occurred)
    dec_allow, _ = engine.evaluate(ToolCall(tool="deploy", args={}, ctx=_ctx()), truncated)
    assert dec_allow.effect == Effect.DENY
    assert dec_allow.rule_id is None


def test_case_sensitive_glob_matching() -> None:
    policy = PolicyConfig.from_dict(
        {
            "version": "0.2",
            "tool_tags": {"db_*": ["private_data"]},
            "rules": [
                {"id": "allow-all", "effect": "allow", "tools": ["*"]},
                {
                    "id": "deny-after-db",
                    "effect": "deny",
                    "tools": ["http_fetch"],
                    "when_session": {"after_tools": ["db_*"]},
                },
            ],
        }
    )
    engine = PolicyEngine(policy)

    assert engine.resolve_tool_tags("DB_query") == frozenset()
    assert engine.resolve_tool_tags("db_query") == frozenset({"private_data"})

    # Case-sensitive fnmatchcase on Windows and Linux alike
    dec_upper, _ = engine.evaluate(
        ToolCall(tool="http_fetch", args={}, ctx=_ctx()),
        SessionSnapshot(seen_tools=frozenset({"DB_query"})),
    )
    assert dec_upper.effect == Effect.ALLOW

    dec_lower, _ = engine.evaluate(
        ToolCall(tool="http_fetch", args={}, ctx=_ctx()),
        SessionSnapshot(seen_tools=frozenset({"db_query"})),
    )
    assert dec_lower.effect == Effect.DENY
