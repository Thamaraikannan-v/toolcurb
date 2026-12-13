from __future__ import annotations

import pytest

from toolcurb import Effect, PolicyConfig, PolicyConfigError, PolicyEngine, ToolCall, ToolContext
from toolcurb.pii import RegexDetector


def _ctx(session_id: str = "s1") -> ToolContext:
    return ToolContext(session_id=session_id, actor_role="support_agent", tenant_id="acme")


def test_field_level_pii_predicates_match_and_fail_closed() -> None:
    policy = PolicyConfig.from_yaml_str(
        """
version: "0.3"
rules:
  - id: allow-email
    effect: allow
    tools: ["send_email"]
  - id: block-ssn-in-body
    effect: deny
    tools: ["send_email"]
    when:
      args.body: { looks_like_ssn: true }
    reason: SSN prohibited in email body.
  - id: block-card-in-body
    effect: deny
    tools: ["send_email"]
    when:
      args.body: { looks_like_card: true }
    reason: Card number prohibited.
"""
    )
    engine = PolicyEngine(policy)

    ok, _ = engine.evaluate(ToolCall("send_email", {"body": "Order #4242424242424243"}, _ctx()))
    assert ok.effect == Effect.ALLOW

    bad_ssn, _ = engine.evaluate(
        ToolCall("send_email", {"body": "Please check 123\u200b-45-6789"}, _ctx())
    )
    assert bad_ssn.effect == Effect.DENY
    assert bad_ssn.rule_id == "block-ssn-in-body"

    bad_card, _ = engine.evaluate(
        ToolCall("send_email", {"body": "Card 4242 4242 4242 4242"}, _ctx())
    )
    assert bad_card.effect == Effect.DENY
    assert bad_card.rule_id == "block-card-in-body"


def test_when_any_arg_catches_smuggled_pii_and_fails_closed_on_overflow() -> None:
    policy = PolicyConfig.from_yaml_str(
        """
version: "0.3"
rules:
  - id: allow-outbound
    effect: allow
    tools: ["http_fetch"]
  - id: block-sensitive-egress
    effect: deny
    tools: ["http_fetch"]
    when_any_arg:
      detectors: ["looks_like_ssn", "looks_like_card", "looks_like_secret"]
      max_depth: 4
      max_scan_chars: 256
    reason: Blocked outbound call with PII or secret.
"""
    )
    engine = PolicyEngine(policy)

    # Smuggled inside URL query string (percent-encoded)
    d_url, _ = engine.evaluate(
        ToolCall(
            "http_fetch",
            {"url": "https://api.example.com/?x=%31%32%33-%34%35-%36%37%38%39"},
            _ctx(),
        )
    )
    assert d_url.effect == Effect.DENY and d_url.rule_id == "block-sensitive-egress"

    # Smuggled inside nested headers dict
    d_hdr, _ = engine.evaluate(
        ToolCall(
            "http_fetch",
            {"url": "https://api.example.com", "headers": {"X-Auth": "sk-proj-" + "a" * 24}},
            _ctx(),
        )
    )
    assert d_hdr.effect == Effect.DENY and d_hdr.rule_id == "block-sensitive-egress"

    # Attacker tries to pad past max_scan_chars=256 -> deny rule fails closed!
    d_pad, _ = engine.evaluate(
        ToolCall("http_fetch", {"body": (" " * 400) + "123-45-6789"}, _ctx())
    )
    assert d_pad.effect == Effect.DENY and d_pad.rule_id == "block-sensitive-egress"

    # Attacker tries to bury past max_depth=4 -> deny rule fails closed!
    deep: object = "clean"
    for _ in range(6):
        deep = {"n": deep}
    d_deep, _ = engine.evaluate(ToolCall("http_fetch", {"payload": deep}, _ctx()))
    assert d_deep.effect == Effect.DENY and d_deep.rule_id == "block-sensitive-egress"

    # Clean payload under limits -> ALLOW
    d_ok, _ = engine.evaluate(
        ToolCall("http_fetch", {"url": "https://api.example.com", "body": "hello"}, _ctx())
    )
    assert d_ok.effect == Effect.ALLOW


def test_unregistered_detector_fails_closed_at_startup() -> None:
    p_rule = PolicyConfig.from_yaml_str(
        """
version: "0.3"
rules:
  - id: bad-det
    effect: deny
    tools: ["http_fetch"]
    when_any_arg:
      detectors: ["looks_like_typo"]
"""
    )
    with pytest.raises(PolicyConfigError, match="unregistered detector 'looks_like_typo'"):
        PolicyEngine(p_rule)

    p_out = PolicyConfig.from_yaml_str(
        """
version: "0.3"
output_redaction:
  enabled: true
  scrub_detectors: ["missing_detector"]
"""
    )
    with pytest.raises(PolicyConfigError, match="unregistered detector 'missing_detector'"):
        PolicyEngine(p_out)

    p_tool = PolicyConfig.from_yaml_str(
        """
version: "0.3"
output_redaction:
  enabled: true
  per_tool:
    "db_*":
      scrub_detectors: ["missing_per_tool"]
"""
    )
    with pytest.raises(PolicyConfigError, match="unregistered detector 'missing_per_tool'"):
        PolicyEngine(p_tool)


def test_custom_detector_registers_in_when_any_arg_and_output_redaction() -> None:
    pan = RegexDetector("india_pan", r"(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])")
    policy = PolicyConfig.from_yaml_str(
        """
version: "0.3"
output_redaction:
  enabled: true
  scrub_detectors: ["india_pan"]
rules:
  - id: allow-all
    effect: allow
    tools: ["*"]
  - id: block-pan
    effect: deny
    tools: ["http_fetch"]
    when_any_arg:
      detectors: ["india_pan"]
"""
    )
    engine = PolicyEngine(policy, detectors={"india_pan": pan})

    dec, _ = engine.evaluate(ToolCall("http_fetch", {"note": "PAN ABCDE1234F"}, _ctx()))
    assert dec.effect == Effect.DENY and dec.rule_id == "block-pan"

    eff = engine.resolve_output_redaction("db_query")
    assert eff is not None
    assert [d.name for d in eff.detectors] == ["india_pan"]


def test_output_redaction_per_tool_override_and_taint_declaration() -> None:
    policy = PolicyConfig.from_yaml_str(
        """
version: "0.3"
output_redaction:
  enabled: true
  on_overflow: truncate
  redact_keys: ["password", "api_key"]
  scrub_detectors: ["looks_like_ssn", "looks_like_card"]
  per_tool:
    "db_*":
      redact_keys: ["email", "phone", "secret_token"]
      on_redact_add_taint: "private_data"
    send_email:
      redact_keys: []
      scrub_detectors: []
rules:
  - id: block-egress-after-redact-taint
    effect: deny
    tools: ["http_fetch"]
    when_session:
      has_any_taint: ["private_data"]
"""
    )
    assert policy.uses_output_redaction is True
    assert policy.uses_session_state is True

    engine = PolicyEngine(policy)

    db_eff = engine.resolve_output_redaction("db_query")
    assert db_eff is not None
    assert db_eff.redact_keys == ("email", "phone", "secret_token")
    assert [d.name for d in db_eff.detectors] == ["looks_like_ssn", "looks_like_card"]
    assert db_eff.taints_to_add == frozenset({"private_data"})

    email_eff = engine.resolve_output_redaction("send_email")
    assert email_eff is not None
    assert email_eff.redact_keys == ()
    assert email_eff.detectors == ()

    other_eff = engine.resolve_output_redaction("other_tool")
    assert other_eff is not None
    assert other_eff.redact_keys == ("password", "api_key")


def test_non_bool_pii_operator_value_rejected() -> None:
    with pytest.raises(PolicyConfigError, match="expects a boolean"):
        PolicyConfig.from_yaml_str(
            """
version: "0.3"
rules:
  - id: bad-op
    effect: deny
    tools: ["send_email"]
    when:
      args.body: { looks_like_ssn: "yes" }
"""
        )


def test_overflow_fails_closed_on_both_allow_and_deny_rules() -> None:
    policy = PolicyConfig.from_yaml_str(
        """
version: "0.3"
defaults:
  effect: deny
rules:
  - id: allow-clean-field
    effect: allow
    tools: ["send_note"]
    when:
      args.body: { looks_like_ssn: false }
  - id: allow-any-arg-match
    effect: allow
    tools: ["inspect_token"]
    when_any_arg:
      detectors: ["looks_like_ssn"]
      max_depth: 3
      max_scan_chars: 128
  - id: allow-egress-base
    effect: allow
    tools: ["http_fetch"]
  - id: deny-egress-pii
    effect: deny
    tools: ["http_fetch"]
    when_any_arg:
      detectors: ["looks_like_ssn"]
      max_depth: 3
      max_scan_chars: 128
"""
    )
    engine = PolicyEngine(policy)

    # 1. Field-level allow rule with looks_like_ssn: false fails closed on >65536 char overflow
    clean_ok, _ = engine.evaluate(ToolCall("send_note", {"body": "hello"}, _ctx()))
    assert clean_ok.effect == Effect.ALLOW
    giant_body = "x" * 70_000
    field_ovf, _ = engine.evaluate(ToolCall("send_note", {"body": giant_body}, _ctx()))
    assert field_ovf.effect == Effect.DENY
    assert field_ovf.rule_id is None  # allow rule did NOT match -> fell through to default-deny

    # 2. Allow rule with when_any_arg fails closed on char & depth overflow (even with match!)
    allow_ovf_chars, _ = engine.evaluate(
        ToolCall("inspect_token", {"a": "123-45-6789 " + ("x" * 200)}, _ctx())
    )
    assert allow_ovf_chars.effect == Effect.DENY
    assert allow_ovf_chars.rule_id is None

    deep: object = "123-45-6789"
    for _ in range(5):
        deep = {"nest": deep}
    allow_ovf_depth, _ = engine.evaluate(ToolCall("inspect_token", {"p": deep}, _ctx()))
    assert allow_ovf_depth.effect == Effect.DENY
    assert allow_ovf_depth.rule_id is None

    # 3. Deny rule with when_any_arg fails closed (MATCHES and DENIES) on char & depth overflow
    deny_ovf_chars, _ = engine.evaluate(ToolCall("http_fetch", {"body": "x" * 200}, _ctx()))
    assert deny_ovf_chars.effect == Effect.DENY
    assert deny_ovf_chars.rule_id == "deny-egress-pii"

    deny_ovf_depth, _ = engine.evaluate(ToolCall("http_fetch", {"p": deep}, _ctx()))
    assert deny_ovf_depth.effect == Effect.DENY
    assert deny_ovf_depth.rule_id == "deny-egress-pii"
