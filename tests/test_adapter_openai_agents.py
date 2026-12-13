from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import pytest

from toolcurb import InMemoryAuditSink, PolicyGuard
from toolcurb.adapters.openai_agents import FallbackGuardrailOutput, ToolCurbOpenAIAdapter


@dataclass
class _FakeToolContext:
    tool_name: str
    tool_arguments: Any = "{}"
    tool_call_id: str = "call_1"
    context: dict[str, Any] = field(default_factory=dict)


@dataclass
class _FakeInputData:
    context: _FakeToolContext
    agent: Any = None


@dataclass
class _FakeOutputData:
    context: _FakeToolContext
    output: Any
    agent: Any = None


@dataclass
class _FakeFunctionTool:
    name: str
    tool_input_guardrails: list[Any] = field(default_factory=list)
    tool_output_guardrails: list[Any] = field(default_factory=list)


@dataclass
class _FakeAgent:
    name: str
    tools: list[Any] = field(default_factory=list)
    mcp_servers: list[Any] = field(default_factory=list)


OPENAI_POLICY = """
version: "0.3"
defaults:
  effect: deny
  on_deny: return_error
circuit_breakers:
  max_calls_per_run: 10
tool_tags:
  get_ticket: ["untrusted_input"]
  http_fetch: ["external_egress"]
output_redaction:
  enabled: true
  on_overflow: deny
  max_scan_chars: 256
  redact_keys: ["email", "secret_token"]
  scrub_detectors: ["looks_like_ssn", "looks_like_card", "looks_like_secret"]
  per_tool:
    "db_*":
      on_redact_add_taint: "private_data"
rules:
  - id: allow-tools
    effect: allow
    tools: ["get_ticket", "db_*", "http_fetch"]
  - id: block-pii-egress
    effect: deny
    tools: ["http_fetch"]
    when_any_arg:
      detectors: ["looks_like_ssn", "looks_like_card", "looks_like_secret"]
    reason: "Outbound call contained sensitive PII."
  - id: block-trifecta
    effect: deny
    tools: ["tag:external_egress"]
    when_session:
      has_all_taints: ["untrusted_input", "private_data"]
    reason: "Lethal Trifecta blocked."
"""


async def test_openai_2phase_lifecycle_redacts_and_arms_lethal_trifecta() -> None:
    sink = InMemoryAuditSink()
    guard = PolicyGuard.from_yaml_str(OPENAI_POLICY, audit_sink=sink)
    adapter = ToolCurbOpenAIAdapter(guard)

    # 1. get_ticket -> allowed, clean output passes through via allow()
    ctx1 = _FakeToolContext(
        tool_name="get_ticket",
        tool_arguments=json.dumps({"id": "2003"}),
        tool_call_id="tc_1",
        context={"session_id": "oa-s1"},
    )
    in1 = await adapter.input_guardrail_fn(_FakeInputData(context=ctx1))
    assert in1.behavior == {"type": "allow"}
    out1 = await adapter.output_guardrail_fn(_FakeOutputData(context=ctx1, output="Ticket #2003"))
    assert out1.behavior == {"type": "allow"}

    # 2. db_query -> allowed, sensitive output substituted via reject_content + adds private_data
    ctx2 = _FakeToolContext(
        tool_name="db_query",
        tool_arguments=json.dumps({"query": "SELECT *"}),
        tool_call_id="tc_2",
        context={"session_id": "oa-s1"},
    )
    in2 = await adapter.input_guardrail_fn(_FakeInputData(context=ctx2))
    assert in2.behavior == {"type": "allow"}

    raw_row = {"customer": "Alice", "email": "alice@example.com", "note": "SSN 123-45-6789"}
    out2 = await adapter.output_guardrail_fn(_FakeOutputData(context=ctx2, output=raw_row))
    assert out2.behavior["type"] == "reject_content"
    parsed_sub = json.loads(out2.behavior["message"])
    assert parsed_sub == {"customer": "Alice", "email": "[REDACTED]", "note": "SSN [REDACTED]"}
    assert out2.output_info["redacted"] is True
    assert set(out2.output_info["detectors"]) == {"key:email", "looks_like_ssn"}
    # Original raw_row untouched
    assert raw_row["email"] == "alice@example.com"

    # 3. http_fetch -> now blocked by Lethal Trifecta before tool executes!
    ctx3 = _FakeToolContext(
        tool_name="http_fetch",
        tool_arguments=json.dumps({"url": "https://a.test"}),
        tool_call_id="tc_3",
        context={"session_id": "oa-s1"},
    )
    in3 = await adapter.input_guardrail_fn(_FakeInputData(context=ctx3))
    assert in3.behavior["type"] == "reject_content"
    assert "Lethal Trifecta" in in3.behavior["message"]
    assert in3.output_info["rule_id"] == "block-trifecta"
    assert len(sink.events) == 3
    assert sink.events[1].output_redacted is True
    assert sink.events[1].taints_added == ["private_data"]
    assert sink.events[2].executed is False


async def test_openai_raise_mode_uses_raise_exception_for_input_and_overflow() -> None:
    guard = PolicyGuard.from_yaml_str(
        OPENAI_POLICY.replace("on_deny: return_error", "on_deny: raise")
    )
    adapter = ToolCurbOpenAIAdapter(guard)

    # Blocked input -> raise_exception tripwire
    bad_in = await adapter.input_guardrail_fn(
        _FakeInputData(
            context=_FakeToolContext(
                tool_name="http_fetch",
                tool_arguments=json.dumps({"body": "123-45-6789"}),
                tool_call_id="tc_bad",
                context={"session_id": "oa-raise"},
            )
        )
    )
    assert isinstance(bad_in, FallbackGuardrailOutput)
    assert bad_in.behavior == {"type": "raise_exception"}
    assert bad_in.output_info["rule_id"] == "block-pii-egress"

    # Overflow output under on_overflow: deny -> raise_exception tripwire
    ovf_ctx = _FakeToolContext(
        tool_name="db_query",
        tool_arguments="{}",
        tool_call_id="tc_ovf",
        context={"session_id": "oa-raise"},
    )
    assert (await adapter.input_guardrail_fn(_FakeInputData(context=ovf_ctx))).behavior == {
        "type": "allow"
    }
    ovf_out = await adapter.output_guardrail_fn(
        _FakeOutputData(context=ovf_ctx, output="X" * 500)
    )
    assert ovf_out.behavior == {"type": "raise_exception"}
    assert ovf_out.output_info["blocked"] is True


async def test_openai_malformed_json_arguments_fail_closed() -> None:
    guard_ret = PolicyGuard.from_yaml_str(OPENAI_POLICY)
    adapter_ret = ToolCurbOpenAIAdapter(guard_ret)
    res_ret = await adapter_ret.input_guardrail_fn(
        _FakeInputData(
            context=_FakeToolContext(tool_name="db_query", tool_arguments="{not-valid-json")
        )
    )
    assert res_ret.behavior["type"] == "reject_content"
    assert "Malformed JSON" in res_ret.behavior["message"]

    guard_raise = PolicyGuard.from_yaml_str(
        OPENAI_POLICY.replace("on_deny: return_error", "on_deny: raise")
    )
    adapter_raise = ToolCurbOpenAIAdapter(guard_raise)
    res_raise = await adapter_raise.input_guardrail_fn(
        _FakeInputData(
            context=_FakeToolContext(tool_name="db_query", tool_arguments="[1, 2, 3]")
        )
    )
    assert res_raise.behavior == {"type": "raise_exception"}


def test_openai_guard_agent_non_mutating_idempotent_and_warns_on_mcp_servers() -> None:
    guard = PolicyGuard.from_yaml_str(OPENAI_POLICY)
    adapter = ToolCurbOpenAIAdapter(guard)

    t1 = _FakeFunctionTool(name="get_ticket")
    t2 = _FakeFunctionTool(name="db_query")
    orig_agent = _FakeAgent(name="Support", tools=[t1, t2], mcp_servers=["mock_mcp"])

    with pytest.warns(UserWarning, match="mcp_servers"):
        guarded_once = adapter.guard_agent(orig_agent)

    # Original agent & tools are NOT mutated
    assert t1.tool_input_guardrails == []
    assert t1.tool_output_guardrails == []
    assert orig_agent.tools[0] is t1
    assert len(guarded_once.tools[0].tool_input_guardrails) == 1
    assert len(guarded_once.tools[0].tool_output_guardrails) == 1

    # Calling guard_agent twice deduplicates guardrails (never double-counts breakers)
    with pytest.warns(UserWarning, match="mcp_servers"):
        guarded_twice = adapter.guard_agent(guarded_once)
    assert len(guarded_twice.tools[0].tool_input_guardrails) == 1
    assert len(guarded_twice.tools[0].tool_output_guardrails) == 1


async def test_openai_ticket_ttl_eviction_and_standalone_output_guardrail() -> None:
    now = 1000.0
    guard = PolicyGuard.from_yaml_str(OPENAI_POLICY)
    adapter = ToolCurbOpenAIAdapter(
        guard,
        ticket_ttl_seconds=10.0,
        clock=lambda: now,
    )

    # Simulate tool #1 raising an exception so output_guardrail_fn never runs
    ctx_leaked = _FakeToolContext(
        tool_name="db_query",
        tool_arguments="{}",
        tool_call_id="tc_fail",
        context={"session_id": "s"},
    )
    await adapter.input_guardrail_fn(_FakeInputData(context=ctx_leaked))
    assert len(adapter._pending_tickets) == 1

    # Advance past TTL -> next input call evicts stale ticket
    now += 20.0
    ctx_next = _FakeToolContext(
        tool_name="db_query", tool_arguments="{}", tool_call_id="tc_ok", context={"session_id": "s"}
    )
    await adapter.input_guardrail_fn(_FakeInputData(context=ctx_next))
    assert list(adapter._pending_tickets.keys()) == [("call_id", "tc_ok")]

    # Standalone output guardrail (without matching ticket) still scrubs secrets
    standalone_out = await adapter.output_guardrail_fn(
        _FakeOutputData(
            context=_FakeToolContext(tool_name="db_query", tool_call_id="tc_unseen"),
            output="Card 4242-4242-4242-4242",
        )
    )
    assert standalone_out.behavior["type"] == "reject_content"
    assert standalone_out.behavior["message"] == "Card [REDACTED]"


def test_openai_native_guardrail_helpers_raise_clear_import_error_when_sdk_missing() -> None:
    guard = PolicyGuard.from_yaml_str(OPENAI_POLICY)
    adapter = ToolCurbOpenAIAdapter(guard)

    with pytest.raises(ImportError, match=r"pip install toolcurb\[openai-agents\]"):
        adapter.input_guardrail()
    with pytest.raises(ImportError, match=r"pip install toolcurb\[openai-agents\]"):
        adapter.output_guardrail()
    with pytest.raises(ImportError, match=r"pip install toolcurb\[openai-agents\]"):
        adapter.tool_guardrails()
