"""Local latency micro-benchmark for toolcurb policy evaluation and guarded execution.

Run locally:
    uv run python benchmarks/bench_eval.py
"""

from __future__ import annotations

import asyncio
import platform
import statistics
import sys
import time
from pathlib import Path

from toolcurb import (
    InMemoryAuditSink,
    PolicyConfig,
    PolicyEngine,
    PolicyGuard,
    ToolCall,
    ToolContext,
)

POLICY_PATH = Path(__file__).resolve().parent.parent / "examples" / "policy.yaml"
WARMUP = 500
ITERATIONS = 10_000


def _percentile(sorted_values: list[float], pct: float) -> float:
    idx = min(len(sorted_values) - 1, int((pct / 100.0) * len(sorted_values)))
    return sorted_values[idx]


def _format_row(label: str, samples_us: list[float], total_s: float) -> str:
    ordered = sorted(samples_us)
    p50 = _percentile(ordered, 50)
    p95 = _percentile(ordered, 95)
    p99 = _percentile(ordered, 99)
    mean = statistics.fmean(ordered)
    ops_per_sec = len(samples_us) / total_s
    return (
        f"| {label:<38} | {p50:>8.2f} | {p95:>8.2f} | "
        f"{p99:>8.2f} | {mean:>8.2f} | {ops_per_sec:>10,.0f} |"
    )


def bench_engine_evaluate(engine: PolicyEngine, call: ToolCall) -> tuple[list[float], float]:
    for _ in range(WARMUP):
        engine.evaluate(call)

    samples_us: list[float] = []
    batch_start = time.perf_counter()
    for _ in range(ITERATIONS):
        t0 = time.perf_counter_ns()
        engine.evaluate(call)
        samples_us.append((time.perf_counter_ns() - t0) / 1_000.0)
    total_s = time.perf_counter() - batch_start
    return samples_us, total_s


async def bench_guard_execute(policy: PolicyConfig) -> tuple[list[float], float]:
    # Raise per-run limits so 10k benchmark calls measure steady-state execution overhead.
    tuned = policy.model_copy(
        update={
            "circuit_breakers": policy.circuit_breakers.model_copy(
                update={
                    "max_calls_per_run": WARMUP + ITERATIONS + 100,
                    "max_cost_usd_per_run": 1_000_000.0,
                }
            )
        }
    )
    guard = PolicyGuard(tuned, audit_sink=InMemoryAuditSink())
    ctx = ToolContext(session_id="bench-session", actor_role="support_agent", tenant_id="acme")

    for i in range(WARMUP):
        await guard.execute(
            "billing.refund",
            {"amount_usd": 25, "currency": "USD", "request_id": f"warm-{i}"},
            ctx,
            lambda a: "ok",
        )

    samples_us: list[float] = []
    batch_start = time.perf_counter()
    for i in range(ITERATIONS):
        args = {"amount_usd": 25, "currency": "USD", "request_id": f"req-{i}"}
        t0 = time.perf_counter_ns()
        await guard.execute("billing.refund", args, ctx, lambda a: "ok")
        samples_us.append((time.perf_counter_ns() - t0) / 1_000.0)
    total_s = time.perf_counter() - batch_start
    return samples_us, total_s


async def bench_guard_execute_with_session(policy: PolicyConfig) -> tuple[list[float], float]:
    base_data = policy.model_dump()
    base_data["version"] = "0.2"
    base_data["circuit_breakers"]["max_calls_per_run"] = 100
    base_data["circuit_breakers"]["max_cost_usd_per_run"] = 1_000_000.0
    base_data["tool_tags"] = {
        "get_ticket": ["untrusted_input"],
        "db.*": ["private_data"],
        "billing.refund": ["state_mutation"],
    }
    base_data["rules"].append(
        {
            "id": "block-trifecta-refund",
            "effect": "deny",
            "tools": ["tag:state_mutation"],
            "when_session": {"has_all_taints": ["untrusted_input", "private_data"]},
            "reason": "Blocked after untrusted input and private data.",
        }
    )
    session_policy = PolicyConfig.from_dict(base_data)
    guard = PolicyGuard(session_policy, audit_sink=InMemoryAuditSink())

    # Simulate realistic 20-call agent sessions with active taint & history updates.
    for i in range(WARMUP):
        ctx = ToolContext(
            session_id=f"bench-warm-{i // 20}", actor_role="support_agent", tenant_id="acme"
        )
        await guard.execute(
            "billing.refund",
            {"amount_usd": 25, "currency": "USD", "request_id": f"warm-{i}"},
            ctx,
            lambda a: "ok",
        )

    samples_us: list[float] = []
    batch_start = time.perf_counter()
    for i in range(ITERATIONS):
        ctx = ToolContext(
            session_id=f"bench-taint-{i // 20}", actor_role="support_agent", tenant_id="acme"
        )
        args = {"amount_usd": 25, "currency": "USD", "request_id": f"req-{i}"}
        t0 = time.perf_counter_ns()
        await guard.execute("billing.refund", args, ctx, lambda a: "ok")
        samples_us.append((time.perf_counter_ns() - t0) / 1_000.0)
    total_s = time.perf_counter() - batch_start
    return samples_us, total_s


async def bench_guard_execute_with_pii_redaction(
    policy: PolicyConfig,
) -> tuple[list[float], float]:
    base_data = policy.model_dump()
    base_data["version"] = "0.3"
    base_data["circuit_breakers"]["max_calls_per_run"] = WARMUP + ITERATIONS + 100
    base_data["circuit_breakers"]["max_cost_usd_per_run"] = 1_000_000.0
    base_data["output_redaction"] = {
        "enabled": True,
        "on_overflow": "truncate",
        "redact_keys": ["password", "secret_token", "ssn", "api_key"],
        "scrub_detectors": ["looks_like_ssn", "looks_like_card", "looks_like_secret"],
    }
    base_data["rules"].append(
        {
            "id": "block-sensitive-refund-note",
            "effect": "deny",
            "tools": ["billing.refund"],
            "when_any_arg": {
                "detectors": ["looks_like_ssn", "looks_like_card", "looks_like_secret"],
            },
            "reason": "Blocked sensitive payload.",
        }
    )
    pii_policy = PolicyConfig.from_dict(base_data)
    guard = PolicyGuard(pii_policy, audit_sink=InMemoryAuditSink())
    ctx = ToolContext(session_id="bench-pii", actor_role="support_agent", tenant_id="acme")

    def _handler(_: dict[str, object]) -> dict[str, str]:
        return {"status": "refunded", "note": "Customer refund issued cleanly"}

    for i in range(WARMUP):
        await guard.execute(
            "billing.refund",
            {"amount_usd": 25, "currency": "USD", "request_id": f"warm-{i}"},
            ctx,
            _handler,
        )

    samples_us: list[float] = []
    batch_start = time.perf_counter()
    for i in range(ITERATIONS):
        args = {"amount_usd": 25, "currency": "USD", "request_id": f"req-{i}"}
        t0 = time.perf_counter_ns()
        await guard.execute("billing.refund", args, ctx, _handler)
        samples_us.append((time.perf_counter_ns() - t0) / 1_000.0)
    total_s = time.perf_counter() - batch_start
    return samples_us, total_s


async def main() -> None:
    policy = PolicyConfig.from_yaml_file(POLICY_PATH)
    engine = PolicyEngine(policy)
    ctx = ToolContext(session_id="bench", actor_role="support_agent", tenant_id="acme")

    allow_call = ToolCall(
        tool="billing.refund",
        args={"amount_usd": 25, "currency": "USD"},
        ctx=ctx,
    )
    deny_call = ToolCall(
        tool="db.query",
        args={"query": "SELECT 1; DROP TABLE invoices;"},
        ctx=ctx,
    )

    allow_us, allow_s = bench_engine_evaluate(engine, allow_call)
    deny_us, deny_s = bench_engine_evaluate(engine, deny_call)
    exec_us, exec_s = await bench_guard_execute(policy)
    session_us, session_s = await bench_guard_execute_with_session(policy)
    pii_us, pii_s = await bench_guard_execute_with_pii_redaction(policy)

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    os_info = f"{platform.system()} {platform.release()} ({platform.machine()})"
    print(f"toolcurb latency benchmark ({ITERATIONS:,} iterations, {WARMUP} warmup)")
    print(f"Environment: Python {py_ver} on {os_info}")
    print()
    print(
        "| Benchmark                              | p50 (us) | p95 (us) | "
        "p99 (us) | mean (us) |  ops / sec |"
    )
    print(
        "| -------------------------------------- | -------: | -------: | "
        "-------: | --------: | ---------: |"
    )
    print(_format_row("PolicyEngine.evaluate (allow)", allow_us, allow_s))
    print(_format_row("PolicyEngine.evaluate (deny regex)", deny_us, deny_s))
    print(_format_row("PolicyGuard.execute (full + audit)", exec_us, exec_s))
    print(_format_row("PolicyGuard.execute (session taint)", session_us, session_s))
    print(_format_row("PolicyGuard.execute (PII + redact)", pii_us, pii_s))


if __name__ == "__main__":
    asyncio.run(main())
