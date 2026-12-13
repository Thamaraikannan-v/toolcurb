# Changelog

All notable changes to `toolcurb` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-13

### Added

- Deterministic **session taint tracking** and **cross-turn tool-sequence rules** (`version: "0.2"` policy syntax, backward-compatible with `version: "0.1"`):
  - `tool_tags` mapping (union semantics across overlapping `fnmatchcase` globs) and `tag:<name>` selectors in `rule.tools` with fail-closed startup validation for undeclared tags and YAML bool/type coercion.
  - `SessionCondition` (`when_session`) supporting `has_all_taints`, `has_any_taint`, `lacks_taints`, `after_tools`, `after_all_tools`, `not_after_tools`, and non-contiguous subsequence `after_sequence` (failing closed when `history_truncated=True`).
  - `SessionSnapshot` and `SessionStateStore` sub-protocol implemented by `InMemoryStore` (`get_session_snapshot`, `record_session_execution`) with bounded `session_history_limit`, monotonic `taints`, and exact `seen_tools`.
  - Per-session `asyncio.Lock` serialization (backed by `weakref.WeakValueDictionary` so idle session locks are automatically garbage-collected) in `PolicyGuard.execute` (zero overhead when `policy.uses_session_state` is `False`), pre-handler taint commits, post-approval TOCTOU re-evaluation, fail-closed `PolicyGuard.__init__` store check, and `PolicyGuard.evaluate(..., session_state=...)` dry-run support.
  - Optional `session_taints` and `taints_added` fields on `AuditEvent`.
- Added session-taint execution benchmark case to `benchmarks/bench_eval.py`.

### Documentation

- Documented Lethal Trifecta session taint tracking and cross-turn sequence rules in `README.md` and `THREAT_MODEL.md`.

## [0.2.0] - 2026-12-13

### Added

- Per-tool call cap circuit breaker (`circuit_breakers.max_calls_per_tool`) supporting exact tool names and `fnmatch` glob patterns with fail-closed strictest-match resolution (`breaker_tripped="max_tool_calls"`).
- Consecutive-denial circuit breaker (`circuit_breakers.max_consecutive_denials`) that latches a session halted after consecutive policy denials or failed approvals to stop post-denial probing (`breaker_tripped="consecutive_denials"`), resetting the streak on allowed or human-approved calls before the threshold is reached.
- Extended `StateStore` and `InMemoryStore` with `incr_tool_calls`, `get_consecutive_denials`, and `record_policy_outcome`.

### Documentation

- Documented the unscripted `live-policy-deny` post-denial probing failure mode and hardening patterns in `README.md` and `THREAT_MODEL.md`.

## [0.1.1] - 2026-12-12

### Changed

- Updated `README.md` Quick Start examples (Python `@guard.protect` and MCP `MCPToolGuard`) to use inline `PolicyGuard.from_yaml_str(...)` so snippets run copy-pasteable directly after `pip install toolcurb` without cloning the repository.
- Updated `README.md` repository links to absolute GitHub URLs so all links resolve cleanly on the PyPI project page.

## [0.1.0] - 2026-12-12

### Added

- Deterministic, offline YAML policy engine (`PolicyConfig`, `PolicyEngine`, `PolicyGuard`) with strict Pydantic v2 validation (`extra="forbid"`) and `deny` -> `require_approval` -> `allow` -> `default` precedence.
- Hardened fail-closed predicate operators (`eq`, `neq`, `lt`, `lte`, `gt`, `gte`, `in`, `not_in`, `matches`, `host_in`, `path_under`) protecting against URL userinfo/backslash/CRLF spoofing, path traversal, symlink escapes, and `bool`/`int`/`NaN`/`inf` type confusion.
- Async circuit breakers (`CircuitBreakerManager`, `InMemoryStore`) enforcing per-session call caps, USD cost caps, canonical-JSON key-order-independent loop detection, and consecutive tool-failure cooldowns with half-open recovery.
- Human-in-the-loop approval protocol (`ApprovalHandler`) with per-rule timeouts that fail closed on rejection, timeout, errors, or unconfigured handlers.
- Structured JSONL audit logging (`JsonlAuditSink`, `InMemoryAuditSink`) with recursive redaction of sensitive argument keys.
- Zero-dependency MCP adapter (`toolcurb.adapters.mcp.MCPToolGuard`) supporting client session wrapping (`wrap_session`), server tool dispatch (`call_tool`, `wrap_tool`), and optional MCP `CallToolResult` error formatting.
- Runnable prompt-injection attack demo (`examples/prompt_injection_demo.py`) and 10,000-evaluation latency benchmark (`benchmarks/bench_eval.py`).
- Cross-OS GitHub Actions CI (`ubuntu-latest` and `windows-latest`, Python 3.11–3.13) and OIDC Trusted Publishing workflow for TestPyPI and PyPI.
