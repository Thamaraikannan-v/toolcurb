# Threat Model

`toolcurb` enforces deterministic guardrails at the boundary between an untrusted or semi-trusted AI agent (which may be affected by prompt injection or hallucination) and trusted backend tool handlers.

## Trust Boundaries

- **Untrusted inputs**: Tool names, tool argument dictionaries (`args`), and any data sourced from external content or LLM outputs.
- **Trusted inputs**: `ToolContext` (`session_id`, `actor_role`, `tenant_id`, `env`, `metadata`) constructed by the host application — **never** populate `ToolContext` from model-supplied arguments.
- **Trusted configuration**: Policy YAML files and registered Python predicate functions loaded by the host application.

## Threats Mitigated

| Threat | Mechanism in `toolcurb` |
| --- | --- |
| **Unauthorized tool execution** | Default-deny policy with explicit `deny` > `require_approval` > `allow` > `default` precedence and role/environment scoping. |
| **URL / SSRF host spoofing** | `host_in` rejects embedded credentials (`user:pass@`), backslashes, whitespace/control chars (CRLF), non-HTTP(S) schemes, trailing dots, and mismatched hostnames. |
| **Path traversal & symlink escape** | `path_under` rejects relative paths and NUL bytes, resolves symlinks via `Path.resolve()`, and checks containment with `Path.is_relative_to()`. |
| **Type confusion in rule predicates** | Numeric operators reject `bool`, strings, `NaN`, and `±inf`; equality operators reject `bool`/`int` coercion (`True == 1` evaluates to `False`). |
| **Runaway agent loops & budget exhaustion** | Per-session `max_calls_per_run`, `max_cost_usd_per_run`, and canonical-JSON loop detection independent of key ordering. |
| **Post-denial probing & improvisation** | Per-session `max_consecutive_denials` latches the session halted once consecutive policy denials or approval failures reach the configured threshold, stopping follow-up reconnaissance on otherwise allowed tools. |
| **Lethal Trifecta & cross-turn exfiltration** | Monotonic `tool_tags` and `when_session` rules (`has_all_taints`, `has_any_taint`, `lacks_taints`, `after_tools`, `after_all_tools`, `not_after_tools`, non-contiguous `after_sequence`) block egress or downgrade mutations to `require_approval` after untrusted input / private data enter a session. Per-session `asyncio.Lock` serialization prevents parallel `asyncio.gather` races, post-approval re-evaluation closes approval-window TOCTOU gaps, and truncated history fails closed on `after_sequence`. |
| **Cross-record / resource enumeration** | Per-session `max_calls_per_tool` (exact names and fail-closed glob caps) bounds invocation counts for sensitive lookup tools even when arguments vary per call; combine with registered Python predicates bound to trusted `ToolContext` metadata for record-level isolation. |
| **Cascading upstream failures** | Per-tool consecutive failure breaker with cooldown window and half-open recovery probe. |
| **Unreviewed high-impact actions** | `require_approval` rules fail closed if no handler is configured, if approval is denied, if the handler raises, or if the approval times out. |
| **Credential leakage in logs** | Recursive substring-based redaction of sensitive keys (`api_key`, `password`, `token`, `secret`, `authorization`, or custom keys) prior to audit emission. |

## Out of Scope / Host Responsibilities

- **DNS rebinding & post-redirect SSRF**: `host_in` validates the target URL string before invocation; HTTP clients must also disable or re-validate redirects and block private IP ranges at the socket layer.
- **TOCTOU filesystem races**: `path_under` resolves paths before handler execution; handlers operating on untrusted directories should still open files safely (`O_NOFOLLOW` / capability-scoped descriptors).
- **ReDoS from author-supplied regexes**: `matches` executes Python's `re` engine; policy authors should avoid catastrophic backtracking patterns.
- **Cross-process state sharing**: `InMemoryStore` is process-local. Distributed deployments should provide a shared `StateStore` implementation (e.g., backed by Redis).
- **Prompt injection prevention**: `toolcurb` assumes prompt injection will happen and constrains what tools can be called with what arguments rather than inspecting prompts semantically.
