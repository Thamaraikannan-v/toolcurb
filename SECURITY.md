# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `toolcurb` (such as a predicate bypass, policy precedence flaw, circuit-breaker bypass, or audit redaction leak), please **do not** open a public GitHub issue.

Instead, report it privately using **GitHub Private Vulnerability Reporting**:

- Open a private security advisory at: https://github.com/Thamaraikannan-v/toolcurb/security/advisories/new

Please include:

1. A minimal reproduction case (policy YAML, tool call inputs, and expected vs. actual decision).
2. The Python version and OS where the bypass reproduces.
3. Any suggested remediation or regression test cases.

We will acknowledge receipt within 72 hours and coordinate a fix and disclosure timeline.

## Security Design Principles

- **Fail-closed defaults**: Unmatched tool calls default to `deny`; malformed inputs, type mismatches, missing fields, and failing custom predicates evaluate to `False`.
- **Strict startup validation**: Unknown YAML fields, unsupported operators, duplicate rule IDs, invalid regex patterns, and unregistered custom predicates raise `PolicyConfigError` before any tool executes.
- **No dynamic code execution**: Policy YAML is loaded exclusively with `yaml.safe_load`.
