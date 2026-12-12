from __future__ import annotations

from pathlib import Path

import pytest

from toolcurb.predicates import evaluate_operator


@pytest.mark.parametrize(
    "url",
    [
        "https://api.stripe.com@evil.com/v1/charges",  # userinfo spoofing
        "https://user:pass@api.stripe.com/v1/charges",  # embedded credentials
        "https://api.stripe.com.evil.com/v1/charges",  # subdomain suffix spoof
        "https://api.stripe.com\\@evil.com/v1/charges",  # backslash parser confusion
        "https://api.stripe.com./v1/charges",  # trailing dot ambiguity
        "file:///etc/passwd",  # non-HTTP scheme
        "gopher://api.stripe.com:70/1",  # SSRF scheme
        "http://169.254.169.254/latest/meta-data/",  # cloud metadata IP
        "https://api.stripe.com/v1\r\nHost: evil.com",  # CRLF / control chars
    ],
)
def test_host_in_blocks_url_spoofing(url: str) -> None:
    assert evaluate_operator("host_in", url, ["api.stripe.com"]) is False


def test_host_in_allows_valid_normalized_host() -> None:
    assert evaluate_operator(
        "host_in", "HTTPS://API.STRIPE.COM:443/v1/refunds", ["api.stripe.com"]
    )


def test_path_under_blocks_traversal_prefix_relative_and_null_byte(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    sibling = tmp_path / "workspace-evil"
    workspace.mkdir()
    sibling.mkdir()

    safe_file = workspace / "report.txt"
    safe_file.write_text("ok", encoding="utf-8")

    secret_file = sibling / "secret.txt"
    secret_file.write_text("top-secret", encoding="utf-8")

    traversal = workspace / "../workspace-evil/secret.txt"
    assert evaluate_operator("path_under", str(safe_file), str(workspace)) is True
    assert evaluate_operator("path_under", str(traversal), str(workspace)) is False
    assert evaluate_operator("path_under", str(secret_file), str(workspace)) is False
    # Relative paths must be rejected
    assert evaluate_operator("path_under", "report.txt", str(workspace)) is False
    assert evaluate_operator("path_under", f"{safe_file}\x00.png", str(workspace)) is False


def test_path_under_blocks_symlink_escape(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    sibling = tmp_path / "workspace-evil"
    workspace.mkdir()
    sibling.mkdir()

    secret_file = sibling / "secret.txt"
    secret_file.write_text("top-secret", encoding="utf-8")

    symlink_escape = workspace / "link.txt"
    try:
        symlink_escape.symlink_to(secret_file)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows symlink creation requires Developer Mode or elevated privileges")
        raise

    assert evaluate_operator("path_under", str(symlink_escape), str(workspace)) is False


def test_path_under_blocks_resolved_symlink_escape_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "workspace"
    sibling = tmp_path / "workspace-evil"
    workspace.mkdir()
    sibling.mkdir()

    escape_link = workspace / "link.txt"
    secret_file = sibling / "secret.txt"
    real_resolve = Path.resolve

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self == escape_link:
            return real_resolve(secret_file, strict=False)
        return real_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", fake_resolve)
    assert evaluate_operator("path_under", str(escape_link), str(workspace)) is False


@pytest.mark.parametrize(
    "bad_value",
    [
        True,  # bool is a subclass of int in Python; must fail closed
        False,
        "10",  # numeric string confusion
        float("nan"),
        float("inf"),
        float("-inf"),
        None,
        [10],
    ],
)
def test_numeric_predicates_reject_type_confusion(bad_value: object) -> None:
    assert evaluate_operator("lte", bad_value, 50) is False
    assert evaluate_operator("gt", bad_value, 0) is False


def test_strict_equality_rejects_bool_int_coercion() -> None:
    assert evaluate_operator("eq", True, 1) is False
    assert evaluate_operator("in", True, [1, 2, 3]) is False
    assert evaluate_operator("eq", 1, 1) is True


def test_sql_regex_catches_case_and_newline_bypass() -> None:
    pattern = r"(?i)\b(DROP|TRUNCATE|ALTER|GRANT)\b"
    assert evaluate_operator("matches", "SELECT 1;\nDrOp TABLE invoices;", pattern) is True
    safe_sql = "SELECT id, amount FROM invoices LIMIT 10;"
    assert evaluate_operator("matches", safe_sql, pattern) is False
