from __future__ import annotations

import copy
import time

import pytest

from toolcurb.audit import REDACTED_PLACEHOLDER
from toolcurb.pii import (
    BUILTIN_DETECTORS,
    CARD_DETECTOR,
    OVERFLOW_TRUNCATION_MARKER,
    SECRET_DETECTOR,
    SSN_DETECTOR,
    RegexDetector,
    detector_matches_input,
    luhn_valid,
    normalize_text,
    redact_output_value,
    scan_value_for_detectors,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("123-45-6789", True),
        ("ssn=123-45-6789", True),
        ("ssn_123-45-6789", True),
        ("123\u200b-45-\u200d6789", True),  # zero-width evasion
        ("\ufeff123\u00ad-45-6789", True),  # BOM + soft hyphen evasion
        ("１２３-４５-６７８９", True),  # NFKC full-width digits
        ("000-45-6789", False),  # invalid area 000
        ("666-45-6789", False),  # invalid area 666
        ("900-45-6789", False),  # invalid area 9xx
        ("123-00-6789", False),  # invalid group 00
        ("123-45-0000", False),  # invalid serial 0000
        ("123456789", False),  # unhyphenated random 9-digit int avoided by default
        ("2026-12-13", False),  # ISO date
        ("550e8400-e29b-41d4-a716-446655440000", False),  # UUID
    ],
)
def test_ssn_detector_matches_and_avoids_false_positives(raw: str, expected: bool) -> None:
    assert SSN_DETECTOR.matches(raw) is expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("4242 4242 4242 4242", True),  # Stripe Visa test card
        ("4242-4242-4242-4242", True),
        ("4242424242424242", True),
        ("378282246310005", True),  # 15-digit Amex valid Luhn
        ("４２４２ ４２４２ ４２４２ ４２４２", True),  # full-width digits
        ("4242\u200b 4242 4242 4242", True),  # zero-width insertion
        ("4242-4242-4242-4243", False),  # invalid Luhn checksum
        ("0000-0000-0000-0000", False),  # all zeros rejected
        ("1234567890123456", False),  # arbitrary 16-digit order ID failing Luhn
        ("4242--4242--4242--4242", False),  # double separator rejected
        ("424242424242", False),  # too short (12 digits)
    ],
)
def test_card_detector_luhn_and_evasion(raw: str, expected: bool) -> None:
    assert CARD_DETECTOR.matches(raw) is expected
    assert luhn_valid("4242424242424242") is True
    assert luhn_valid("4242424242424243") is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("sk-proj-1234567890abcdefghij123456", True),
        ("sk-1234567890abcdefghij123456", True),
        ("sk_live_1234567890abcdef", True),
        ("ghp_" + "a" * 36, True),
        ("github_pat_" + "A1_" * 10, True),
        ("AKIAIOSFODNN7EXAMPLE", True),
        ("AIza" + "B" * 35, True),
        ("xoxb-1234567890-abcdef", True),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", True),
        ("-----BEGIN OPENSSH PRIVATE KEY-----", True),
        ("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig", True),
        ("sk-\u200b1234567890abcdefghij123456", True),  # zero-width inside key
        ("sk-short", False),
        ("Bearer short", False),
        ("order_id=9876543210", False),
    ],
)
def test_secret_detector_high_signal_patterns(raw: str, expected: bool) -> None:
    assert SECRET_DETECTOR.matches(raw) is expected


def test_url_unquote_catches_percent_encoded_pii() -> None:
    encoded_url = "https://api.example.com/hook?id=%31%32%33-%34%35-%36%37%38%39"
    assert detector_matches_input(SSN_DETECTOR, encoded_url, unquote_urls=True) is True
    assert detector_matches_input(SSN_DETECTOR, encoded_url, unquote_urls=False) is False

    encoded_secret = "https://api.example.com/?k=sk%2D" + "A" * 24
    assert detector_matches_input(SECRET_DETECTOR, encoded_secret, unquote_urls=True) is True


def test_redaction_preserves_original_and_maps_normalized_spans() -> None:
    text_zw = "Customer SSN: 123\u200b-45-\u200d6789 (verified)"
    out, changed = SSN_DETECTOR.redact(text_zw, "[REDACTED]")
    assert changed is True
    assert out == "Customer SSN: [REDACTED] (verified)"

    text_fw = "Card: ４２４２ ４２４２ ４２４２ ４２４２, order 4242424242424243"
    out_card, changed_card = CARD_DETECTOR.redact(text_fw, "[REDACTED]")
    assert changed_card is True
    assert out_card == "Card: [REDACTED], order 4242424242424243"

    pem = "key=-----BEGIN PRIVATE KEY-----\nSECRET_BODY_DATA\n-----END PRIVATE KEY----- done"
    out_pem, changed_pem = SECRET_DETECTOR.redact(pem, "[REDACTED]")
    assert changed_pem is True
    assert out_pem == "key=[REDACTED] done"
    assert "SECRET_BODY_DATA" not in out_pem


def test_redact_output_value_does_not_mutate_original_and_preserves_types() -> None:
    original = {
        "customer": "Alice",
        "secret_token": "tok_xyz",
        "notes": ["Call back", "SSN is 123-45-6789"],
        "cards": ("4242-4242-4242-4242", "4242-4242-4242-4243"),
    }
    snapshot = copy.deepcopy(original)

    redacted, info = redact_output_value(
        original,
        redact_keys=["secret_token"],
        detectors=list(BUILTIN_DETECTORS.values()),
    )

    # Original object untouched
    assert original == snapshot
    assert redacted is not original
    assert isinstance(redacted["cards"], tuple)
    assert redacted["secret_token"] == REDACTED_PLACEHOLDER
    assert redacted["notes"] == ["Call back", "SSN is [REDACTED]"]
    assert redacted["cards"] == ("[REDACTED]", "4242-4242-4242-4243")
    assert info.redacted is True
    assert info.overflowed is False
    assert set(info.matched_detectors) == {"key:secret_token", "looks_like_ssn", "looks_like_card"}


def test_scan_value_bounds_depth_and_chars_and_scans_dict_keys() -> None:
    # Smuggled inside dict key
    key_res = scan_value_for_detectors({"123-45-6789": "ok"}, [SSN_DETECTOR])
    assert key_res.matched_detectors == ("looks_like_ssn",)
    assert key_res.overflowed is False

    # Depth overflow
    deep: object = "clean"
    for _ in range(20):
        deep = {"nest": deep}
    depth_res = scan_value_for_detectors(deep, [SSN_DETECTOR], max_depth=8)
    assert depth_res.overflowed is True

    # Char budget overflow (attacker pads 5000 spaces before SSN)
    padded = (" " * 5000) + "123-45-6789"
    char_res = scan_value_for_detectors({"body": padded}, [SSN_DETECTOR], max_scan_chars=1024)
    assert char_res.overflowed is True


def test_output_redaction_boundary_straddling_secret_never_leaks_half() -> None:
    # SSN starts at index 10 and ends at index 21; max_scan_chars=15 slices right through it.
    payload = "012345678 123-45-6789 " + ("x" * 200)
    redacted, info = redact_output_value(
        payload,
        detectors=[SSN_DETECTOR],
        max_scan_chars=15,
        on_overflow="truncate",
    )
    assert info.overflowed is True
    assert info.redacted is True
    assert "looks_like_ssn" in info.matched_detectors
    assert "123-45" not in redacted
    assert redacted.endswith(OVERFLOW_TRUNCATION_MARKER)


def test_output_redaction_deny_overflow_mode_and_custom_detector() -> None:
    pan_detector = RegexDetector("india_pan", r"(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])")
    out, info = redact_output_value(
        {"doc": "PAN: ABCDE1234F"},
        detectors=[pan_detector],
    )
    assert out == {"doc": "PAN: [REDACTED]"}
    assert info.matched_detectors == ("india_pan",)

    _, deny_info = redact_output_value(
        "a" * 500,
        detectors=[SSN_DETECTOR],
        max_scan_chars=100,
        on_overflow="deny",
    )
    assert deny_info.overflowed is True


def test_detectors_are_linear_time_no_redos() -> None:
    # Adversarial near-match strings for card, secret, and PEM patterns
    adversarial = " ".join(["4" * 18, "sk-" + ("a" * 19), "Bearer " + ("/" * 19)] * 500)
    t0 = time.perf_counter()
    for det in BUILTIN_DETECTORS.values():
        det.matches(adversarial)
        det.redact(adversarial, "[REDACTED]")
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5
    assert normalize_text("plain ascii") == "plain ascii"
