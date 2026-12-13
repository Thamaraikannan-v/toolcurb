from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from urllib.parse import unquote

DEFAULT_MAX_DEPTH = 16
DEFAULT_MAX_SCAN_CHARS = 65_536
OVERFLOW_TRUNCATION_MARKER = "[TRUNCATED_BY_TOOLCURB]"
_BOUNDARY_OVERLAP = 128

_INVISIBLE_CHARS: frozenset[str] = frozenset({"\u200b", "\u200c", "\u200d", "\ufeff", "\u00ad"})


def normalize_text(text: str) -> str:
    """Normalize text for evasion-resistant detection (strips zero-width chars + NFKC)."""
    if text.isascii():
        return text
    cleaned = "".join(ch for ch in text if ch not in _INVISIBLE_CHARS)
    folded = unicodedata.normalize("NFKC", cleaned)
    if any(ch in _INVISIBLE_CHARS for ch in folded):
        folded = "".join(ch for ch in folded if ch not in _INVISIBLE_CHARS)
    return folded


def normalize_with_map(text: str) -> tuple[str, list[int]]:
    """Return ``(normalized_text, orig_index_map)`` mapping each char back to ``text``."""
    out_chars: list[str] = []
    index_map: list[int] = []
    for orig_idx, ch in enumerate(text):
        if ch in _INVISIBLE_CHARS:
            continue
        if ord(ch) < 128:
            out_chars.append(ch)
            index_map.append(orig_idx)
        else:
            folded = unicodedata.normalize("NFKC", ch)
            for fch in folded:
                if fch in _INVISIBLE_CHARS:
                    continue
                out_chars.append(fch)
                index_map.append(orig_idx)
    return "".join(out_chars), index_map


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if len(spans) <= 1:
        return spans
    ordered = sorted(spans)
    merged: list[tuple[int, int]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def _replace_spans(text: str, spans: list[tuple[int, int]], replacement: str) -> str:
    merged = _merge_spans(spans)
    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        parts.append(text[cursor:start])
        parts.append(replacement)
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def luhn_valid(digits: str) -> bool:
    """Return True when ``digits`` (ASCII 0-9) passes the Luhn checksum."""
    if not digits or not digits.isdigit():
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = ord(ch) - 48
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _validate_card_candidate(candidate: str) -> bool:
    digits = candidate.replace(" ", "").replace("-", "")
    if not (13 <= len(digits) <= 19):
        return False
    if set(digits) == {"0"}:
        return False
    return luhn_valid(digits)


class Detector(Protocol):
    @property
    def name(self) -> str: ...

    def matches(self, text: str) -> bool: ...

    def redact(self, text: str, replacement: str) -> tuple[str, bool]: ...


class RegexDetector:
    """Linear-time regex detector with evasion normalization and optional validator."""

    def __init__(
        self,
        name: str,
        pattern: str | re.Pattern[str],
        *,
        validator: Callable[[str], bool] | None = None,
    ) -> None:
        self._name = name
        self._pattern = re.compile(pattern) if isinstance(pattern, str) else pattern
        self._validator = validator

    @property
    def name(self) -> str:
        return self._name

    def find_spans(self, text: str) -> list[tuple[int, int]]:
        if not text:
            return []
        if text.isascii():
            spans: list[tuple[int, int]] = []
            for match in self._pattern.finditer(text):
                if self._validator is None or self._validator(match.group(0)):
                    spans.append((match.start(), match.end()))
            return spans

        norm, index_map = normalize_with_map(text)
        if not norm:
            return []
        spans = []
        for match in self._pattern.finditer(norm):
            if self._validator is None or self._validator(match.group(0)):
                orig_start = index_map[match.start()]
                orig_end = index_map[match.end() - 1] + 1
                spans.append((orig_start, orig_end))
        return spans

    def matches(self, text: str) -> bool:
        if not text:
            return False
        norm = normalize_text(text)
        if not norm:
            return False
        for match in self._pattern.finditer(norm):
            if self._validator is None or self._validator(match.group(0)):
                return True
        return False

    def redact(self, text: str, replacement: str) -> tuple[str, bool]:
        spans = self.find_spans(text)
        if not spans:
            return text, False
        return _replace_spans(text, spans, replacement), True


_SSN_PATTERN = re.compile(
    r"(?<![0-9A-Za-z])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![0-9A-Za-z])"
)

_CARD_PATTERN = re.compile(r"(?<![0-9A-Za-z])\d(?:[ -]?\d){12,18}(?![0-9A-Za-z])")

_SECRET_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}"
    r"|(?<![A-Za-z0-9_])sk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}"
    r"|(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"
    r"|(?<![A-Za-z0-9-])xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
    r"[\s\S]{0,8192}?-----END (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
    r"|-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
    r"|(?<![A-Za-z0-9])Bearer[ \t]+[A-Za-z0-9._~+/-]{20,}={0,2}"
)

SSN_DETECTOR = RegexDetector("looks_like_ssn", _SSN_PATTERN)
CARD_DETECTOR = RegexDetector("looks_like_card", _CARD_PATTERN, validator=_validate_card_candidate)
SECRET_DETECTOR = RegexDetector("looks_like_secret", _SECRET_PATTERN)

BUILTIN_DETECTORS: dict[str, Detector] = {
    SSN_DETECTOR.name: SSN_DETECTOR,
    CARD_DETECTOR.name: CARD_DETECTOR,
    SECRET_DETECTOR.name: SECRET_DETECTOR,
}


def detector_matches_input(
    detector: Detector, text: str, *, unquote_urls: bool = True
) -> bool:
    """Check whether ``detector`` matches ``text``, including single-pass URL unquoting."""
    if not text:
        return False
    if detector.matches(text):
        return True
    if unquote_urls and "%" in text:
        norm = normalize_text(text)
        if "%" in norm:
            unquoted = unquote(norm)
            if unquoted != norm and detector.matches(unquoted):
                return True
    return False


@dataclass(frozen=True, slots=True)
class ScanResult:
    matched_detectors: tuple[str, ...] = ()
    overflowed: bool = False


def scan_value_for_detectors(
    value: Any,
    detectors: Sequence[Detector],
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_scan_chars: int = DEFAULT_MAX_SCAN_CHARS,
    unquote_urls: bool = True,
) -> ScanResult:
    """Recursively scan ``value`` for any detector match under strict depth/char bounds."""
    if not detectors:
        return ScanResult()

    matched: set[str] = set()
    chars_scanned = 0
    overflowed = False

    def _scan_str(text: str) -> None:
        nonlocal chars_scanned, overflowed
        if not text:
            return
        remaining = max_scan_chars - chars_scanned
        if remaining <= 0:
            overflowed = True
            return
        if len(text) > remaining:
            overflowed = True
            sample = text[: remaining + _BOUNDARY_OVERLAP]
            chars_scanned = max_scan_chars
        else:
            sample = text
            chars_scanned += len(text)

        for det in detectors:
            if det.name not in matched and detector_matches_input(
                det, sample, unquote_urls=unquote_urls
            ):
                matched.add(det.name)

    def _walk(obj: Any, depth: int) -> None:
        nonlocal overflowed
        if depth > max_depth:
            overflowed = True
            return
        if isinstance(obj, str):
            _scan_str(obj)
            return
        if isinstance(obj, Mapping):
            for key, val in obj.items():
                if isinstance(key, str):
                    _scan_str(key)
                _walk(val, depth + 1)
                if overflowed and len(matched) == len(detectors):
                    return
            return
        if isinstance(obj, (list, tuple)):
            for item in obj:
                _walk(item, depth + 1)
                if overflowed and len(matched) == len(detectors):
                    return

    _walk(value, 0)
    return ScanResult(matched_detectors=tuple(sorted(matched)), overflowed=overflowed)


@dataclass(frozen=True, slots=True)
class RedactionResult:
    redacted: bool = False
    matched_detectors: tuple[str, ...] = ()
    overflowed: bool = False


ObjectRedactor = Callable[[Any, Callable[[Any], Any]], tuple[Any, bool]]


def _redact_truncated_string(
    text: str,
    remaining: int,
    detectors: Sequence[Detector],
    replacement: str,
    matched: set[str],
) -> tuple[str, bool]:
    """Redact a string exceeding remaining char budget without leaking a straddling secret."""
    if remaining <= 0:
        return OVERFLOW_TRUNCATION_MARKER, True

    window = text[: remaining + _BOUNDARY_OVERLAP]
    cutoff = remaining
    redacted_any = False

    # Collect exact spans from RegexDetectors across the overlap window so a secret
    # straddling `remaining` is redacted completely rather than half-emitted.
    regex_spans: list[tuple[int, int]] = []
    custom_detectors: list[Detector] = []
    for det in detectors:
        if isinstance(det, RegexDetector):
            spans = det.find_spans(window)
            if spans:
                matched.add(det.name)
                redacted_any = True
                for start, end in spans:
                    if start < remaining:
                        regex_spans.append((start, end))
                        if end > cutoff:
                            cutoff = end
        else:
            custom_detectors.append(det)

    # Emit everything up to `cutoff` (either `remaining` or the end of a straddling match),
    # then append the truncation marker.
    prefix = window[:cutoff]
    if regex_spans:
        clipped_spans = [(s, min(e, cutoff)) for s, e in regex_spans]
        prefix = _replace_spans(prefix, clipped_spans, replacement)

    for det in custom_detectors:
        # For opaque custom detectors, check overlap window; if a match appears only across
        # the boundary, fail closed by trimming the overlap zone before appending marker.
        if det.matches(window) and not det.matches(prefix):
            matched.add(det.name)
            redacted_any = True
            safe_end = max(0, len(prefix) - _BOUNDARY_OVERLAP)
            prefix = prefix[:safe_end]
        prefix, changed = det.redact(prefix, replacement)
        if changed:
            matched.add(det.name)
            redacted_any = True

    return f"{prefix}{OVERFLOW_TRUNCATION_MARKER}", True if redacted_any else True


def redact_output_value(
    value: Any,
    *,
    redact_keys: Sequence[str] = (),
    detectors: Sequence[Detector] = (),
    replacement: str = "[REDACTED]",
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_scan_chars: int = DEFAULT_MAX_SCAN_CHARS,
    on_overflow: Literal["truncate", "deny"] = "truncate",
    object_redactor: ObjectRedactor | None = None,
) -> tuple[Any, RedactionResult]:
    """Return a newly copied redacted structure without mutating ``value`` in place."""
    lowered_keys = tuple((k, k.lower()) for k in redact_keys if k)
    matched: set[str] = set()
    chars_scanned = 0
    redacted_any = False
    overflowed = False

    def _redact_str(text: str) -> str:
        nonlocal chars_scanned, redacted_any, overflowed
        if not text:
            return text
        remaining = max_scan_chars - chars_scanned
        if len(text) > remaining:
            overflowed = True
            chars_scanned = max_scan_chars
            if on_overflow == "deny":
                return text
            truncated, changed = _redact_truncated_string(
                text, remaining, detectors, replacement, matched
            )
            if changed:
                redacted_any = True
            return truncated

        chars_scanned += len(text)
        current = text
        for det in detectors:
            current, changed = det.redact(current, replacement)
            if changed:
                matched.add(det.name)
                redacted_any = True
        return current

    def _walk(obj: Any, depth: int) -> Any:
        nonlocal redacted_any, overflowed
        if overflowed and on_overflow == "deny":
            return obj
        if depth > max_depth:
            overflowed = True
            if on_overflow == "deny":
                return obj
            redacted_any = True
            return OVERFLOW_TRUNCATION_MARKER

        if isinstance(obj, str):
            return _redact_str(obj)
        if isinstance(obj, Mapping):
            cleaned: dict[Any, Any] = {}
            for key, val in obj.items():
                key_lower = str(key).lower()
                matched_key_label: str | None = None
                for orig_token, low_token in lowered_keys:
                    if low_token in key_lower:
                        matched_key_label = f"key:{orig_token}"
                        break
                if matched_key_label is not None:
                    cleaned[key] = replacement
                    matched.add(matched_key_label)
                    redacted_any = True
                else:
                    cleaned[key] = _walk(val, depth + 1)
                if overflowed and on_overflow == "deny":
                    return cleaned
            return cleaned
        if isinstance(obj, list):
            out_list: list[Any] = []
            for item in obj:
                out_list.append(_walk(item, depth + 1))
                if overflowed and on_overflow == "deny":
                    return out_list
            return out_list
        if isinstance(obj, tuple):
            out_items: list[Any] = []
            for item in obj:
                out_items.append(_walk(item, depth + 1))
                if overflowed and on_overflow == "deny":
                    return tuple(out_items)
            return tuple(out_items)
        if object_redactor is not None:
            new_obj, handled = object_redactor(obj, lambda inner: _walk(inner, depth + 1))
            if handled:
                return new_obj
        return obj

    redacted_val = _walk(value, 0)
    return redacted_val, RedactionResult(
        redacted=redacted_any,
        matched_detectors=tuple(sorted(matched)),
        overflowed=overflowed,
    )
