"""Deobfuscation and entropy analysis for ShellHunt-Pro.

Defensive, read-only static analysis only: candidate payloads found in a
scanned file are *decoded as data* so the detection rules can inspect
them.  Decoded content is never executed, imported, or written anywhere.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import math
import re
from collections import Counter
from dataclasses import dataclass

MAX_DEPTH = 3
MAX_CANDIDATES = 60

_BASE64_TOKEN = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=_-])"
)
_HEX_TOKEN = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])")
_HEX_ESCAPES = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,}")
_UNICODE_ESCAPES = re.compile(r"(?:\\u[0-9A-Fa-f]{4}){6,}")
_URL_ESCAPES = re.compile(r"(?:%[0-9A-Fa-f]{2}){10,}")
_CHR_CHAIN = re.compile(
    r"(?:chr|char)\s*\(\s*(\d{1,3})\s*\)"
    r"(?:\s*[.+&]\s*(?:chr|char)\s*\(\s*(\d{1,3})\s*\)){2,}",
    re.I,
)
_FROM_CHAR_CODE = re.compile(
    r"String\s*\.\s*fromCharCode\s*\(([\d\s,]+)\)", re.I
)
_PS_CHAR_ARRAY = re.compile(r"\[char\[\]\]\s*\(\s*([\d\s,]+)\)", re.I)
_CONCAT = re.compile(
    r"""(?:['"]([^'"\n]{1,40})['"]\s*[.+]\s*){2,}['"]([^'"\n]{1,40})['"]"""
)
_QUOTED = re.compile(r"""['"]([^'"\n]{24,400})['"]""")
_LONG_TOKEN = re.compile(r"[^\s'\"]{80,}")
_DATA_URI = re.compile(r"^data:(?:image|font|audio|video)/", re.I)


@dataclass(frozen=True)
class DecodedLayer:
    """One decoded candidate plus how it was reached."""

    chain: tuple[str, ...]
    text: str
    line: int
    evidence: str


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return printable / len(text)


def _bytes_to_text(raw: bytes) -> str | None:
    """Decode bytes as UTF-8 or UTF-16LE (PowerShell -EncodedCommand)."""
    for encoding in ("utf-8", "utf-16-le"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if len(text) >= 8 and _printable_ratio(text) >= 0.9:
            return text
    return None


def _try_base64(token: str) -> str | None:
    padded = token + "=" * ((4 - len(token) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(raw) < 12:
        return None
    return _bytes_to_text(raw)


def _try_hex(token: str) -> str | None:
    if len(token) % 2:
        token = token[:-1]
    try:
        raw = bytes.fromhex(token)
    except ValueError:
        return None
    if len(raw) < 12:
        return None
    return _bytes_to_text(raw)


def _numbers_to_text(numbers: list[int]) -> str | None:
    if len(numbers) < 6 or any(n < 0 or n > 0x10FFFF for n in numbers):
        return None
    text = "".join(chr(n) for n in numbers)
    return text if _printable_ratio(text) >= 0.9 else None


def _line_number(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def extract_candidates(text: str, whole_text: bool = False) -> list[tuple[str, str, int, str]]:
    """Return (kind, decoded_text, line, evidence) candidates in *text*."""
    found: list[tuple[str, str, int, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, decoded: str | None, start: int, raw: str) -> None:
        if not decoded or len(decoded) < 8:
            return
        key = (kind, decoded)
        if key in seen or len(found) >= MAX_CANDIDATES:
            return
        seen.add(key)
        evidence = " ".join(raw.split())[:100]
        found.append((kind, decoded, _line_number(text, start), evidence))

    for match in _BASE64_TOKEN.finditer(text):
        add("base64", _try_base64(match.group(0)), match.start(),
            match.group(0))
    for match in _HEX_TOKEN.finditer(text):
        # Pure hex also matches the base64 alphabet; hex decoding is the
        # more specific interpretation when every char is a hex digit.
        add("hex", _try_hex(match.group(0)), match.start(), match.group(0))
    for match in _HEX_ESCAPES.finditer(text):
        raw = match.group(0)
        add("hex-escapes",
            _try_hex(raw.replace("\\x", "")), match.start(), raw)
    for match in _UNICODE_ESCAPES.finditer(text):
        raw = match.group(0)
        numbers = [int(h, 16) for h in re.findall(r"\\u([0-9A-Fa-f]{4})", raw)]
        add("unicode-escapes", _numbers_to_text(numbers), match.start(), raw)
    for match in _URL_ESCAPES.finditer(text):
        raw = match.group(0)
        add("url-encoding",
            _try_hex(raw.replace("%", "")), match.start(), raw)
    for match in _CHR_CHAIN.finditer(text):
        numbers = [int(n) for n in re.findall(r"\(\s*(\d{1,3})\s*\)",
                                              match.group(0))]
        add("chr-chain", _numbers_to_text(numbers), match.start(),
            match.group(0))
    for pattern, kind in ((_FROM_CHAR_CODE, "fromCharCode"),
                          (_PS_CHAR_ARRAY, "char-array")):
        for match in pattern.finditer(text):
            numbers = [int(n) for n in re.findall(r"\d+", match.group(1))]
            add(kind, _numbers_to_text(numbers), match.start(),
                match.group(0))
    for match in _CONCAT.finditer(text):
        parts = re.findall(r"""['"]([^'"\n]{1,40})['"]""", match.group(0))
        if len(parts) >= 3:
            add("string-concat", "".join(parts), match.start(),
                match.group(0))
    # ROT13 and reversed strings are only meaningful when the result
    # looks like code; the caller checks that before reporting, so it is
    # safe to offer every quoted candidate here.
    # A whole decoded layer may itself be ROT13/reversed code without
    # quotes (e.g. base64 -> rot13 -> shell).  Offer it; the caller only
    # reports when dangerous patterns appear in the result.
    stripped = text.strip()
    if whole_text and 12 <= len(stripped) <= 4000 and any(c in stripped for c in ";$()"):
        add("rot13", codecs.decode(stripped, "rot_13"), 0, stripped[:100])
        add("reversed", stripped[::-1], 0, stripped[:100])
    for match in _QUOTED.finditer(text):
        inner = match.group(1)
        if " " in inner and not any(c in inner for c in "();$"):
            continue
        add("rot13", codecs.decode(inner, "rot_13"), match.start(), inner)
        add("reversed", inner[::-1], match.start(), inner)
    return found


def decode_layers(text: str, max_depth: int = MAX_DEPTH) -> list[DecodedLayer]:
    """Decode candidates recursively (layered obfuscation), depth-capped.

    Each returned layer carries its full decoding chain, e.g.
    ``("base64", "rot13")``, for use as finding evidence.
    """
    layers: list[DecodedLayer] = []
    seen_texts: set[str] = set()

    def walk(current: str, chain: tuple[str, ...], line: int,
             evidence: str, depth: int) -> None:
        for kind, decoded, cand_line, cand_evidence in extract_candidates(
            current, whole_text=depth > 0
        ):
            if decoded == current or decoded in seen_texts or kind in chain:
                continue
            seen_texts.add(decoded)
            new_chain = chain + (kind,)
            layers.append(
                DecodedLayer(
                    chain=new_chain,
                    text=decoded,
                    line=line if depth else cand_line,
                    evidence=evidence or cand_evidence,
                )
            )
            if depth + 1 < max_depth and len(layers) < MAX_CANDIDATES:
                walk(decoded, new_chain, line if depth else cand_line,
                     evidence or cand_evidence, depth + 1)

    walk(text, (), 1, "", 0)
    return layers


def high_entropy_segments(
    text: str, min_length: int = 80, threshold: float = 4.9, limit: int = 3
) -> list[tuple[int, float, str]]:
    """Long, very-high-entropy segments that look packed/encrypted.

    Plain Base64 tokens are skipped (the encoded-blob check already
    covers them) and data-URI assets are ignored, so clean minified or
    encoded assets do not trip this on their own.
    """
    results: list[tuple[int, float, str]] = []
    seen: set[str] = set()
    for match in _LONG_TOKEN.finditer(text):
        token = match.group(0).strip("`;,()[]{}<>")
        if len(token) < min_length or token in seen:
            continue
        seen.add(token)
        if _DATA_URI.match(token) or "data:" in token[:80] and ";base64," in token[:120]:
            continue
        if re.fullmatch(r"[A-Za-z0-9+/=]+", token):
            continue  # base64-like: encoded_blob territory
        if re.fullmatch(r"[0-9A-Fa-f]+", token):
            continue  # hex/hash-like: entropy ceiling is 4.0 anyway
        classes = sum(
            bool(re.search(pattern, token))
            for pattern in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")
        )
        if classes < 4:
            continue
        entropy = shannon_entropy(token)
        if entropy >= threshold:
            results.append(
                (_line_number(text, match.start()), entropy, token[:100])
            )
            if len(results) >= limit:
                break
    return results
