"""Hex parsers that raise :class:`hda.errors.HdaError` instead of ``ValueError``."""

from __future__ import annotations

import re

from hda.errors import HdaError

_U32_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]+)$")
_BYTE_RE = re.compile(r"[0-9a-fA-F]+")


def parse_u32(text: str, field: str) -> int:
    """Parse a hex integer that fits in 32 bits. Accepts an optional ``0x`` prefix."""
    if not isinstance(text, str):
        raise HdaError("INVALID_HEX", f"{field} must be a hexadecimal string", field=field)
    stripped = text.strip().replace("_", "")
    match = _U32_RE.fullmatch(stripped)
    if match is None:
        raise HdaError(
            "INVALID_HEX",
            f"{field} is not a hexadecimal integer: {text!r}",
            field=field,
        )
    value = int(match.group(1), 16)
    if value > 0xFFFFFFFF:
        raise HdaError("INVALID_HEX", f"{field} does not fit in 32 bits", field=field)
    return value


def parse_optional_u32(text: str | None, field: str) -> int | None:
    if text is None or (isinstance(text, str) and text.strip() == ""):
        return None
    return parse_u32(text, field)


def parse_hex_bytes(text: str, field: str) -> bytes:
    """Parse a byte string.

    Continuous hex (``00500020``) and separated bytes (``00 50`` or ``0x00, 0x50``)
    are both accepted. A single leading ``0x`` is stripped from a continuous
    string; embedded ``0x`` tokens are not deleted out of the middle of a word.
    """
    if not isinstance(text, str):
        raise HdaError("INVALID_HEX", f"{field} must be a hexadecimal string", field=field)
    raw = text.strip()
    if not raw:
        raise HdaError("INVALID_HEX", f"{field} is empty", field=field)
    if re.search(r"[\s,]", raw):
        out = bytearray()
        for part in re.split(r"[\s,]+", raw):
            if not part:
                continue
            token = part[2:] if part.lower().startswith("0x") else part
            if not _BYTE_RE.fullmatch(token) or not 1 <= len(token) <= 2:
                raise HdaError(
                    "INVALID_HEX",
                    f"{field} has an invalid byte {part!r}",
                    field=field,
                )
            out.append(int(token, 16))
        if not out:
            raise HdaError("INVALID_HEX", f"{field} is empty", field=field)
        return bytes(out)
    token = raw[2:] if raw.lower().startswith("0x") else raw
    if len(token) % 2 or _BYTE_RE.fullmatch(token) is None:
        raise HdaError(
            "INVALID_HEX",
            f"{field} is not an even-length hexadecimal byte string",
            field=field,
        )
    return bytes.fromhex(token)


def fmt_u32(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:08X}"
