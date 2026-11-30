"""SPI mode, clock, and chip-select checks.

Mode numbering is the Motorola convention:

    mode  CPOL  CPHA  idle clock  sample edge
    0     0     0     low         leading (rising)
    1     0     1     low         trailing (falling)
    2     1     0     high        leading (falling)
    3     1     1     high        trailing (rising)

A mismatch is a failure. A clock above the device limit is a failure. Stuck
MISO (every byte 0x00 or every byte 0xFF) is reported as suspect, not as proof
of a mode.
"""

from __future__ import annotations

from typing import Any

from hda.errors import HdaError
from hda.hexutil import parse_hex_bytes

_MODES: dict[int, dict[str, Any]] = {
    0: {"cpol": 0, "cpha": 0, "idle": "low", "sample": "leading edge, which rises"},
    1: {"cpol": 0, "cpha": 1, "idle": "low", "sample": "trailing edge, which falls"},
    2: {"cpol": 1, "cpha": 0, "idle": "high", "sample": "leading edge, which falls"},
    3: {"cpol": 1, "cpha": 1, "idle": "high", "sample": "trailing edge, which rises"},
}


def _describe(mode: int) -> str:
    spec = _MODES[mode]
    return (
        f"mode {mode} (CPOL={spec['cpol']}, CPHA={spec['cpha']}, "
        f"clock idles {spec['idle']}, sample on the {spec['sample']})"
    )


def diagnose_spi(
    mode: int,
    clock_hz: float,
    *,
    expected_mode: int | None = None,
    device_max_hz: float | None = None,
    observed_cpol: int | None = None,
    observed_cpha: int | None = None,
    cs_active_high: bool = False,
    miso_hex: str | None = None,
    bits_per_word: int = 8,
) -> dict[str, Any]:
    """Diagnose an SPI setup from the values the caller measured or configured."""
    if isinstance(mode, bool) or not isinstance(mode, int) or mode not in _MODES:
        raise HdaError("INVALID_INPUT", "SPI mode must be an integer 0, 1, 2, or 3.", field="mode")
    if clock_hz <= 0:
        raise HdaError("INVALID_INPUT", "clock_hz must be positive.", field="clock_hz")
    if bits_per_word not in (8, 16):
        raise HdaError("INVALID_INPUT", "bits_per_word must be 8 or 16.", field="bits_per_word")
    findings: list[str] = []
    failures: list[str] = []
    spec = _MODES[mode]
    if expected_mode is not None:
        if expected_mode not in _MODES:
            raise HdaError(
                "INVALID_INPUT", "expected_mode must be 0, 1, 2, or 3.", field="expected_mode"
            )
        if expected_mode != mode:
            failures.append(
                f"Controller is {_describe(mode)} but the device expects {_describe(expected_mode)}. "
                "The first bit is sampled on the wrong edge or while the clock is in the wrong idle state."
            )
    if observed_cpol is not None and observed_cpol not in (0, 1):
        raise HdaError("INVALID_INPUT", "observed_cpol must be 0 or 1.", field="observed_cpol")
    if observed_cpha is not None and observed_cpha not in (0, 1):
        raise HdaError("INVALID_INPUT", "observed_cpha must be 0 or 1.", field="observed_cpha")
    if observed_cpol is not None and observed_cpol != spec["cpol"]:
        failures.append(
            f"The wire idles {'high' if observed_cpol else 'low'} (CPOL={observed_cpol}) "
            f"but {_describe(mode)} idles {spec['idle']}."
        )
    if observed_cpha is not None and observed_cpha != spec["cpha"]:
        failures.append(f"Observed CPHA={observed_cpha} does not match {_describe(mode)}.")
    if device_max_hz is not None:
        if device_max_hz <= 0:
            raise HdaError(
                "INVALID_INPUT", "device_max_hz must be positive.", field="device_max_hz"
            )
        if clock_hz > device_max_hz:
            failures.append(
                f"SCK is {clock_hz:.0f} Hz, above the device limit of {device_max_hz:.0f} Hz. "
                "Lower the baud-rate divider. This is a clock-limit failure, not a mode failure."
            )
    if clock_hz > 10_000_000:
        findings.append(
            f"SCK is {clock_hz / 1e6:.1f} MHz. Dupont wires and breadboards often fail above 10 MHz "
            "even when the device allows it."
        )
    if cs_active_high:
        findings.append(
            "Chip-select is flagged active-high. Most SPI devices are active-low; confirm the datasheet "
            "before treating a high CS as 'selected'."
        )
    miso_note = None
    if miso_hex:
        data = parse_hex_bytes(miso_hex, "miso_hex")
        if len(data) >= 2 and (
            all(byte == 0xFF for byte in data) or all(byte == 0x00 for byte in data)
        ):
            miso_note = (
                f"MISO is stuck at 0x{data[0]:02X} for {len(data)} bytes. That often means CS was not "
                "asserted, MISO is unconnected, or the mode is wrong. It does not by itself prove which."
            )
            findings.append(miso_note)
    if failures:
        status = "FAIL"
        summary = failures[0]
    elif miso_note:
        status = "SUSPECT"
        summary = miso_note
    else:
        status = "PASS"
        summary = (
            f"No mismatch in the values provided for {_describe(mode)} at {clock_hz:.0f} Hz. "
            "This does not prove the bus works; it only checks the inputs that were given."
        )
    return {
        "status": status,
        "summary": summary,
        "mode": mode,
        "cpol": spec["cpol"],
        "cpha": spec["cpha"],
        "clock_hz": clock_hz,
        "failures": failures,
        "findings": findings,
        "bits_per_word": bits_per_word,
    }
