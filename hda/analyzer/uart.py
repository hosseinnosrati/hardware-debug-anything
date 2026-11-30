"""UART baud estimate from logic-analyzer pulse widths.

The bit time is the standard baud whose bit period divides the measured pulses,
not simply the shortest pulse. Glitches shorter than a supported bit, or much
shorter than the median pulse, are dropped before the fit.

``SUCCESS`` requires one standard baud, mean error at or below 2.5%, and a pulse
set that is not also a perfect fit for double that baud with only even bit
counts. A 2-bit-only trace (17.36 µs and 34.72 µs at a true 115200) is
``AMBIGUOUS``. Error above 2.5%, including a shortest-pulse snap that used to
report 50% error as success, is ``FAIL``.
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass
from typing import Any

_BAUDS = (9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600)
_SUCCESS_ERROR = 2.5
_BIT_FLOOR_US = 0.75  # shorter than a 921600 bit (1.085 µs) with margin
_MAX_RUN_BITS = 12


@dataclass(frozen=True)
class _Fit:
    baud: int
    bit_us: float
    mean_error_percent: float
    multipliers: tuple[int, ...]


def _glitch_filter(pulses: list[float]) -> tuple[list[float], int]:
    positive = [pulse for pulse in pulses if pulse > 0]
    rejected = len(pulses) - len(positive)
    long_enough = [pulse for pulse in positive if pulse >= _BIT_FLOOR_US]
    rejected += len(positive) - len(long_enough)
    if not long_enough:
        return [], rejected
    median = statistics.median(long_enough)
    kept: list[float] = []
    for pulse in long_enough:
        if pulse < 0.35 * median:
            rejected += 1
        else:
            kept.append(pulse)
    return kept, rejected


def _fit_baud(pulses: list[float], baud: int) -> _Fit | None:
    bit = 1_000_000.0 / baud
    multipliers: list[int] = []
    errors: list[float] = []
    for pulse in pulses:
        if pulse > bit * 15:
            continue
        count = round(pulse / bit)
        if count < 1 or count > _MAX_RUN_BITS:
            return None
        error = abs(pulse - count * bit) / bit
        if error > 0.08:
            return None
        multipliers.append(count)
        errors.append(error * 100.0)
    if len(multipliers) < 2:
        return None
    return _Fit(baud, bit, sum(errors) / len(errors), tuple(multipliers))


def _gcd(values: tuple[int, ...]) -> int:
    value = 0
    for item in values:
        value = math.gcd(value, item)
    return value


def _measured_bit(pulses: list[float], fit: _Fit) -> float:
    samples = []
    for pulse in pulses:
        if pulse > fit.bit_us * 15:
            continue
        count = round(pulse / fit.bit_us)
        if count >= 1:
            samples.append(pulse / count)
    if not samples:
        return fit.bit_us
    return statistics.median(samples)


def estimate_uart_baud(pulse_widths_us: list[float]) -> dict[str, Any]:
    """Estimate a standard baud from pulse widths in microseconds."""
    if not isinstance(pulse_widths_us, list) or isinstance(pulse_widths_us, str):
        return {
            "status": "ERROR",
            "error": {
                "code": "INVALID_INPUT",
                "message": "pulse_widths_us must be a list of numbers.",
                "field": "pulse_widths_us",
            },
        }
    try:
        pulses = [float(pulse) for pulse in pulse_widths_us]
    except (TypeError, ValueError):
        return {
            "status": "ERROR",
            "error": {
                "code": "INVALID_INPUT",
                "message": "pulse_widths_us contains a value that is not a number.",
                "field": "pulse_widths_us",
            },
        }
    if not pulses:
        return _fail("No pulse timing samples provided.", 0, None)

    kept, rejected = _glitch_filter(pulses)
    if len(kept) < 2:
        return _fail(
            "Fewer than two pulses remain after glitch rejection. A baud was not estimated.",
            rejected,
            None,
        )

    fits = [
        fit
        for baud in _BAUDS
        if (fit := _fit_baud(kept, baud)) is not None and fit.mean_error_percent <= 5.0
    ]
    fundamental = [fit for fit in fits if _gcd(fit.multipliers) == 1]
    fundamental.sort(key=lambda fit: (fit.mean_error_percent, fit.baud))

    def payload(
        status: str, reason: str, fit: _Fit | None, candidates: list[int], confidence: str
    ) -> dict[str, Any]:
        measured = _measured_bit(kept, fit) if fit is not None else None
        return {
            "status": status,
            "detected_baud": fit.baud if status == "SUCCESS" and fit is not None else None,
            "candidates": candidates,
            "measured_bit_time_us": round(measured, 4) if measured is not None else None,
            "estimated_raw_baud": round(1_000_000.0 / measured, 1) if measured else None,
            "timing_error_percent": round(fit.mean_error_percent, 3) if fit is not None else None,
            "confidence": confidence,
            "glitches_rejected": rejected,
            "reason": reason,
        }

    if not fundamental:
        if fits:
            return payload(
                "AMBIGUOUS",
                "Every matching baud is a harmonic of a slower period. The bit time is not uniquely determined.",
                None,
                [fit.baud for fit in fits],
                "low",
            )
        return _fail(
            "No standard baud from 9600 to 921600 fits these pulses within 5% of a bit time.",
            rejected,
            None,
        )

    best = fundamental[0]
    double = next((fit for fit in fits if fit.baud == best.baud * 2), None)
    has_odd_run = any(count % 2 == 1 and count >= 3 for count in best.multipliers)
    if (
        double is not None
        and double.mean_error_percent <= _SUCCESS_ERROR
        and best.mean_error_percent <= _SUCCESS_ERROR
        and not has_odd_run
    ):
        return payload(
            "AMBIGUOUS",
            (
                f"Both {best.baud} and {double.baud} fit. The shortest pulse may be one bit at {best.baud} "
                f"or two bits at {double.baud}, and no 3-bit (or other odd) run distinguishes them."
            ),
            None,
            [best.baud, double.baud],
            "low",
        )
    if best.mean_error_percent > _SUCCESS_ERROR:
        return _fail(
            (
                f"Closest standard baud is {best.baud} but the mean bit error is "
                f"{best.mean_error_percent:.2f}%, above the {_SUCCESS_ERROR}% limit."
            ),
            rejected,
            best.baud,
            best.mean_error_percent,
        )
    distinct = len(set(best.multipliers))
    confidence = (
        "high"
        if best.mean_error_percent < 1.0 and len(best.multipliers) >= 3 and distinct >= 2
        else "medium"
    )
    return payload(
        "SUCCESS",
        f"Pulses match {best.baud} baud (bit {best.bit_us:.3f} µs) with {best.mean_error_percent:.2f}% mean error.",
        best,
        [best.baud],
        confidence,
    )


def _fail(
    reason: str,
    rejected: int,
    closest: int | None,
    error: float | None = None,
) -> dict[str, Any]:
    return {
        "status": "FAIL",
        "detected_baud": None,
        "closest_baud": closest,
        "candidates": [],
        "measured_bit_time_us": None,
        "estimated_raw_baud": None,
        "timing_error_percent": round(error, 3) if error is not None else None,
        "confidence": "none",
        "glitches_rejected": rejected,
        "reason": reason,
    }
