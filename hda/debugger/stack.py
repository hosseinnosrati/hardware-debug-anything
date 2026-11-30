"""Cortex-M exception stack frame and EXC_RETURN decoding.

Integer frame (8 words, pushed by the hardware):

    offset  register
    0x00    R0
    0x04    R1
    0x08    R2
    0x0C    R3
    0x10    R12
    0x14    LR
    0x18    Return address (PC)
    0x1C    xPSR

An extended frame (EXC_RETURN.FType = 0) continues with S0-S15, FPSCR, and a
reserved word (26 words, 0x68 bytes), unless lazy stacking is still active.
"""

from __future__ import annotations

import struct
from typing import Any

from hda.debugger.cores import core_profile, normalize_core
from hda.errors import HdaError
from hda.hexutil import fmt_u32

_BASIC_WORDS = 8
_EXTENDED_WORDS = 26
_EXC_RETURN_ONES = 0xFFFFFF80
_EXC_RETURN_CHECK = 0xFFFFFF82

_EXCEPTION_NAMES = {
    0: "Thread",
    2: "NMI",
    3: "HardFault",
    4: "MemManage",
    5: "BusFault",
    6: "UsageFault",
    7: "SecureFault",
    11: "SVCall",
    14: "PendSV",
    15: "SysTick",
}


def decode_exc_return(value: int, *, core: str = "auto") -> dict[str, Any]:
    """Decode EXC_RETURN. An invalid value is reported, not treated as a mode."""
    core_id = normalize_core(core)
    profile = core_profile(core_id)
    if value < 0 or value > 0xFFFFFFFF:
        raise HdaError("INVALID_HEX", "EXC_RETURN does not fit in 32 bits", field="exc_return")
    valid = (value & _EXC_RETURN_CHECK) == _EXC_RETURN_ONES
    ftype = (value >> 4) & 1
    mode = (value >> 3) & 1
    spsel = (value >> 2) & 1
    secure_bit = (value >> 6) & 1
    dcrs = (value >> 5) & 1
    es = value & 1
    v8 = profile is not None and profile.arch.startswith("v8")
    warnings: list[str] = []
    if not valid:
        warnings.append(
            "This value is not an EXC_RETURN (bits[31:7] must be 1 and bit 1 must be 0). "
            "The bit fields below are not a return mode."
        )
    if profile is not None and not v8 and (secure_bit != 1 or dcrs != 1 or es != 1):
        warnings.append(
            f"{profile.name} EXC_RETURN keeps bits 6, 5, and 0 set. "
            "A cleared bit means this value is from ARMv8-M, or LR was corrupted."
        )
    fields = {
        "raw": fmt_u32(value),
        "valid": valid,
        "fpu_context_stacked": ftype == 0,
        "frame": "extended" if ftype == 0 else "basic",
        "return_mode": "thread" if mode else "handler",
        "stack": "PSP" if spsel else "MSP",
        "warnings": warnings,
    }
    if v8 or core_id == "auto":
        fields["secure_stack"] = bool(secure_bit) if v8 else None
        fields["dcrs"] = bool(dcrs) if v8 else None
        fields["entry_secure"] = bool(es) if v8 else None
        if core_id == "auto":
            fields["secure_stack_note"] = (
                "Bits 6, 5, and 0 are fixed on ARMv7-M. On ARMv8-M, bit 6 is Secure/Non-secure "
                "stack, bit 5 is DCRS, and bit 0 is ES. Pass core=M33 or core=M55 to decode them."
            )
    description = (
        f"{'Extended' if ftype == 0 else 'Basic'} frame, return to "
        f"{'Thread' if mode else 'Handler'} mode using {'PSP' if spsel else 'MSP'}."
    )
    if not valid:
        description = "Not a valid EXC_RETURN. " + description
    fields["description"] = description
    return fields


def decode_xpsr(value: int) -> dict[str, Any]:
    isr = value & 0x1FF
    isr_name = f"IRQ {isr - 16}" if isr >= 16 else _EXCEPTION_NAMES.get(isr, f"exception {isr}")
    return {
        "raw": fmt_u32(value),
        "n": bool(value & (1 << 31)),
        "z": bool(value & (1 << 30)),
        "c": bool(value & (1 << 29)),
        "v": bool(value & (1 << 28)),
        "q": bool(value & (1 << 27)),
        "thumb": bool(value & (1 << 24)),
        "stack_was_realigned": bool(value & (1 << 9)),
        "ge": (value >> 16) & 0xF,
        "exception_number": isr,
        "exception_name": isr_name,
    }


def decode_stack_frame(
    frame: bytes,
    *,
    exc_return: int | None = None,
    core: str = "auto",
    fpccr: int | None = None,
) -> dict[str, Any]:
    """Decode a stacked exception frame.

    ``frame`` is the memory at the stack pointer used for stacking, little-endian.
    Short buffers are decoded as far as they go; missing words are not invented.
    """
    if not isinstance(frame, (bytes, bytearray)):
        raise HdaError("INVALID_INPUT", "stacked frame must be bytes", field="stacked_frame")
    core_id = normalize_core(core)
    exc = decode_exc_return(exc_return, core=core_id) if exc_return is not None else None
    warnings: list[str] = []
    word_count = len(frame) // 4
    if len(frame) % 4:
        warnings.append("Frame length is not a multiple of 4; trailing bytes were ignored.")
    if word_count < _BASIC_WORDS:
        raise HdaError(
            "TRUNCATED_FRAME",
            f"A basic exception frame is 32 bytes; got {len(frame)}.",
            field="stacked_frame",
        )
    words = struct.unpack_from("<" + "I" * word_count, frame)
    names = ("r0", "r1", "r2", "r3", "r12", "lr", "pc", "xpsr")
    registers = {name: fmt_u32(words[index]) for index, name in enumerate(names)}
    xpsr = decode_xpsr(words[7])
    if not xpsr["thumb"]:
        warnings.append(
            "Stacked xPSR.T is clear. The faulting instruction left Thumb state, "
            "which raises UsageFault INVSTATE on exception return or on the next instruction."
        )
    if xpsr["stack_was_realigned"]:
        warnings.append(
            "xPSR bit 9 is set: the hardware inserted one padding word below this frame "
            "so the stacked frame is 8-byte aligned. The pre-exception SP is frame base + "
            "frame size + 4."
        )

    extended_requested = bool(exc and exc.get("fpu_context_stacked"))
    lazy = False
    # FPCCR.LSPACT is bit 0. When set, the extended slot was reserved and not written.
    if fpccr is not None and fpccr & 1:
        lazy = True
        warnings.append(
            "FPCCR.LSPACT is set. Lazy FPU stacking reserved the extended frame but "
            "S0-S15 and FPSCR have not been written. Those words are not floating-point registers."
        )
    fpu_registers: dict[str, str] | None = None
    if extended_requested and not lazy:
        if word_count < _EXTENDED_WORDS:
            warnings.append(
                "EXC_RETURN says an extended frame was stacked, but fewer than 104 bytes were provided. "
                "S0-S15 were not decoded."
            )
        else:
            fpu_registers = {f"s{index}": fmt_u32(words[8 + index]) for index in range(16)}
            fpu_registers["fpscr"] = fmt_u32(words[24])
    elif extended_requested and lazy:
        fpu_registers = None

    if exc and not exc["valid"]:
        warnings.extend(exc["warnings"])

    return {
        "status": "OK" if exc is None or exc["valid"] else "INVALID_EXC_RETURN",
        "core": core_id,
        "registers": registers,
        "pc": registers["pc"],
        "lr": registers["lr"],
        "xpsr": xpsr,
        "exc_return": exc,
        "fpu_registers": fpu_registers,
        "lazy_stacking_active": lazy,
        "frame_bytes": _BASIC_WORDS * 4 if not extended_requested else _EXTENDED_WORDS * 4,
        "warnings": warnings,
    }
