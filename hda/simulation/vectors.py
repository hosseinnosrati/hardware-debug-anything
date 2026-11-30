"""ARM Cortex-M vector-table checks against per-family memory maps.

``PASS`` requires the Thumb bit, an 8-byte-aligned initial stack pointer inside
a RAM window of the detected family, and a reset address inside a flash window
of that same family. An illegal stack cannot pass just because the reset vector
looks like flash.
"""

from __future__ import annotations

import struct
from typing import Any

from hda.debugger.memory import FAMILIES, FamilyMap, in_ranges, normalize_family, sp_in_ranges
from hda.hexutil import fmt_u32

_H7_ONLY_RAM = (
    (0x24000000, 0x24080000),
    (0x30000000, 0x30048000),
    (0x38000000, 0x38010000),
    (0x38800000, 0x38801000),
)


def _in_pairs(address: int, pairs: tuple[tuple[int, int], ...]) -> bool:
    return any(start <= address < end for start, end in pairs)


def _h7_stack(stack: int) -> bool:
    probed = stack - 1 if stack else stack
    if _in_pairs(probed, _H7_ONLY_RAM):
        return True
    return any(start < stack <= end for start, end in _H7_ONLY_RAM)


def detect_family(stack: int, reset: int) -> str | None:
    """Pick a family from the reset address and the initial stack, or None."""
    h7_flash = in_ranges(reset, FAMILIES["stm32h7"].flash) or reset < 0x00010000
    if _h7_stack(stack) and h7_flash:
        return "stm32h7"
    rp = FAMILIES["rp2040"]
    if in_ranges(reset, rp.flash) and sp_in_ranges(stack, rp.ram):
        return "rp2040"
    stm = FAMILIES["stm32f4"]
    if in_ranges(reset, stm.flash):
        if sp_in_ranges(stack, FAMILIES["stm32f4"].ram) and any(
            item.start == 0x10000000 and item.holds_initial_sp(stack)
            for item in FAMILIES["stm32f4"].ram
        ):
            return "stm32f4"
        if sp_in_ranges(stack, FAMILIES["stm32f1"].ram) and reset < 0x08080000:
            return "stm32f1"
        if sp_in_ranges(stack, stm.ram):
            return "stm32f4"
    nrf = FAMILIES["nrf52840"]
    if in_ranges(reset, nrf.flash) and reset >= 0x40 and sp_in_ranges(stack, nrf.ram):
        return "nrf52840"
    return None


def _handler_issue(name: str, value: int, family: FamilyMap) -> str | None:
    if value & 1 == 0:
        return f"{name} handler  {fmt_u32(value)} has the Thumb bit clear."
    address = value & ~1
    if not in_ranges(address, family.flash):
        return f"{name} handler {fmt_u32(value)} is outside {family.name} executable memory."
    return None


def inspect_arm_vector_table(image: bytes, *, family: str | None = None) -> dict[str, Any]:
    """Inspect the first four vectors of a Cortex-M image."""
    if len(image) < 16:
        return {
            "status": "ERROR",
            "integrity": "FAIL",
            "reason": "Binary is shorter than 16 bytes, so it has no vector table.",
            "family": None,
        }
    stack, reset, nmi, hardfault = struct.unpack_from("<4I", image, 0)
    requested = normalize_family(family)
    reset_addr = reset & ~1
    detected = requested or detect_family(stack, reset_addr)
    thumb = bool(reset & 1)
    issues: list[str] = []
    suspect: list[str] = []

    if detected is None:
        valid_ram = 0x20000000 < stack <= 0x40000000
        valid_flash = 0x40 <= reset_addr < 0x20000000 or 0x08000000 <= reset_addr < 0x20000000
        family_name = None
        note = "No specific device family matched. Architectural ranges were used and cannot PASS."
    else:
        chosen = FAMILIES[detected]
        family_name = detected
        note = chosen.note
        valid_ram = sp_in_ranges(stack, chosen.ram)
        valid_flash = in_ranges(reset_addr, chosen.flash)
        for label, value in (("NMI", nmi), ("HardFault", hardfault)):
            issue = _handler_issue(label, value, chosen)
            if issue:
                suspect.append(issue)

    if not thumb:
        issues.append(
            "Reset vector Thumb bit (bit 0) is clear. Cortex-M will take INVSTATE on the first instruction."
        )
    if not valid_ram:
        issues.append(
            f"Initial stack pointer {fmt_u32(stack)} is not inside a RAM window for "
            f"{family_name or 'the architectural map'}."
        )
    if not valid_flash:
        issues.append(
            f"Reset handler {fmt_u32(reset)} is not inside executable memory for "
            f"{family_name or 'the architectural map'}."
        )
    if stack % 4 != 0:
        issues.append(f"Initial stack pointer {fmt_u32(stack)} is not word-aligned.")
    elif stack % 8 != 0:
        suspect.append(
            f"Initial stack pointer {fmt_u32(stack)} is only 4-byte aligned. Exception entry requires 8-byte alignment."
        )
    if detected is None and not issues:
        suspect.append(note)

    if issues:
        integrity = "FAIL"
    elif suspect:
        integrity = "SUSPECT"
    else:
        integrity = "PASS"

    return {
        "status": integrity,
        "integrity": integrity,
        "family": family_name,
        "family_note": note,
        "initial_stack_pointer": fmt_u32(stack),
        "reset_handler": fmt_u32(reset),
        "reset_address": fmt_u32(reset_addr),
        "nmi_handler": fmt_u32(nmi),
        "hardfault_handler": fmt_u32(hardfault),
        "thumb_mode_set": thumb,
        "valid_ram_stack": valid_ram,
        "valid_flash_reset": valid_flash,
        "issues": issues,
        "suspect": suspect,
        "extra_bytes_ignored": max(0, len(image) - 16),
    }
