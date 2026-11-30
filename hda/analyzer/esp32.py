"""ESP-IDF panic-log parser.

Understands Xtensa Guru Meditation reasons, RISC-V exception names used by
ESP32-C3/C6/H2, register dumps, EXCVADDR/MTVAL, and backtraces. A ROM reset
line such as ``rst:0x1 (POWERON_RESET)`` is a boot record, not a panic.

Passing an ELF path resolves backtrace PCs with the symbol table and, when
installed, addr2line. A missing ELF does not hide a panic that was parsed.
"""

from __future__ import annotations

import re
from typing import Any

from hda.debugger.elf import resolve_address
from hda.errors import HdaError
from hda.log import get_logger

log = get_logger(__name__)

_PANIC_RE = re.compile(
    r"Guru Meditation Error:\s*Core\s+(\d+)\s+panic'ed\s+\(([^)]+)\)",
    re.IGNORECASE,
)
_ABORT_RE = re.compile(
    r"abort\(\) was called at PC (0x[0-9a-fA-F]+) on core (\d+)",
    re.IGNORECASE,
)
_BACKTRACE_RE = re.compile(
    r"Backtrace:\s*((?:0x[0-9a-fA-F]+:0x[0-9a-fA-F]+\s*)+)",
    re.IGNORECASE,
)
_RESET_RE = re.compile(r"rst:0x([0-9a-fA-F]+)\s*\(([^)]+)\)", re.IGNORECASE)
_BOOT_RE = re.compile(r"boot:0x([0-9a-fA-F]+)\s*\(([^)]+)\)", re.IGNORECASE)
_REG_RE = re.compile(r"\b([A-Z][A-Z0-9]{0,7})\s*:\s*(0x[0-9a-fA-F]+)")

_XTENSA_REGS = {
    "PC",
    "PS",
    "A0",
    "A1",
    "A2",
    "A3",
    "A4",
    "A5",
    "A6",
    "A7",
    "A8",
    "A9",
    "A10",
    "A11",
    "A12",
    "A13",
    "A14",
    "A15",
    "SAR",
    "EXCCAUSE",
    "EXCVADDR",
    "LBEG",
    "LEND",
    "LCOUNT",
}
_RISCV_REGS = {
    "MEPC",
    "RA",
    "SP",
    "GP",
    "TP",
    "T0",
    "T1",
    "T2",
    "T3",
    "T4",
    "T5",
    "T6",
    "S0",
    "S1",
    "A0",
    "A1",
    "A2",
    "A3",
    "A4",
    "A5",
    "A6",
    "A7",
    "MCAUSE",
    "MTVAL",
    "MHARTID",
    "MSTATUS",
    "MISA",
}
_KNOWN_REGS = _XTENSA_REGS | _RISCV_REGS

# ESP32 classic (Xtensa) and ESP32-C3 (RISC-V) windows used only as labels.
_XTENSA_MAP = (
    (0x00000000, 0x00000100, "null_low", "NULL or near-NULL"),
    (0x3F400000, 0x3F800000, "flash_drom", "flash DROM mapping"),
    (0x3FFAE000, 0x40000000, "dram", "DRAM"),
    (0x3FF80000, 0x3FF82000, "rtc_fast", "RTC fast memory"),
    (0x3FF00000, 0x3FF80000, "peripheral", "peripheral register"),
    (0x40000000, 0x400C2000, "iram", "IRAM"),
    (0x400C2000, 0x40800000, "flash_irom", "flash IROM mapping"),
)
_RISCV_MAP = (
    (0x00000000, 0x00000100, "null_low", "NULL or near-NULL"),
    (0x3C000000, 0x3C800000, "flash_drom", "flash DROM mapping"),
    (0x3FC80000, 0x3FCE0000, "sram", "SRAM"),
    (0x4037C000, 0x403E0000, "iram", "IRAM"),
    (0x42000000, 0x42800000, "flash_irom", "flash instruction cache"),
    (0x60000000, 0x600D0000, "peripheral", "peripheral register"),
)


def _classify(address: int, arch: str) -> dict[str, str]:
    table = _RISCV_MAP if arch == "riscv" else _XTENSA_MAP
    for start, end, region, label in table:
        if start <= address < end:
            return {"region": region, "label": label}
    return {"region": "unknown", "label": "not in a region this decoder knows for this chip"}


def _advice(reason: str, exc: int | None, arch: str) -> tuple[str, str, bool]:
    """Return root_cause, suggested_action, explanation_known."""
    where = ""
    if exc is not None:
        kind = _classify(exc, arch)
        where = f" The fault address is 0x{exc:08x} ({kind['label']})."
        if kind["region"] == "null_low":
            where += " That is a NULL dereference or a field access through a NULL pointer."
    key = reason.strip()
    table: dict[str, tuple[str, str]] = {
        "LoadProhibited": (
            "Xtensa load was prohibited." + where + " The CPU read an address the MMU rejected.",
            "If the fault address is 0, find the NULL pointer. Otherwise the pointer was never initialized or it walked off an object.",
        ),
        "StoreProhibited": (
            "Xtensa store was prohibited." + where + " The CPU wrote an address the MMU rejected.",
            "A store to the flash cache mapping or to address 0 will do this. Check the destination pointer, not the watchdog.",
        ),
        "InstrFetchProhibited": (
            "Instruction fetch was prohibited." + where,
            "The PC is a corrupted function pointer or a data address. Check the last call through a function pointer.",
        ),
        "IllegalInstruction": (
            "The CPU fetched an opcode it does not implement." + where,
            "The PC is in data or in erased flash, or the instruction encoding does not match this core.",
        ),
        "LoadStoreAlignment": (
            "An unaligned load or store was attempted." + where,
            "Do not cast a packed byte pointer to a wider type. Use memcpy or an aligned access.",
        ),
        "LoadStoreError": (
            "A load or store raised a bus error." + where,
            "The address is in a hole or a peripheral that rejected the transfer width.",
        ),
        "IntegerDivideByZero": (
            "Integer divide by zero.",
            "Test the divisor. This is not a memory fault.",
        ),
        "Unhandled debug exception": (
            "A breakpoint or watchpoint fired with no debugger attached.",
            "Remove the BKPT or watchpoint, or attach a debugger. This is not a NULL dereference.",
        ),
        "Interrupt wdt timeout on CPU0": (
            "The interrupt watchdog on CPU0 expired. An interrupt ran too long or interrupts were masked.",
            "Look for a critical section or an ISR that does not return. This is not a load/store fault.",
        ),
        "Interrupt wdt timeout on CPU1": (
            "The interrupt watchdog on CPU1 expired.",
            "Same as CPU0: an ISR or a mask on the second core overran the interrupt watchdog.",
        ),
        "Interrupt wdt timeout": (
            "The interrupt watchdog expired.",
            "An ISR or a section with interrupts masked overran the watchdog. This is not a pointer bug.",
        ),
        "Task watchdog got triggered": (
            "A FreeRTOS task missed the task watchdog.",
            "The task never returned to the idle/watchdog point. Look for a stuck loop or a lock, not for a bad address.",
        ),
        "Cache disabled but cached memory region accessed": (
            "Code touched a cached flash window while the cache was disabled.",
            "Do not call flash-mapped functions from a context that has disabled the cache (a typical SPI-flash ISR mistake).",
        ),
        "Brownout detector was triggered": (
            "The brownout detector reset the chip. The supply sagged.",
            "This is electrical. Check the regulator, the USB cable, and the bulk capacitor. It is not a firmware pointer bug.",
        ),
        "Load access fault": (
            "RISC-V load access fault (mcause 5)." + where,
            "On ESP32-C3/C6/H2 this is the analogue of LoadProhibited. MTVAL holds the address. A zero address is a NULL read.",
        ),
        "Store/AMO access fault": (
            "RISC-V store/AMO access fault (mcause 7)." + where,
            "A write went to an unmapped address. MTVAL holds it. A zero address is a NULL write.",
        ),
        "Instruction access fault": (
            "RISC-V instruction access fault (mcause 1)." + where,
            "MEPC is not executable memory. A corrupted function pointer or a jump into a peripheral will do this.",
        ),
        "Illegal instruction": (
            "RISC-V illegal instruction (mcause 2).",
            "MEPC points at an opcode this core does not implement, often because the PC landed in data.",
        ),
        "Load address misaligned": (
            "RISC-V load address misaligned (mcause 4)." + where,
            "ESP32-C3/C6 do not allow unaligned loads. Copy the bytes out before widening them.",
        ),
        "Store/AMO address misaligned": (
            "RISC-V store address misaligned (mcause 6)." + where,
            "The store address is not aligned to the access size.",
        ),
        "Instruction address misaligned": (
            "RISC-V instruction address misaligned (mcause 0)." + where,
            "The PC is not aligned. A corrupted return address is the usual cause.",
        ),
        "abort()": (
            "Software called abort()." + (f" PC was {where.strip()}." if exc is not None else ""),
            "abort() is a deliberate trap (a failed assert or an unhandled C++ exception). Read the message above the abort line; do not treat it as a load fault.",
        ),
    }
    # IDF sometimes appends "on CPU0" only; also accept the reason with extra trailing text already in the key.
    if key in table:
        cause, action = table[key]
        return cause, action, True
    return (
        f"ESP-IDF reported {key!r}. HDA has no specific explanation for this reason.",
        "Look this reason up in the ESP-IDF panic-handler docs for the IDF version that printed the log. No generic pointer or watchdog fix is suggested.",
        False,
    )


def decode_esp32_panic(log_text: str, elf_path: str | None = None) -> dict[str, Any]:
    """Decode one ESP-IDF log. A log with no panic returns ``status: NO_PANIC``."""
    if not isinstance(log_text, str):
        raise HdaError("INVALID_INPUT", "serial_log must be text", field="serial_log")
    panic = _PANIC_RE.search(log_text)
    abort = _ABORT_RE.search(log_text)
    reset = _RESET_RE.search(log_text)
    boot = _BOOT_RE.search(log_text)
    backtrace = _BACKTRACE_RE.search(log_text)

    registers: dict[str, str] = {}
    for name, value in _REG_RE.findall(log_text):
        if name in _KNOWN_REGS:
            registers[name] = value

    riscv = any(name in registers for name in ("MEPC", "MCAUSE", "MTVAL"))
    xtensa = any(name in registers for name in ("EXCVADDR", "EXCCAUSE", "PS"))
    if riscv and not xtensa:
        arch = "riscv"
    elif xtensa and not riscv:
        arch = "xtensa"
    else:
        arch = "unknown"

    frames: list[dict[str, Any]] = []
    if backtrace:
        for pair in backtrace.group(1).split():
            pc_text, _, sp_text = pair.partition(":")
            if pc_text and sp_text:
                frames.append({"pc": pc_text, "sp": sp_text})

    reset_info = None
    if reset:
        reset_info = {"code": f"0x{reset.group(1)}", "reason": reset.group(2)}
    boot_info = None
    if boot:
        boot_info = {"code": f"0x{boot.group(1)}", "mode": boot.group(2)}

    if panic is None and abort is None:
        log.info("esp32 log has no panic (reset=%s)", reset_info)
        return {
            "status": "NO_PANIC",
            "panic_found": False,
            "target": "ESP-IDF",
            "panic_reason": None,
            "core_id": None,
            "root_cause": "No Guru Meditation panic and no abort() call in this log.",
            "suggested_action": (
                "Nothing to fix from this log. "
                + (
                    f"The ROM boot record is {reset_info['reason']}, which is a reset reason, not a crash."
                    if reset_info
                    else "There is no crash dump here."
                )
            ),
            "reset": reset_info,
            "boot": boot_info,
            "registers": registers,
            "backtrace_frames": frames,
            "explanation_known": False,
        }

    if panic is not None:
        core_id = int(panic.group(1))
        reason = panic.group(2).strip()
        pc_text = None
    else:
        assert abort is not None
        core_id = int(abort.group(2))
        reason = "abort()"
        pc_text = abort.group(1)

    exc_text = registers.get("EXCVADDR") or registers.get("MTVAL")
    exc_addr = (
        int(exc_text, 16)
        if exc_text
        else (int(pc_text, 16) if reason == "abort()" and pc_text else None)
    )
    if arch == "unknown":
        arch = (
            "riscv"
            if reason
            in {
                "Load access fault",
                "Store/AMO access fault",
                "Instruction access fault",
                "Illegal instruction",
                "Load address misaligned",
                "Store/AMO address misaligned",
                "Instruction address misaligned",
            }
            else "xtensa"
        )

    cause, action, known = _advice(reason, exc_addr, arch)
    fault_region = _classify(exc_addr, arch) if exc_addr is not None else None

    symbol_warnings: list[str] = []
    if elf_path:
        for frame in frames:
            try:
                resolved = resolve_address(elf_path, int(frame["pc"], 16))
            except (ValueError, HdaError) as exc:
                resolved = {"status": "ERROR", "error": {"code": "ELF", "message": str(exc)}}
            frame["symbol"] = resolved
            if resolved.get("status") == "ERROR":
                symbol_warnings.append(
                    resolved.get("error", {}).get("message", "ELF resolve failed")
                )

    return {
        "status": "DIAGNOSED",
        "panic_found": True,
        "target": "ESP32-C3/C6/H2 (RISC-V)"
        if arch == "riscv"
        else "ESP32 (Xtensa)"
        if arch == "xtensa"
        else "ESP-IDF",
        "architecture": arch,
        "core_id": core_id,
        "panic_reason": reason,
        "root_cause": cause,
        "suggested_action": action,
        "explanation_known": known,
        "fault_address": f"0x{exc_addr:08x}" if exc_addr is not None else None,
        "fault_region": fault_region,
        "registers": registers,
        "backtrace_frames": frames,
        "reset": reset_info,
        "boot": boot_info,
        "warnings": symbol_warnings,
    }
