"""ARM Cortex-M fault-status decoder.

Decodes CFSR (MMFSR, BFSR, UFSR), HFSR, and SFSR, classifies BFAR/MMFAR, and
optionally attaches an exception frame and ELF symbols. Bits that the selected
core does not implement are reported as unexpected, not as a real fault.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict

from hda.debugger.cores import core_profile, normalize_core
from hda.debugger.elf import resolve_address
from hda.debugger.memory import classify_address, normalize_family
from hda.debugger.stack import decode_exc_return, decode_stack_frame
from hda.errors import HdaError
from hda.hexutil import fmt_u32
from hda.log import get_logger

log = get_logger(__name__)

_CFSR_CORES = {"M3", "M4", "M7", "M33", "M55"}
_V8_MAIN = {"M33", "M55"}
_HFSR_CORES = _CFSR_CORES
_SFSR_CORES = {"M23", "M33", "M55"}
_NO_CFSR = {"M0", "M0+", "M23"}

# Reserved CFSR bits on every architecture. v8-M-only bits are handled separately.
_CFSR_RESERVED = (1 << 2) | (1 << 6) | (1 << 14) | (1 << 21) | (1 << 22) | (1 << 23) | (0xFC000000)
_V8_ONLY_MASK = (1 << 5) | (1 << 13) | (1 << 20)


class FaultDiagnosis(BaseModel):
    """Decoded fault. ``to_dict`` is the stable tool payload."""

    model_config = ConfigDict(extra="forbid")

    status: str
    fault_type: str
    severity: str
    cause_summary: str
    details: list[str]
    fault_address: str | None = None
    fault_address_register: str | None = None
    fault_address_reliable: bool = False
    fault_region: dict[str, Any] | None = None
    pc_address: str | None = None
    pc_region: dict[str, Any] | None = None
    suggested_fix: str
    bits_set: list[str]
    warnings: list[str]
    core: str
    registers: dict[str, str | None]
    stack_frame: dict[str, Any] | None = None
    symbols: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


@dataclass(frozen=True)
class _Bit:
    name: str
    mask: int
    source: str
    kind: str
    priority: int
    fault_type: str
    summary: str
    fix: str


_BITS: tuple[_Bit, ...] = (
    _Bit(
        "IACCVIOL",
        1 << 0,
        "cfsr",
        "cfsr",
        30,
        "MemManage (IACCVIOL)",
        "MemManage fault on an instruction fetch. The MPU marked the target execute-never, or the fetch missed every MPU region.",
        "Check the MPU region covering the program counter, including the XN bit, and confirm the vector table itself is executable.",
    ),
    _Bit(
        "DACCVIOL",
        1 << 1,
        "cfsr",
        "cfsr",
        50,
        "MemManage (DACCVIOL)",
        "MemManage fault on a data access. The MPU denied a read or a write.",
        "The faulting address is in MMFAR when MMARVALID is set. Compare it with the MPU regions and the access size.",
    ),
    _Bit(
        "MUNSTKERR",
        1 << 3,
        "cfsr",
        "cfsr",
        22,
        "MemManage (MUNSTKERR)",
        "MemManage fault while unstacking on exception return. The stacked frame could not be read under the MPU.",
        "The stack pointer was outside an MPU-allowed region at exception return. BFAR/MMFAR do not record this address.",
    ),
    _Bit(
        "MSTKERR",
        1 << 4,
        "cfsr",
        "cfsr",
        21,
        "MemManage (MSTKERR)",
        "MemManage fault while stacking the exception frame. The stack pointer was already illegal when the exception was taken.",
        "The stack overflowed an MPU region before the exception. Raise the region limit or the stack allocation.",
    ),
    _Bit(
        "MLSPERR",
        1 << 5,
        "cfsr",
        "v8m",
        24,
        "MemManage (MLSPERR)",
        "ARMv8-M MemManage fault during lazy floating-point state preservation.",
        "The extended frame (104 bytes) did not fit in an MPU-allowed stack region. This bit does not exist on M3, M4, or M7.",
    ),
    _Bit(
        "MMARVALID",
        1 << 7,
        "cfsr",
        "flag",
        200,
        "MemManage",
        "MMARVALID: MMFAR holds the address of a precise MemManage data fault.",
        "Read MMFAR at 0xE000ED34. It is the same register as BFAR.",
    ),
    _Bit(
        "IBUSERR",
        1 << 8,
        "cfsr",
        "cfsr",
        31,
        "BusFault (IBUSERR)",
        "Bus fault on an instruction fetch. The program counter is in memory the bus rejected.",
        "The PC is unmapped, in a peripheral, or in XN memory that was reported as a bus fault. Check VTOR and the last branch.",
    ),
    _Bit(
        "PRECISERR",
        1 << 9,
        "cfsr",
        "cfsr",
        51,
        "BusFault (Precise)",
        "Precise data bus fault. The instruction and, when BFARVALID is set, the address are exact.",
        "Use the BFAR region, not a generic peripheral-clock hint.",
    ),
    _Bit(
        "IMPRECISERR",
        1 << 10,
        "cfsr",
        "cfsr",
        70,
        "BusFault (Imprecise)",
        "Imprecise data bus fault from a buffered write. The faulting instruction is earlier than the handler.",
        "Insert a DSB (and often a read-back) after the store so the fault becomes precise. BFAR is not reliable for an imprecise fault.",
    ),
    _Bit(
        "UNSTKERR",
        1 << 11,
        "cfsr",
        "cfsr",
        23,
        "BusFault (UNSTKERR)",
        "Bus fault while unstacking on exception return. The stacked PC, LR, or xPSR could not be read.",
        "The stack pointer was corrupt or outside real SRAM at exception return. BFAR does not hold that address.",
    ),
    _Bit(
        "STKERR",
        1 << 12,
        "cfsr",
        "cfsr",
        20,
        "BusFault (STKERR)",
        "Bus fault while stacking the exception frame. The stack pointer was already outside real memory when the exception was taken.",
        "This is a stack that ran out of implemented SRAM, or a corrupted SP, before the exception. BFAR does not hold the stacking address.",
    ),
    _Bit(
        "LSPERR",
        1 << 13,
        "cfsr",
        "v8m",
        25,
        "BusFault (LSPERR)",
        "ARMv8-M bus fault during lazy floating-point state preservation.",
        "The lazy FPU frame was reserved in memory the bus rejected. This bit is reserved on M3, M4, and M7.",
    ),
    _Bit(
        "BFARVALID",
        1 << 15,
        "cfsr",
        "flag",
        200,
        "BusFault",
        "BFARVALID: BFAR holds the address of a precise data bus fault.",
        "Read BFAR at 0xE000ED34. It is the same register as MMFAR.",
    ),
    _Bit(
        "UNDEFINSTR",
        1 << 16,
        "cfsr",
        "cfsr",
        40,
        "UsageFault (UNDEFINSTR)",
        "Undefined instruction. The CPU fetched an opcode it does not implement.",
        "The PC landed in data, a literal pool, or corrupted flash, or a function pointer lost its Thumb bit. Disassemble the halfword at PC.",
    ),
    _Bit(
        "INVSTATE",
        1 << 17,
        "cfsr",
        "cfsr",
        41,
        "UsageFault (INVSTATE)",
        "Invalid instruction-set state. On Cortex-M the Thumb bit (EPSR.T) was clear, so the core was asked to execute in an Arm state it does not have.",
        "Set bit 0 on every function pointer, vector, and branch target. A stacked xPSR with T clear is the same bug on the way into the handler.",
    ),
    _Bit(
        "INVPC",
        1 << 18,
        "cfsr",
        "cfsr",
        42,
        "UsageFault (INVPC)",
        "Invalid EXC_RETURN on exception return. The value in LR failed the integrity check.",
        "The handler did not preserve LR, or it branched to a return address that is not an EXC_RETURN value.",
    ),
    _Bit(
        "NOCP",
        1 << 19,
        "cfsr",
        "cfsr",
        43,
        "UsageFault (NOCP)",
        "No coprocessor. The instruction targeted a coprocessor that is disabled or absent, almost always CP10/CP11 (the FPU).",
        "Enable the FPU in CPACR (bits 20-23) before any floating-point instruction, including an ISR that the compiler compiled with the hard-float ABI. On M3 there is no FPU; the instruction itself is wrong.",
    ),
    _Bit(
        "STKOF",
        1 << 20,
        "cfsr",
        "v8m",
        18,
        "UsageFault (STKOF)",
        "ARMv8-M stack-limit fault. PSP or MSP went below PSPLIM or MSPLIM.",
        "The stack allocation is smaller than the limit that was programmed, or the limit was left at a value that the stack already passed. This bit is reserved on M3, M4, and M7.",
    ),
    _Bit(
        "UNALIGNED",
        1 << 24,
        "cfsr",
        "cfsr",
        55,
        "UsageFault (UNALIGNED)",
        "Unaligned access trap. CCR.UNALIGN_TRP is set and a load or store was not naturally aligned.",
        "The trap is optional: it fires only when CCR.UNALIGN_TRP is 1. Align the pointer or clear the trap if unaligned access is intentional.",
    ),
    _Bit(
        "DIVBYZERO",
        1 << 25,
        "cfsr",
        "cfsr",
        54,
        "UsageFault (DIVBYZERO)",
        "Integer divide by zero. An SDIV or UDIV used a divisor of zero while CCR.DIV_0_TRP was set.",
        "The trap is optional and exists on cores with hardware divide (M3 and later mainline). Test the divisor. M0, M0+, and M23 have no divide instruction and no DIVBYZERO bit.",
    ),
    _Bit(
        "VECTTBL",
        1 << 1,
        "hfsr",
        "hfsr",
        12,
        "HardFault (VECTTBL)",
        "HFSR.VECTTBL: a bus fault occurred while reading the vector table on exception entry. CFSR is often zero because the fault happened before a configurable fault was recorded.",
        "VTOR is unmapped, misaligned, or points at memory that faults. VTOR must be aligned to at least 32 words (more when more vectors are fitted).",
    ),
    _Bit(
        "FORCED",
        1 << 30,
        "hfsr",
        "hfsr",
        90,
        "HardFault (FORCED)",
        "HFSR.FORCED: a configurable fault was escalated to HardFault because its handler is disabled or could not be taken.",
        "Enable the UsageFault, BusFault, or MemManage handler (SHCSR) if you want the original fault to stay there. The cause is the CFSR bit, not the escalation itself.",
    ),
    _Bit(
        "DEBUGEVT",
        1 << 31,
        "hfsr",
        "hfsr",
        96,
        "HardFault (DEBUGEVT)",
        "HFSR.DEBUGEVT: a debug event was escalated to HardFault because halting debug is not enabled.",
        "A BKPT, watchpoint, or vector catch fired with no debugger attached. Remove the breakpoint or enable halting debug.",
    ),
    _Bit(
        "INVEP",
        1 << 0,
        "sfsr",
        "sfsr",
        16,
        "SecureFault (INVEP)",
        "SecureFault INVEP: invalid entry point. A non-secure branch targeted a secure address that is not a valid SG entry.",
        "The target needs an SG instruction and must be marked non-secure-callable. This register exists only with the ARMv8-M Security Extension.",
    ),
    _Bit(
        "INVIS",
        1 << 1,
        "sfsr",
        "sfsr",
        16,
        "SecureFault (INVIS)",
        "SecureFault INVIS: invalid integrity signature on exception return.",
        "The stacked integrity signature did not match. The secure stack was overwritten or the exception return used the wrong stack.",
    ),
    _Bit(
        "INVER",
        1 << 2,
        "sfsr",
        "sfsr",
        16,
        "SecureFault (INVER)",
        "SecureFault INVER: invalid exception return from a secure state check.",
        "EXC_RETURN's security bits do not match the state being returned to.",
    ),
    _Bit(
        "AUVIOL",
        1 << 3,
        "sfsr",
        "sfsr",
        16,
        "SecureFault (AUVIOL)",
        "SecureFault AUVIOL: attribution-unit violation.",
        "The SAU or IDAU rejected the access. Check the SAU region and the IDAU's built-in map.",
    ),
    _Bit(
        "INVTRAN",
        1 << 4,
        "sfsr",
        "sfsr",
        16,
        "SecureFault (INVTRAN)",
        "SecureFault INVTRAN: invalid secure/non-secure transition.",
        "A branch tried to switch security state without a legal gateway or exception return.",
    ),
    _Bit(
        "SFSR.LSPERR",
        1 << 5,
        "sfsr",
        "sfsr",
        16,
        "SecureFault (LSPERR)",
        "SecureFault during lazy floating-point state preservation.",
        "The lazy stack slot is not allowed for the security state that owns the FPU context.",
    ),
    _Bit(
        "SFARVALID",
        1 << 6,
        "sfsr",
        "flag",
        200,
        "SecureFault",
        "SFARVALID: SFAR holds the address of the secure fault.",
        "Read SFAR at 0xE000EDE8.",
    ),
    _Bit(
        "LSERR",
        1 << 7,
        "sfsr",
        "sfsr",
        16,
        "SecureFault (LSERR)",
        "SecureFault LSERR: lazy state preservation error that could not be attributed more precisely.",
        "See the lazy-stacking rules in the Armv8-M architecture manual. SFAR is not valid for LSERR.",
    ),
)


def _applies(bit: _Bit, core: str) -> bool:
    if bit.kind == "flag":
        return False
    if core == "auto":
        return True
    if bit.kind == "v8m":
        return core in _V8_MAIN
    if bit.source == "cfsr":
        return core in _CFSR_CORES
    if bit.source == "hfsr":
        return core in _HFSR_CORES
    if bit.source == "sfsr":
        return core in _SFSR_CORES
    return False


def _value_for(bit: _Bit, cfsr: int, hfsr: int, sfsr: int) -> int:
    if bit.source == "cfsr":
        return cfsr
    if bit.source == "hfsr":
        return hfsr
    return sfsr


class ArmFaultDecoder:
    """Decodes Cortex-M3/M4/M7/M33/M55 fault registers, and says so when the core has none."""

    MMFSR_IACCVIOL = 1 << 0
    MMFSR_DACCVIOL = 1 << 1
    MMFSR_MUNSTKERR = 1 << 3
    MMFSR_MSTKERR = 1 << 4
    MMFSR_MLSPERR = 1 << 5
    MMFSR_MMARVALID = 1 << 7
    BFSR_IBUSERR = 1 << 8
    BFSR_PRECISERR = 1 << 9
    BFSR_IMPRECISERR = 1 << 10
    BFSR_UNSTKERR = 1 << 11
    BFSR_STKERR = 1 << 12
    BFSR_LSPERR = 1 << 13
    BFSR_BFARVALID = 1 << 15
    UFSR_UNDEFINSTR = 1 << 16
    UFSR_INVSTATE = 1 << 17
    UFSR_INVPC = 1 << 18
    UFSR_NOCP = 1 << 19
    UFSR_STKOF = 1 << 20
    UFSR_UNALIGNED = 1 << 24
    UFSR_DIVBYZERO = 1 << 25
    HFSR_VECTTBL = 1 << 1
    HFSR_FORCED = 1 << 30
    HFSR_DEBUGEVT = 1 << 31

    @classmethod
    def decode_cfsr(
        cls,
        cfsr_val: int,
        hfsr_val: int | None = None,
        bfar_val: int | None = None,
        mmfar_val: int | None = None,
        pc_val: int | None = None,
        sfsr_val: int | None = None,
        sfar_val: int | None = None,
        core: str = "auto",
        family: str | None = None,
        exc_return: int | None = None,
        stacked_frame: bytes | None = None,
        elf_path: str | None = None,
        fpccr: int | None = None,
    ) -> FaultDiagnosis:
        """Decode CFSR (0xE000ED28) and the related status registers."""
        for label, value in (
            ("cfsr", cfsr_val),
            ("hfsr", hfsr_val),
            ("bfar", bfar_val),
            ("mmfar", mmfar_val),
            ("pc", pc_val),
            ("sfsr", sfsr_val),
            ("sfar", sfar_val),
            ("exc_return", exc_return),
            ("fpccr", fpccr),
        ):
            if value is not None and (value < 0 or value > 0xFFFFFFFF):
                raise HdaError("INVALID_HEX", f"{label} does not fit in 32 bits", field=label)

        core_id = normalize_core(core)
        family_id = normalize_family(family)
        profile = core_profile(core_id)
        cfsr = cfsr_val
        hfsr = hfsr_val or 0
        sfsr = sfsr_val or 0
        warnings: list[str] = []
        details: list[str] = []
        bits_set: list[str] = []
        candidates: list[_Bit] = []

        if profile is not None and not profile.has_cfsr and (cfsr or hfsr):
            warnings.append(
                f"{profile.name} does not implement CFSR or HFSR. "
                "The value was not decoded as a fault status. "
                "Capture the exception stack frame from the stack pointer instead."
            )
        elif profile is not None and core_id == "M23" and cfsr:
            warnings.append(
                "Cortex-M23 has stack-limit registers but no CFSR, so there is no STKOF bit to read."
            )

        if profile is not None and not profile.has_sfsr and sfsr_val:
            warnings.append(
                f"{profile.name} has no SFSR. SFSR is an ARMv8-M Security Extension register "
                "(M23, M33, M55, and only when TrustZone is fitted)."
            )

        for bit in _BITS:
            source_value = _value_for(bit, cfsr, hfsr, sfsr)
            if sfsr_val is None and bit.source == "sfsr":
                continue
            if hfsr_val is None and bit.source == "hfsr":
                continue
            if not source_value & bit.mask:
                continue
            if not _applies(bit, core_id):
                # Flags are interpreted with the fault they belong to, below.
                # A core with no CFSR, and v7-M cores with a v8-M-only bit, get one
                # summary warning rather than one warning per bit.
                if bit.kind == "flag":
                    continue
                if profile is not None and not profile.has_cfsr:
                    continue
                if bit.kind == "v8m" and core_id in _CFSR_CORES:
                    continue
                warnings.append(
                    f"Bit {bit.name} is set, but {profile.name if profile else core_id} "
                    "does not implement it. It was not reported as a fault."
                )
                continue
            if bit.kind == "flag":
                details.append(bit.summary)
                continue
            if bit.kind == "v8m" and core_id == "auto":
                warnings.append(
                    f"{bit.name} is an ARMv8-M Mainline bit (Cortex-M33/M55). "
                    "It is reserved on Cortex-M3/M4/M7. Pass core= to lock the interpretation."
                )
            bits_set.append(bit.name)
            details.append(bit.summary)
            candidates.append(bit)

        reserved = cfsr & _CFSR_RESERVED
        if reserved and (core_id == "auto" or core_id in _CFSR_CORES):
            warnings.append(
                f"Reserved CFSR bits are set ({fmt_u32(reserved)}). "
                "Those bits should read as zero; the register value may be the wrong address or corrupted."
            )
        v8_unexpected = cfsr & _V8_ONLY_MASK
        if v8_unexpected and profile is not None and core_id not in _V8_MAIN and profile.has_cfsr:
            warnings.append(
                f"ARMv8-M-only CFSR bits are set ({fmt_u32(v8_unexpected)}) on {profile.name}. "
                "STKOF, MLSPERR, and LSPERR are reserved on this core and were not decoded as faults."
            )

        mmar_valid = bool(cfsr & cls.MMFSR_MMARVALID) and (
            core_id == "auto" or core_id in _CFSR_CORES
        )
        bfar_valid = bool(cfsr & cls.BFSR_BFARVALID) and (
            core_id == "auto" or core_id in _CFSR_CORES
        )
        precise = bool(cfsr & cls.BFSR_PRECISERR)
        data_mm = bool(cfsr & (cls.MMFSR_DACCVIOL | cls.MMFSR_IACCVIOL))
        stacking = bool(
            cfsr & (cls.BFSR_UNSTKERR | cls.BFSR_STKERR | cls.MMFSR_MUNSTKERR | cls.MMFSR_MSTKERR)
        )

        fault_address: str | None = None
        fault_register: str | None = None
        reliable = False
        fault_region: dict[str, Any] | None = None

        if mmar_valid and data_mm and not precise:
            if mmfar_val is None:
                details.append(
                    "MMARVALID is set but no MMFAR value was provided. "
                    "The address is in the MMFAR register at 0xE000ED34, which is the same register as BFAR."
                )
            else:
                fault_address = fmt_u32(mmfar_val)
                fault_register = "MMFAR"
                reliable = True
                fault_region = classify_address(mmfar_val, family=family_id).to_dict()
                details.append(
                    f"MemManage Fault Address (MMFAR): {fault_address} ({fault_region['label']})."
                )
        elif mmar_valid and mmfar_val is not None and not data_mm:
            details.append(
                "MMARVALID is set without a MemManage data fault. MMFAR was not used as the fault address."
            )
        elif mmfar_val is not None and not mmar_valid:
            details.append(
                "An MMFAR value was provided but MMARVALID is clear, so MMFAR was not used as the fault address."
            )

        if bfar_valid and precise:
            if bfar_val is None:
                details.append("BFARVALID is set but no BFAR value was provided. Read 0xE000ED34.")
            else:
                fault_address = fmt_u32(bfar_val)
                fault_register = "BFAR"
                reliable = True
                fault_region = classify_address(bfar_val, family=family_id).to_dict()
                details.append(
                    f"BusFault Address (BFAR): {fault_address} ({fault_region['label']})."
                )
        elif bfar_valid and bfar_val is not None and not precise:
            details.append(
                "BFARVALID is set but there is no precise data bus fault "
                "(stacking and unstacking faults do not record their address in BFAR, "
                "and an imprecise fault's BFAR is not reliable). BFAR was not used as the fault address."
            )

        if mmar_valid and bfar_valid:
            details.append(
                "BFAR and MMFAR are the same physical register at 0xE000ED34. Only one valid bit should be set."
            )

        if stacking and (bfar_val is not None or mmfar_val is not None):
            details.append(
                "A stacking or unstacking fault does not deposit the bad stack address in BFAR or MMFAR."
            )

        pc_address = fmt_u32(pc_val) if pc_val is not None else None
        pc_region = (
            classify_address(pc_val, family=family_id).to_dict() if pc_val is not None else None
        )
        if pc_region is not None and pc_address is not None:
            details.append(f"PC {pc_address} is in {pc_region['label']}.")

        stack_payload: dict[str, Any] | None = None
        if stacked_frame is not None:
            stack_payload = decode_stack_frame(
                stacked_frame,
                exc_return=exc_return,
                core=core_id,
                fpccr=fpccr,
            )
        elif exc_return is not None:
            stack_payload = {
                "status": "EXC_RETURN_ONLY",
                "exc_return": decode_exc_return(exc_return, core=core_id),
                "warnings": [],
            }
        if (
            stack_payload is not None
            and stack_payload.get("xpsr")
            and not stack_payload["xpsr"]["thumb"]
            and cfsr & cls.UFSR_INVSTATE
        ):
            details.append(
                "INVSTATE agrees with the stacked xPSR: the Thumb bit was clear in the frame that was pushed."
            )

        symbols: dict[str, Any] | None = None
        if elf_path and pc_val is not None:
            symbols = {"pc": resolve_address(elf_path, pc_val)}
            if stack_payload and stack_payload.get("registers"):
                stacked_pc = int(stack_payload["registers"]["pc"], 16)
                symbols["stacked_pc"] = resolve_address(elf_path, stacked_pc)

        if sfar_val is not None and sfsr_val is not None and sfsr & (1 << 6):
            sfar_region = classify_address(sfar_val, family=family_id).to_dict()
            details.append(
                f"Secure Fault Address (SFAR): {fmt_u32(sfar_val)} ({sfar_region['label']})."
            )
            if fault_address is None:
                fault_address = fmt_u32(sfar_val)
                fault_register = "SFAR"
                reliable = True
                fault_region = sfar_region
        elif sfsr_val is not None and sfsr & (1 << 6) and sfar_val is None:
            details.append("SFARVALID is set but no SFAR value was provided. Read 0xE000EDE8.")

        real = [bit for bit in candidates if bit.kind != "flag"]
        # FORCED is real but should not hide the configurable fault.
        primary_pool = [bit for bit in real if bit.name != "FORCED"] or real
        primary = min(primary_pool, key=lambda bit: bit.priority) if primary_pool else None

        if profile is not None and not profile.has_cfsr and (cfsr or hfsr):
            status = "UNSUPPORTED_CORE"
            fault_type = "Unsupported register for this core"
            severity = "INFO"
            cause = warnings[0]
            fix = profile.summary + " Pass the stacked frame to decode_exception_frame."
        elif primary is None:
            status = "NO_FAULT_BITS"
            fault_type = "No fault bits set"
            severity = "NONE"
            cause = (
                "CFSR, HFSR, and SFSR have no implemented fault bits set. "
                "This is not a fault dump, or the handler cleared the registers before they were read."
            )
            fix = "No fix is suggested, because no fault bit is set. Confirm the register addresses and that they were read before software wrote them."
        else:
            status = "DIAGNOSED"
            fault_type = primary.fault_type
            severity = "DEBUG" if primary.name == "DEBUGEVT" else "FATAL"
            cause = primary.summary
            fix = primary.fix
            if (
                reliable
                and fault_region is not None
                and primary.name in {"PRECISERR", "DACCVIOL", "IACCVIOL", "AUVIOL"}
            ):
                cause = f"{primary.summary} Address {fault_address} is {fault_region['label']}."
                fix = str(fault_region["advice"])
            elif primary.name == "PRECISERR" and not reliable:
                fix = "BFARVALID is clear, so the precise address was not latched. Capture BFAR from 0xE000ED34 on the next fault."

        if len(real) > 1:
            others = [bit.name for bit in real if bit is not primary]
            details.append("Also set: " + ", ".join(others) + ".")

        registers = {
            "cfsr": fmt_u32(cfsr),
            "hfsr": fmt_u32(hfsr) if hfsr_val is not None else None,
            "bfar": fmt_u32(bfar_val) if bfar_val is not None else None,
            "mmfar": fmt_u32(mmfar_val) if mmfar_val is not None else None,
            "sfsr": fmt_u32(sfsr) if sfsr_val is not None else None,
            "sfar": fmt_u32(sfar_val) if sfar_val is not None else None,
            "pc": pc_address,
        }
        log.info("decoded fault status=%s type=%s bits=%s", status, fault_type, bits_set)
        return FaultDiagnosis(
            status=status,
            fault_type=fault_type,
            severity=severity,
            cause_summary=cause,
            details=details,
            fault_address=fault_address,
            fault_address_register=fault_register,
            fault_address_reliable=reliable,
            fault_region=fault_region,
            pc_address=pc_address,
            pc_region=pc_region,
            suggested_fix=fix,
            bits_set=bits_set,
            warnings=warnings,
            core=core_id,
            registers=registers,
            stack_frame=stack_payload,
            symbols=symbols,
        )
