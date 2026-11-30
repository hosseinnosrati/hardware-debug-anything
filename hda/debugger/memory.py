"""Cortex-M address-region classification and per-family memory maps.

The architectural map (Armv7-M / Armv8-M) is the default. Device windows refine
the label when a family is known. Advice is chosen from the region so an SRAM
fault is not described as a peripheral-clock problem.
"""

from __future__ import annotations

from dataclasses import dataclass

from hda.errors import HdaError
from hda.hexutil import fmt_u32

# Half-open ranges [start, end) for code/flash *contents*.
# Stack ranges are stored the same way, but a valid initial SP is in (start, end].


@dataclass(frozen=True)
class Range:
    start: int
    end: int

    def contains(self, address: int) -> bool:
        return self.start <= address < self.end

    def holds_initial_sp(self, sp: int) -> bool:
        """Initial MSP/PSP points at the first address above the live stack."""
        return self.start < sp <= self.end


@dataclass(frozen=True)
class FamilyMap:
    """Executable and RAM windows for one device family.

    Windows are the *maximum* size used by that family so a larger part is not
    rejected. A smaller part can still place its stack inside the window; a
    precise bus fault is what says the exact offset is unimplemented.
    """

    name: str
    flash: tuple[Range, ...]
    ram: tuple[Range, ...]
    note: str


def _r(start: int, end: int) -> Range:
    return Range(start, end)


FAMILIES: dict[str, FamilyMap] = {
    "stm32f0": FamilyMap(
        "STM32F0",
        (_r(0x08000000, 0x08040000),),
        (_r(0x20000000, 0x20008000),),
        "STM32F0 flash at 0x08000000, SRAM up to 32 KB.",
    ),
    "stm32f1": FamilyMap(
        "STM32F1",
        (_r(0x08000000, 0x08080000),),
        (_r(0x20000000, 0x20018000),),
        "STM32F1 flash at 0x08000000 (up to 512 KB), SRAM up to 96 KB.",
    ),
    "stm32f3": FamilyMap(
        "STM32F3",
        (_r(0x08000000, 0x08080000),),
        (_r(0x20000000, 0x20010000),),
        "STM32F3 flash at 0x08000000, SRAM up to 64 KB. CCM is not used as the default stack.",
    ),
    "stm32f4": FamilyMap(
        "STM32F4",
        (_r(0x08000000, 0x08200000),),
        (_r(0x20000000, 0x20030000), _r(0x10000000, 0x10010000)),
        "STM32F4 flash at 0x08000000 (up to 2 MB), SRAM up to 192 KB, CCM SRAM at 0x10000000.",
    ),
    "stm32f7": FamilyMap(
        "STM32F7",
        (_r(0x08000000, 0x08200000), _r(0x00200000, 0x00400000)),
        (_r(0x20000000, 0x20080000),),
        "STM32F7 flash at 0x08000000 and the ITCM alias at 0x00200000. SRAM up to 512 KB.",
    ),
    "stm32g0": FamilyMap(
        "STM32G0",
        (_r(0x08000000, 0x08080000),),
        (_r(0x20000000, 0x20020000),),
        "STM32G0 flash at 0x08000000, SRAM up to 128 KB.",
    ),
    "stm32g4": FamilyMap(
        "STM32G4",
        (_r(0x08000000, 0x08080000),),
        (_r(0x20000000, 0x20020000), _r(0x10000000, 0x10008000)),
        "STM32G4 flash at 0x08000000, SRAM up to 128 KB, CCM at 0x10000000.",
    ),
    "stm32l4": FamilyMap(
        "STM32L4",
        (_r(0x08000000, 0x08100000),),
        (_r(0x20000000, 0x20040000), _r(0x10000000, 0x10008000)),
        "STM32L4 flash at 0x08000000 (up to 1 MB), SRAM up to 256 KB.",
    ),
    "stm32h5": FamilyMap(
        "STM32H5",
        (_r(0x08000000, 0x08200000),),
        (_r(0x20000000, 0x200C0000),),
        "STM32H5 flash at 0x08000000, SRAM up to 768 KB at 0x20000000.",
    ),
    "stm32h7": FamilyMap(
        "STM32H7",
        (_r(0x08000000, 0x08200000), _r(0x00000000, 0x00010000)),
        (
            _r(0x20000000, 0x20020000),
            _r(0x24000000, 0x24080000),
            _r(0x30000000, 0x30048000),
            _r(0x38000000, 0x38010000),
            _r(0x38800000, 0x38801000),
        ),
        "STM32H7 flash at 0x08000000, ITCM at 0x00000000, DTCM at 0x20000000, AXI SRAM at 0x24000000.",
    ),
    "rp2040": FamilyMap(
        "RP2040",
        (_r(0x10000000, 0x11000000),),
        (_r(0x20000000, 0x20042000), _r(0x21000000, 0x21060000)),
        "RP2040 XIP flash at 0x10000000 (16 MB window) and 264 KB SRAM ending at 0x20042000.",
    ),
    "nrf52832": FamilyMap(
        "nRF52832",
        (_r(0x00000000, 0x00080000),),
        (_r(0x20000000, 0x20010000),),
        "nRF52832 flash at 0x00000000 (up to 512 KB), SRAM up to 64 KB.",
    ),
    "nrf52840": FamilyMap(
        "nRF52840",
        (_r(0x00000000, 0x00100000),),
        (_r(0x20000000, 0x20040000),),
        "nRF52840 flash at 0x00000000 (up to 1 MB), SRAM up to 256 KB.",
    ),
    "samd21": FamilyMap(
        "SAMD21",
        (_r(0x00000000, 0x00040000),),
        (_r(0x20000000, 0x20008000),),
        "SAM D21 flash at 0x00000000 (up to 256 KB), SRAM up to 32 KB.",
    ),
    "samd51": FamilyMap(
        "SAM D51",
        (_r(0x00000000, 0x00100000),),
        (_r(0x20000000, 0x20040000),),
        "SAM D51 flash at 0x00000000 (up to 1 MB), SRAM up to 256 KB.",
    ),
}

_FAMILY_ALIASES = {
    "stm32f103": "stm32f1",
    "stm32f4_discovery": "stm32f4",
    "stm32h743": "stm32h7",
    "stm32h750": "stm32h7",
    "nrf52": "nrf52832",
    "nrf52833": "nrf52840",
    "pico": "rp2040",
    "rp2040": "rp2040",
}


def normalize_family(name: str | None) -> str | None:
    """Return a canonical family id, ``None`` for auto, or raise if unknown."""
    if name is None or name.strip() == "" or name.strip().lower() in {"auto", "detect"}:
        return None
    key = name.strip().lower().replace(" ", "").replace("_", "")
    # put aliases and canonical names through the same punctuation strip
    alias_key = name.strip().lower().replace(" ", "")
    if alias_key in FAMILIES:
        return alias_key
    if alias_key in _FAMILY_ALIASES:
        return _FAMILY_ALIASES[alias_key]
    stripped = {k.replace("_", ""): k for k in list(FAMILIES) + list(_FAMILY_ALIASES)}
    if key in stripped:
        found = stripped[key]
        return _FAMILY_ALIASES.get(found, found)
    known = ", ".join(sorted(FAMILIES))
    raise HdaError(
        "UNKNOWN_FAMILY",
        f"Unknown device family {name!r}. Known families: {known}.",
        field="family",
    )


def family_map(name: str) -> FamilyMap:
    return FAMILIES[name]


_REGION_ADVICE = {
    "null_low": (
        "The address is NULL or in the first 256 bytes. That is a null-pointer "
        "dereference, or a field access through a null pointer. It is not an "
        "unmapped peripheral, and enabling a peripheral clock will not fix it."
    ),
    "flash": (
        "The address is in the code/flash region. A data fault here is usually a "
        "store to flash (flash is not RAM) or a load from an offset this part does "
        "not implement. Program flash through its controller. Do not treat this as "
        "a peripheral-clock problem."
    ),
    "sram": (
        "The address is in the SRAM region. The bus rejected the access, so this "
        "offset is outside the SRAM this part actually implements (a stack that "
        "grew past the end of RAM) or it landed in a hole in the SRAM window. "
        "Compare the address with the part's SRAM size and look for a wild pointer."
    ),
    "peripheral": (
        "The address is in the peripheral region (0x40000000-0x5FFFFFFF). Typical "
        "causes are a clock that is still gated in the RCC (or the vendor equivalent), "
        "a wrong base address, or a transfer width the peripheral rejects. Enable the "
        "peripheral clock and check the reference manual's base address before retrying."
    ),
    "external": (
        "The address is in the external-memory region (0x60000000-0xDFFFFFFF). The "
        "external controller (FMC/FSMC, OCTOSPI/QSPI, or a PSRAM interface) is missing "
        "its pinmux, clock, or chip-select setup. This is off-chip; an internal "
        "peripheral clock gate is the wrong place to look."
    ),
    "ppb_system": (
        "The address is in the private peripheral bus / system region (0xE0000000 and "
        "above): NVIC, SCB, SysTick, MPU, or a vendor system block. The access hit an "
        "unimplemented or privileged register, or a wrong offset. Check the architecture "
        "manual for that offset. Enabling an unrelated peripheral clock will not fix it."
    ),
}


@dataclass(frozen=True)
class AddressClass:
    address: int
    region: str
    subtype: str
    label: str
    advice: str
    notes: tuple[str, ...]
    ambiguous: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "address": fmt_u32(self.address),
            "region": self.region,
            "subtype": self.subtype,
            "label": self.label,
            "advice": self.advice,
            "notes": list(self.notes),
            "ambiguous": self.ambiguous,
        }


def _class(
    address: int,
    region: str,
    subtype: str,
    label: str,
    notes: tuple[str, ...] = (),
    *,
    ambiguous: bool = False,
) -> AddressClass:
    return AddressClass(
        address=address,
        region=region,
        subtype=subtype,
        label=label,
        advice=_REGION_ADVICE[region],
        notes=notes,
        ambiguous=ambiguous,
    )


def classify_address(address: int, *, family: str | None = None) -> AddressClass:
    """Classify a data or code address.

    ``family`` disambiguates windows that share an address (STM32F4 CCM SRAM and
    RP2040 XIP both use 0x10000000). Without a family, the architectural region
    is returned and the conflict is reported in ``notes``.
    """
    if address < 0 or address > 0xFFFFFFFF:
        raise HdaError("INVALID_ADDRESS", "Address does not fit in 32 bits", field="address")
    fam = normalize_family(family)

    if address < 0x100:
        return _class(
            address,
            "null_low",
            "null" if address == 0 else "near_null",
            "NULL" if address == 0 else "near-NULL (first 256 bytes)",
            ("Offsets under 0x100 are reported as NULL even though they sit in the code region.",),
        )

    if fam in {"stm32f4", "stm32g4", "stm32l4"} and 0x10000000 <= address < 0x10010000:
        return _class(
            address,
            "sram",
            "ccm_sram",
            f"{FAMILIES[fam].name} CCM SRAM",
            (
                "This window is CCM SRAM on this STM32 family. On RP2040 the same address is XIP flash.",
            ),
        )
    if fam == "rp2040" and 0x10000000 <= address < 0x11000000:
        return _class(address, "flash", "rp2040_xip", "RP2040 XIP flash")

    if fam == "stm32h7":
        h7_notes = _h7_subtype(address)
        if h7_notes is not None:
            return h7_notes

    # Architectural default map. Device subtype is a label, not a second region.
    if address < 0x20000000:
        return _code_region(address, fam)
    if address < 0x40000000:
        return _sram_region(address, fam)
    if address < 0x60000000:
        return _class(address, "peripheral", "peripheral", "Peripheral (0x40000000-0x5FFFFFFF)")
    if address < 0xA0000000:
        return _class(
            address,
            "external",
            "external_ram",
            "External RAM (0x60000000-0x9FFFFFFF)",
        )
    if address < 0xE0000000:
        return _class(
            address,
            "external",
            "external_device",
            "External device (0xA0000000-0xDFFFFFFF)",
        )
    return _system_region(address)


def _h7_subtype(address: int) -> AddressClass | None:
    windows = (
        (0x24000000, 0x24080000, "axi_sram", "STM32H7 AXI SRAM"),
        (0x30000000, 0x30048000, "sram1_3", "STM32H7 SRAM1/SRAM2/SRAM3"),
        (0x38000000, 0x38010000, "sram4", "STM32H7 SRAM4"),
        (0x38800000, 0x38801000, "backup_sram", "STM32H7 backup SRAM"),
        (0x20000000, 0x20020000, "dtcm", "STM32H7 DTCM"),
        (0x00000000, 0x00010000, "itcm", "STM32H7 ITCM"),
        (0x08000000, 0x08200000, "flash", "STM32H7 flash"),
    )
    for start, end, subtype, label in windows:
        if start <= address < end:
            region = "flash" if subtype in {"itcm", "flash"} else "sram"
            return _class(address, region, subtype, label)
    return None


def _code_region(address: int, family: str | None) -> AddressClass:
    notes: list[str] = []
    ambiguous = False
    if 0x08000000 <= address < 0x08200000:
        subtype, label = "stm32_flash", "STM32 flash (0x08000000)"
    elif 0x10000000 <= address < 0x11000000:
        subtype, label = "xip_or_ccm", "0x10000000 code window"
        ambiguous = family is None
        notes.append(
            "0x10000000 is XIP flash on RP2040 and CCM SRAM on STM32F4/G4/L4. "
            "Pass family= to disambiguate. With no family, the architectural code region is used."
        )
    elif 0x1FFF0000 <= address < 0x20000000:
        subtype, label = "system_memory", "System memory / boot ROM alias"
        notes.append(
            "On STM32 this is system memory (the built-in bootloader), not application flash."
        )
    elif address < 0x00100000:
        subtype, label = "flash_at_zero", "Flash or ITCM aliased at 0x00000000"
        notes.append(
            "nRF52, SAM D, and STM32 ITCM/alias all use low addresses. The vector value distinguishes them."
        )
    else:
        subtype, label = "code", "Architectural code region (0x00000000-0x1FFFFFFF)"
        notes.append("Inside the architectural code region, but not a device window HDA knows.")
    return _class(address, "flash", subtype, label, tuple(notes), ambiguous=ambiguous)


def _sram_region(address: int, family: str | None) -> AddressClass:
    named = (
        (0x20000000, 0x20080000, "main_sram", "Main SRAM (0x20000000)"),
        (0x24000000, 0x24080000, "axi_sram", "AXI SRAM (STM32H7, 0x24000000)"),
        (0x30000000, 0x30048000, "ahb_sram", "AHB SRAM (STM32H7, 0x30000000)"),
        (0x38000000, 0x38010000, "sram4", "SRAM4 (STM32H7, 0x38000000)"),
        (0x38800000, 0x38801000, "backup_sram", "Backup SRAM (STM32H7)"),
    )
    for start, end, subtype, label in named:
        if start <= address < end:
            notes: tuple[str, ...] = ()
            if subtype != "main_sram" and family not in {None, "stm32h7"}:
                notes = (f"This window is STM32H7 SRAM. The selected family is {family}.",)
            return _class(address, "sram", subtype, label, notes)
    return _class(
        address,
        "sram",
        "architectural_sram",
        "Architectural SRAM (0x20000000-0x3FFFFFFF)",
        ("The address is in the architectural SRAM window but not in a device SRAM HDA knows.",),
    )


def _system_region(address: int) -> AddressClass:
    if 0xE000E000 <= address < 0xE000F000:
        label = "System control space (NVIC, SCB, SysTick, MPU)"
        subtype = "scs"
        notes = []
        if address == 0xE000ED28:
            notes.append("0xE000ED28 is CFSR.")
        elif address == 0xE000ED2C:
            notes.append("0xE000ED2C is HFSR.")
        elif address == 0xE000ED34:
            notes.append("0xE000ED34 is BFAR and MMFAR; they are the same register.")
        elif address == 0xE000EDE4:
            notes.append("0xE000EDE4 is SFSR on ARMv8-M with the Security Extension.")
        return _class(address, "ppb_system", subtype, label, tuple(notes))
    if 0xE0000000 <= address < 0xE0100000:
        return _class(address, "ppb_system", "ppb", "Private Peripheral Bus (debug, ITM, DWT, ETM)")
    return _class(address, "ppb_system", "vendor_system", "Vendor-specific system region")


def in_ranges(address: int, ranges: tuple[Range, ...]) -> bool:
    return any(item.contains(address) for item in ranges)


def sp_in_ranges(sp: int, ranges: tuple[Range, ...]) -> bool:
    return any(item.holds_initial_sp(sp) for item in ranges)
