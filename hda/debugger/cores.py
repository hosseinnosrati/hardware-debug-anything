"""Cortex-M core profiles used to avoid reporting bits the core does not implement."""

from __future__ import annotations

from dataclasses import dataclass

from hda.errors import HdaError


@dataclass(frozen=True)
class CoreProfile:
    name: str
    arch: str
    has_cfsr: bool
    has_hfsr: bool
    has_v8m_cfsr_bits: bool
    has_sfsr: bool
    has_divide: bool
    fpu: str
    summary: str


# SFSR exists only when the Security Extension is implemented. ``has_sfsr`` means
# the core *can* have it, not that every silicon option does.
_CORES: dict[str, CoreProfile] = {
    "M0": CoreProfile(
        "Cortex-M0",
        "v6-M",
        has_cfsr=False,
        has_hfsr=False,
        has_v8m_cfsr_bits=False,
        has_sfsr=False,
        has_divide=False,
        fpu="none",
        summary="ARMv6-M. No CFSR, HFSR, UsageFault, BusFault, or MemManage. Faults are HardFault only.",
    ),
    "M0+": CoreProfile(
        "Cortex-M0+",
        "v6-M",
        has_cfsr=False,
        has_hfsr=False,
        has_v8m_cfsr_bits=False,
        has_sfsr=False,
        has_divide=False,
        fpu="none",
        summary="ARMv6-M. Optional MPU, but no CFSR. Faults escalate to HardFault.",
    ),
    "M3": CoreProfile(
        "Cortex-M3",
        "v7-M",
        has_cfsr=True,
        has_hfsr=True,
        has_v8m_cfsr_bits=False,
        has_sfsr=False,
        has_divide=True,
        fpu="none",
        summary="ARMv7-M. CFSR, HFSR, optional MPU. No FPU. No STKOF/LSPERR (those are ARMv8-M).",
    ),
    "M4": CoreProfile(
        "Cortex-M4",
        "v7-M",
        has_cfsr=True,
        has_hfsr=True,
        has_v8m_cfsr_bits=False,
        has_sfsr=False,
        has_divide=True,
        fpu="optional single-precision",
        summary="ARMv7-M with optional single-precision FPU. No STKOF/LSPERR/SFSR.",
    ),
    "M7": CoreProfile(
        "Cortex-M7",
        "v7-M",
        has_cfsr=True,
        has_hfsr=True,
        has_v8m_cfsr_bits=False,
        has_sfsr=False,
        has_divide=True,
        fpu="optional double-precision",
        summary="ARMv7-M with caches and an optional FPU. Imprecise bus faults are more common. No STKOF/LSPERR.",
    ),
    "M23": CoreProfile(
        "Cortex-M23",
        "v8-M Baseline",
        has_cfsr=False,
        has_hfsr=False,
        has_v8m_cfsr_bits=False,
        has_sfsr=True,
        has_divide=False,
        fpu="none",
        summary=(
            "ARMv8-M Baseline. Stack-limit registers exist, but there is no CFSR, so STKOF is not "
            "a readable bit. SFSR exists only if the Security Extension is fitted. Faults are HardFault."
        ),
    ),
    "M33": CoreProfile(
        "Cortex-M33",
        "v8-M Mainline",
        has_cfsr=True,
        has_hfsr=True,
        has_v8m_cfsr_bits=True,
        has_sfsr=True,
        has_divide=True,
        fpu="optional single-precision",
        summary="ARMv8-M Mainline. CFSR includes STKOF, MLSPERR, and LSPERR. Optional FPU and TrustZone.",
    ),
    "M55": CoreProfile(
        "Cortex-M55",
        "v8.1-M Mainline",
        has_cfsr=True,
        has_hfsr=True,
        has_v8m_cfsr_bits=True,
        has_sfsr=True,
        has_divide=True,
        fpu="optional, plus MVE/Helium",
        summary="ARMv8.1-M Mainline. Same fault registers as M33, plus optional Helium. Optional TrustZone.",
    ),
}

_ALIASES = {
    "auto": "auto",
    "m0": "M0",
    "m0+": "M0+",
    "m0plus": "M0+",
    "m0p": "M0+",
    "m3": "M3",
    "m4": "M4",
    "m7": "M7",
    "m23": "M23",
    "m33": "M33",
    "m55": "M55",
}


def normalize_core(name: str | None) -> str:
    """Return a canonical core id (``M4``, ``M0+``, ``auto``) or raise."""
    if name is None or name.strip() == "" or name.strip().lower() == "auto":
        return "auto"
    key = name.strip().lower().replace(" ", "").replace("_", "")
    for prefix in ("armv8-", "arm", "cortex-", "cortex"):
        if key.startswith(prefix):
            key = key[len(prefix) :]
            break
    if key.startswith("cm"):
        key = "m" + key[2:]
    if key not in _ALIASES:
        known = ", ".join(["auto", *_CORES])
        raise HdaError(
            "UNKNOWN_CORE",
            f"Unknown Cortex-M core {name!r}. Known cores: {known}.",
            field="core",
        )
    return _ALIASES[key]


def core_profile(name: str) -> CoreProfile | None:
    """Profile for a canonical core id. ``auto`` has no single profile."""
    if name == "auto":
        return None
    return _CORES[name]


def known_cores() -> list[str]:
    return list(_CORES)
