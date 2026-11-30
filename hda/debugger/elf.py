"""ELF symbol lookup and optional addr2line.

The symbol table is parsed in-process (ELF32 and ELF64, little-endian) so a
PC can be named with no toolchain installed. ``addr2line`` is used when one of
the known binaries is on ``PATH``; a missing tool is reported and is not an error.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from hda.errors import HdaError
from hda.hexutil import fmt_u32
from hda.log import get_logger

log = get_logger(__name__)

_ADDR2LINE_CANDIDATES = (
    "arm-none-eabi-addr2line",
    "llvm-addr2line",
    "addr2line",
    "xtensa-esp32-elf-addr2line",
    "xtensa-esp32s2-elf-addr2line",
    "xtensa-esp32s3-elf-addr2line",
    "riscv32-esp-elf-addr2line",
)

_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_DYNSYM = 11
_STT_FUNC = 2


@dataclass(frozen=True)
class ElfSymbol:
    name: str
    value: int
    size: int
    type: int
    section: int


def _u16(data: bytes, offset: int) -> int:
    return cast(int, struct.unpack_from("<H", data, offset)[0])


def _u32(data: bytes, offset: int) -> int:
    return cast(int, struct.unpack_from("<I", data, offset)[0])


def _u64(data: bytes, offset: int) -> int:
    return cast(int, struct.unpack_from("<Q", data, offset)[0])


def parse_symbols(data: bytes) -> list[ElfSymbol]:
    """Return function and object symbols from a little-endian ELF image."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise HdaError("INVALID_ELF", "File is not an ELF image")
    ei_class = data[4]
    ei_data = data[5]
    if ei_data != 1:
        raise HdaError("INVALID_ELF", "Only little-endian ELF is supported")
    if ei_class == 1:
        return _symbols_elf32(data)
    if ei_class == 2:
        return _symbols_elf64(data)
    raise HdaError("INVALID_ELF", f"Unknown ELF class {ei_class}")


def _need(data: bytes, offset: int, size: int) -> None:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise HdaError("INVALID_ELF", "ELF section header or symbol table is truncated")


def _cstring(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end < 0:
        end = len(blob)
    return blob[offset:end].decode("utf-8", errors="replace")


def _symbols_elf32(data: bytes) -> list[ElfSymbol]:
    if len(data) < 52:
        raise HdaError("INVALID_ELF", "ELF32 header is truncated")
    shoff = _u32(data, 32)
    shentsize = _u16(data, 46)
    shnum = _u16(data, 48)
    if shentsize < 40 or shnum == 0:
        raise HdaError("INVALID_ELF", "ELF32 has no section headers")
    sections: list[tuple[int, int, int, int, int]] = []
    for index in range(shnum):
        off = shoff + index * shentsize
        _need(data, off, 40)
        sections.append(
            (
                _u32(data, off + 4),
                _u32(data, off + 16),
                _u32(data, off + 20),
                _u32(data, off + 24),
                _u32(data, off + 36),
            )
        )
    return _walk_symtabs(data, sections, elf64=False)


def _symbols_elf64(data: bytes) -> list[ElfSymbol]:
    if len(data) < 64:
        raise HdaError("INVALID_ELF", "ELF64 header is truncated")
    shoff = _u64(data, 40)
    shentsize = _u16(data, 58)
    shnum = _u16(data, 60)
    if shentsize < 64 or shnum == 0:
        raise HdaError("INVALID_ELF", "ELF64 has no section headers")
    sections: list[tuple[int, int, int, int, int]] = []
    for index in range(shnum):
        off = shoff + index * shentsize
        _need(data, off, 64)
        sections.append(
            (
                _u32(data, off + 4),
                _u64(data, off + 24),
                _u64(data, off + 32),
                _u32(data, off + 40),
                _u64(data, off + 56),
            )
        )
    return _walk_symtabs(data, sections, elf64=True)


def _walk_symtabs(
    data: bytes,
    sections: list[tuple[int, int, int, int, int]],
    *,
    elf64: bool,
) -> list[ElfSymbol]:
    """``sections`` entries are (sh_type, sh_offset, sh_size, sh_link, sh_entsize)."""
    found: list[ElfSymbol] = []
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type not in (_SHT_SYMTAB, _SHT_DYNSYM):
            continue
        if sh_link >= len(sections):
            continue
        str_off, str_size = sections[sh_link][1], sections[sh_link][2]
        _need(data, str_off, str_size)
        strtab = data[str_off : str_off + str_size]
        ent = sh_entsize or (24 if elf64 else 16)
        if sh_size % ent:
            raise HdaError("INVALID_ELF", "Symbol table size is not a multiple of the entry size")
        count = sh_size // ent
        for index in range(count):
            off = sh_offset + index * ent
            _need(data, off, ent)
            if elf64:
                name_off = _u32(data, off)
                info = data[off + 4]
                shndx = _u16(data, off + 6)
                value = _u64(data, off + 8)
                size = _u64(data, off + 16)
            else:
                name_off = _u32(data, off)
                value = _u32(data, off + 4)
                size = _u32(data, off + 8)
                info = data[off + 12]
                shndx = _u16(data, off + 14)
            name = _cstring(strtab, name_off)
            if not name or shndx == 0:
                continue
            found.append(ElfSymbol(name, value, size, info & 0xF, shndx))
    return found


def lookup_symbol(symbols: list[ElfSymbol], address: int) -> dict[str, Any] | None:
    """Nearest function containing ``address``, else the nearest lower function."""
    funcs = [sym for sym in symbols if sym.type == _STT_FUNC and sym.value <= address]
    if not funcs:
        return None
    containing = [sym for sym in funcs if sym.size and address < sym.value + sym.size]
    if containing:
        best = max(containing, key=lambda sym: sym.value)
        contained = True
    else:
        best = max(funcs, key=lambda sym: sym.value)
        contained = False
    return {
        "name": best.name,
        "symbol_address": fmt_u32(best.value),
        "offset": address - best.value,
        "size": best.size,
        "inside_symbol": contained,
    }


def find_addr2line() -> str | None:
    for name in _ADDR2LINE_CANDIDATES:
        found = shutil.which(name)
        if found:
            return found
    return None


def _run_addr2line(
    executable: str, elf_path: str, addresses: list[int]
) -> list[tuple[str, str]] | None:
    argv = [executable, "-e", elf_path, "-f", "-C", *[fmt_u32(addr) for addr in addresses]]
    try:
        completed = subprocess.run(
            argv,
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("addr2line failed: %s", exc)
        return None
    if completed.returncode != 0:
        log.warning("addr2line exited %s: %s", completed.returncode, completed.stderr.strip())
        return None
    lines = [line.strip() for line in completed.stdout.splitlines()]
    pairs: list[tuple[str, str]] = []
    index = 0
    while index + 1 < len(lines):
        pairs.append((lines[index], lines[index + 1]))
        index += 2
    if len(pairs) != len(addresses):
        return None
    return pairs


def resolve_addresses(elf_path: str, addresses: list[int]) -> dict[str, Any]:
    """Resolve PCs against an ELF file.

    Symbol names come from the ELF symbol table. File and line come from
    addr2line when it is installed and returns a real location. Either source
    may be absent; that is reported per address and is not a failed resolve of
    the other.
    """
    path = Path(elf_path)
    if not path.is_file():
        return {
            "status": "ERROR",
            "error": {
                "code": "ELF_NOT_FOUND",
                "message": f"ELF file not found: {elf_path}",
                "field": "elf_path",
            },
        }
    try:
        symbols = parse_symbols(path.read_bytes())
    except HdaError as exc:
        return exc.to_dict()
    tool = find_addr2line()
    line_info = _run_addr2line(tool, str(path), addresses) if tool else None
    resolved: list[dict[str, Any]] = []
    for index, address in enumerate(addresses):
        entry: dict[str, Any] = {"address": fmt_u32(address)}
        symbol = lookup_symbol(symbols, address)
        if symbol is None:
            entry["symbol"] = None
        else:
            entry["symbol"] = symbol
        if line_info is not None:
            func, location = line_info[index]
            if func != "??" or (location and not location.startswith("??")):
                entry["addr2line"] = {"function": func, "location": location}
            else:
                entry["addr2line"] = None
        else:
            entry["addr2line"] = None
        entry["source"] = (
            "addr2line" if entry["addr2line"] else "symbol_table" if symbol else "unresolved"
        )
        resolved.append(entry)
    return {
        "status": "OK",
        "elf": str(path),
        "addr2line": tool,
        "addresses": resolved,
    }


def resolve_address(elf_path: str, address: int) -> dict[str, Any]:
    result = resolve_addresses(elf_path, [address])
    if result.get("status") != "OK":
        return result
    entry = cast(dict[str, Any], result["addresses"][0])
    entry["elf"] = result["elf"]
    entry["addr2line_tool"] = result["addr2line"]
    entry["status"] = "OK" if entry["source"] != "unresolved" else "NOT_FOUND"
    return entry
