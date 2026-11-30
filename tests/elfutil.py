"""Build a tiny little-endian ELF32 with a symbol table, for tests."""

from __future__ import annotations

import struct


def build_elf32(functions: list[tuple[str, int, int]]) -> bytes:
    """``functions`` is ``(name, address, size)``."""
    shstr = b"\x00.shstrtab\x00.strtab\x00.symtab\x00.text\x00"
    strtab = bytearray(b"\x00")
    symbols: list[tuple[int, int, int]] = []
    for name, address, size in functions:
        symbols.append((len(strtab), address, size))
        strtab += name.encode("ascii") + b"\x00"

    symtab = bytearray(16)
    for name_off, address, size in symbols:
        info = (1 << 4) | 2  # STB_GLOBAL, STT_FUNC
        symtab += struct.pack("<IIIBBH", name_off, address, size, info, 0, 1)

    text = b"\x00\x00\x00\x00"
    text_off = 52
    shstr_off = text_off + len(text)
    str_off = shstr_off + len(shstr)
    sym_off = str_off + len(strtab)
    shoff = sym_off + len(symtab)

    def shdr(
        name: int,
        typ: int,
        flags: int,
        addr: int,
        off: int,
        size: int,
        link: int,
        info: int,
        align: int,
        entsize: int,
    ) -> bytes:
        return struct.pack("<10I", name, typ, flags, addr, off, size, link, info, align, entsize)

    headers = b"".join(
        [
            shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            shdr(27, 1, 6, 0x08000000, text_off, len(text), 0, 0, 4, 0),
            shdr(1, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
            shdr(11, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0),
            shdr(19, 2, 0, 0, sym_off, len(symtab), 3, 1, 4, 16),
        ]
    )
    ident = b"\x7fELF" + bytes([1, 1, 1]) + b"\x00" * 9
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        ident,
        2,
        40,
        1,
        0x08000000,
        0,
        shoff,
        0x05000000,
        52,
        0,
        0,
        40,
        5,
        2,
    )
    return header + text + shstr + bytes(strtab) + bytes(symtab) + headers


def build_elf64(functions: list[tuple[str, int, int]]) -> bytes:
    """Same idea as :func:`build_elf32`, for the ELF64 symbol layout."""
    shstr = b"\x00.shstrtab\x00.strtab\x00.symtab\x00.text\x00"
    strtab = bytearray(b"\x00")
    symbols: list[tuple[int, int, int]] = []
    for name, address, size in functions:
        symbols.append((len(strtab), address, size))
        strtab += name.encode("ascii") + b"\x00"
    symtab = bytearray(24)
    for name_off, address, size in symbols:
        info = (1 << 4) | 2
        symtab += struct.pack("<IBBHQQ", name_off, info, 0, 1, address, size)
    text = b"\x00" * 4
    text_off = 64
    shstr_off = text_off + len(text)
    str_off = shstr_off + len(shstr)
    sym_off = str_off + len(strtab)
    shoff = sym_off + len(symtab)

    def shdr(
        name: int,
        typ: int,
        flags: int,
        addr: int,
        off: int,
        size: int,
        link: int,
        info: int,
        align: int,
        entsize: int,
    ) -> bytes:
        return struct.pack(
            "<IIQQQQIIQQ", name, typ, flags, addr, off, size, link, info, align, entsize
        )

    headers = b"".join(
        [
            shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            shdr(27, 1, 6, 0x08000000, text_off, len(text), 0, 0, 4, 0),
            shdr(1, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
            shdr(11, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0),
            shdr(19, 2, 0, 0, sym_off, len(symtab), 3, 1, 8, 24),
        ]
    )
    ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        2,
        40,
        1,
        0x08000000,
        0,
        shoff,
        0,
        64,
        0,
        0,
        64,
        5,
        2,
    )
    return header + text + shstr + bytes(strtab) + bytes(symtab) + headers
