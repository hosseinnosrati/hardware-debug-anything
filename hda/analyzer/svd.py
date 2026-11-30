"""A small CMSIS-SVD reader.

Parses device XML with the standard library (no ``lxml``). Enough to name the
peripheral and register at an address and to decode bitfields, including one
level of ``derivedFrom``, ``dim``, and clusters. It is not a full SVD
implementation: write constraints, enumerated write values, and vendor
extensions are ignored rather than guessed.
"""

from __future__ import annotations

import os
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

from hda.errors import HdaError
from hda.hexutil import fmt_u32, parse_optional_u32, parse_u32


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _strip_namespaces(root: ET.Element) -> None:
    for elem in root.iter():
        elem.tag = _local(elem.tag)


def _text(elem: ET.Element, tag: str) -> str | None:
    child = elem.find(tag)
    if child is None or child.text is None:
        return None
    value = child.text.strip()
    return value or None


def _int(text: str | None, default: int | None = None) -> int | None:
    if text is None:
        return default
    try:
        return int(text, 0)
    except ValueError as exc:
        raise HdaError("INVALID_SVD", f"SVD integer {text!r} is not a number") from exc


@dataclass
class SvdField:
    name: str
    offset: int
    width: int
    description: str = ""
    enums: dict[int, str] = field(default_factory=dict)

    def extract(self, value: int) -> int:
        if self.width <= 0 or self.width > 64 or self.offset < 0:
            return 0
        return (value >> self.offset) & ((1 << self.width) - 1)


@dataclass
class SvdRegister:
    name: str
    address: int
    size_bits: int
    fields: list[SvdField]
    description: str = ""


@dataclass
class SvdPeripheral:
    name: str
    base: int
    size: int
    registers: list[SvdRegister]
    description: str = ""

    def contains(self, address: int) -> bool:
        return self.base <= address < self.base + max(self.size, 1)


def _enums(field_elem: ET.Element) -> dict[int, str]:
    found: dict[int, str] = {}
    for enum in field_elem.findall("./enumeratedValues/enumeratedValue"):
        name = _text(enum, "name")
        raw = _text(enum, "value")
        if name is None or raw is None:
            continue
        try:
            found[int(raw, 0)] = name
        except ValueError:
            continue
    return found


def _expand_dim(name: str, index: int) -> str:
    if "%s" in name:
        return name.replace("%s", str(index))
    if "[%s]" in name:
        return name.replace("[%s]", str(index))
    return f"{name}{index}"


def _dim_count(elem: ET.Element) -> tuple[int, int]:
    count = _int(_text(elem, "dim"), 1) or 1
    step = _int(_text(elem, "dimIncrement"), 0) or 0
    if count < 1 or count > 4096:
        raise HdaError("INVALID_SVD", f"SVD dim {count} is out of range")
    return count, step


def _fields(register: ET.Element) -> list[SvdField]:
    found: list[SvdField] = []
    for elem in register.findall("./fields/field"):
        name = _text(elem, "name")
        if not name:
            continue
        offset = _int(_text(elem, "bitOffset"), 0) or 0
        width = _int(_text(elem, "bitWidth"), 1) or 1
        found.append(
            SvdField(
                name=name,
                offset=offset,
                width=width,
                description=_text(elem, "description") or "",
                enums=_enums(elem),
            )
        )
    return found


def _register_size(elem: ET.Element, default_bits: int) -> int:
    return _int(_text(elem, "size"), default_bits) or default_bits


def _member_elements(parent: ET.Element) -> list[ET.Element]:
    """Registers and clusters, whether they sit directly on the parent or under <registers>."""
    found: list[ET.Element] = []
    for elem in list(parent):
        if elem.tag in {"register", "cluster"}:
            found.append(elem)
        elif elem.tag == "registers":
            found.extend(child for child in list(elem) if child.tag in {"register", "cluster"})
    return found


def _collect_registers(
    parent: ET.Element,
    base: int,
    extra: int,
    default_bits: int,
) -> list[SvdRegister]:
    registers: list[SvdRegister] = []
    for elem in _member_elements(parent):
        if elem.tag == "register":
            offset = _int(_text(elem, "addressOffset"), 0) or 0
            count, step = _dim_count(elem)
            name = _text(elem, "name") or "REG"
            size_bits = _register_size(elem, default_bits)
            fields = _fields(elem)
            description = _text(elem, "description") or ""
            increment = step or max(size_bits // 8, 1)
            for index in range(count):
                registers.append(
                    SvdRegister(
                        name=_expand_dim(name, index) if count > 1 else name,
                        address=base + extra + offset + index * increment,
                        size_bits=size_bits,
                        fields=list(fields),
                        description=description,
                    )
                )
        elif elem.tag == "cluster":
            cluster_offset = _int(_text(elem, "addressOffset"), 0) or 0
            count, step = _dim_count(elem)
            increment = step or 0
            for index in range(count):
                registers.extend(
                    _collect_registers(
                        elem,
                        base,
                        extra + cluster_offset + index * increment,
                        default_bits,
                    )
                )
    return registers


def _peripheral_span(elem: ET.Element, registers: list[SvdRegister], base: int) -> int:
    block = elem.find("addressBlock")
    if block is not None:
        size = _int(_text(block, "size"))
        offset = _int(_text(block, "offset"), 0) or 0
        if size:
            return offset + size
    if registers:
        last = max(reg.address + max(reg.size_bits // 8, 1) for reg in registers)
        return max(last - base, 4)
    return 0x400


def parse_svd(xml_text: str) -> list[SvdPeripheral]:
    """Parse an SVD document into peripherals."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise HdaError("INVALID_SVD", f"SVD XML is not well-formed: {exc}") from exc
    _strip_namespaces(root)
    device = root if _local(root.tag) == "device" else root.find("device")
    if device is None:
        raise HdaError("INVALID_SVD", "SVD document has no <device> element")
    default_bits = _int(_text(device, "width"), 32) or 32
    peripherals_elem = device.find("peripherals")
    if peripherals_elem is None:
        raise HdaError("INVALID_SVD", "SVD device has no <peripherals> element")

    raw: list[tuple[ET.Element, str | None]] = []
    for elem in peripherals_elem.findall("peripheral"):
        raw.append((elem, elem.get("derivedFrom")))

    by_name: dict[str, ET.Element] = {}
    for elem, _derived in raw:
        name = _text(elem, "name")
        if name:
            by_name[name] = elem

    peripherals: list[SvdPeripheral] = []
    for elem, derived in raw:
        name = _text(elem, "name")
        base_text = _text(elem, "baseAddress")
        if not name or base_text is None:
            continue
        base = _int(base_text)
        if base is None:
            continue
        source = elem
        if derived:
            if derived not in by_name:
                raise HdaError("INVALID_SVD", f"Peripheral {name} derives from unknown {derived}")
            # Local registers override; derived registers fill in the rest.
            source = by_name[derived]
        default_here = _int(_text(elem, "size"), None)
        if default_here is None and derived:
            default_here = _int(_text(source, "size"), default_bits)
        registers = _collect_registers(source, base, 0, default_here or default_bits)
        if derived and elem is not source:
            local = _collect_registers(elem, base, 0, default_here or default_bits)
            if local:
                replaced = {reg.name for reg in local}
                registers = [reg for reg in registers if reg.name not in replaced] + local
        span = _peripheral_span(
            elem if elem.find("addressBlock") is not None else source, registers, base
        )
        peripherals.append(
            SvdPeripheral(
                name=name,
                base=base,
                size=span,
                registers=registers,
                description=_text(elem, "description") or "",
            )
        )
    return peripherals


def load_svd(xml_or_path: str) -> list[SvdPeripheral]:
    """Load SVD from XML text or from a filesystem path. Do not guess which."""
    if not isinstance(xml_or_path, str) or not xml_or_path.strip():
        raise HdaError("INVALID_SVD", "svd_xml is empty", field="svd_xml")
    stripped = xml_or_path.lstrip()
    if stripped.startswith("<"):
        return parse_svd(xml_or_path)
    if os.path.isfile(xml_or_path):
        try:
            with open(xml_or_path, encoding="utf-8") as handle:
                text = handle.read()
        except OSError as exc:
            raise HdaError(
                "INVALID_SVD", f"Could not read SVD file: {exc}", field="svd_xml"
            ) from exc
        return parse_svd(text)
    raise HdaError(
        "INVALID_SVD",
        "svd_xml is neither an XML document nor an existing file path.",
        field="svd_xml",
    )


def decode_address(
    xml_or_path: str,
    address: int,
    value: int | None = None,
) -> dict[str, Any]:
    """Name the peripheral and register at ``address`` and optionally decode ``value``."""
    if address < 0 or address > 0xFFFFFFFF:
        raise HdaError("INVALID_ADDRESS", "Address does not fit in 32 bits", field="address")
    peripherals = load_svd(xml_or_path)
    matches = [periph for periph in peripherals if periph.contains(address)]
    if not matches:
        return {
            "status": "NOT_FOUND",
            "address": fmt_u32(address),
            "message": "No peripheral in this SVD covers that address.",
        }
    matches.sort(key=lambda periph: periph.size)
    tight = [periph for periph in matches if periph.size == matches[0].size]
    if len(tight) > 1:
        return {
            "status": "AMBIGUOUS",
            "address": fmt_u32(address),
            "message": "More than one peripheral covers this address with the same span. No single name was chosen.",
            "peripherals": [periph.name for periph in tight],
        }
    periph = tight[0]
    register = next((reg for reg in periph.registers if reg.address == address), None)
    payload: dict[str, Any] = {
        "status": "OK",
        "address": fmt_u32(address),
        "peripheral": periph.name,
        "peripheral_base": fmt_u32(periph.base),
        "peripheral_description": periph.description,
        "offset": fmt_u32(address - periph.base),
        "register": None,
    }
    if register is None:
        payload["status"] = "NO_REGISTER"
        payload["message"] = (
            f"Address is inside {periph.name} but does not land on a register defined in this SVD."
        )
        return payload
    payload["register"] = register.name
    payload["register_description"] = register.description
    if value is not None:
        fields = []
        for item in register.fields:
            raw = item.extract(value)
            fields.append(
                {
                    "name": item.name,
                    "value": raw,
                    "hex": hex(raw),
                    "bit_offset": item.offset,
                    "bit_width": item.width,
                    "enum": item.enums.get(raw),
                }
            )
        payload["value"] = fmt_u32(value)
        payload["fields"] = fields
    return payload


def decode_address_hex(
    xml_or_path: str,
    address_hex: str,
    value_hex: str | None = None,
) -> dict[str, Any]:
    try:
        return decode_address(
            xml_or_path,
            parse_u32(address_hex, "address_hex"),
            parse_optional_u32(value_hex, "value_hex"),
        )
    except HdaError as exc:
        return exc.to_dict()
