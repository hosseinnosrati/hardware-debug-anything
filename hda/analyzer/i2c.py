"""I2C address, bus-log, and pull-up diagnosis.

Pull-ups follow NXP UM10204:

    t_r = 0.8473 * Rp * Cb
    Rp_max = t_r / (0.8473 * Cb)
    Rp_min = (V_DD - V_OL) / I_OL

with V_OL = 0.4 V, I_OL = 3 mA in Standard-mode and Fast-mode, and I_OL = 20 mA
in Fast-mode Plus. The rise-time limits are 1000 ns, 300 ns, and 120 ns.
High-speed mode is not an open-drain resistor problem and is reported as
unsupported instead of a made-up value.

An 8-bit address such as 0xD0 is shifted down to the 7-bit address 0x68.
Device names are candidates: several parts share an address.
"""

from __future__ import annotations

import math
import re
from typing import Any

from hda.errors import HdaError

# ln(0.7/0.3): the 30% -> 70% Vdd rise used by UM10204.
_RISE_FACTOR = 0.8472978603872037
_VOL = 0.4
_E12 = (1.0, 1.2, 1.5, 1.8, 2.2, 2.7, 3.3, 3.9, 4.7, 5.6, 6.8, 8.2)

# 7-bit address -> parts that are commonly found there. Not exhaustive, and not unique.
_DEVICES: dict[int, tuple[str, ...]] = {
    0x0D: ("QMC5883L magnetometer",),
    0x1D: ("ADXL345 accelerometer (alternate)",),
    0x1E: ("HMC5883L / LSM303 magnetometer",),
    0x20: ("PCF8574 / MCP23017 (address pin dependent)",),
    0x28: ("BNO055 IMU",),
    0x29: ("VL53L0X / TSL2561 / BNO055 (alternate)",),
    0x38: ("AHT10 / AHT20 / FT6x06",),
    0x3C: ("SSD1306 OLED",),
    0x3D: ("SSD1306 OLED (alternate)",),
    0x40: ("INA219 / Si7021 / PCA9685 / HDC1080 (these parts share 0x40)",),
    0x44: ("SHT31",),
    0x45: ("SHT31 (alternate)",),
    0x48: ("ADS1115 / TMP102 / PN532",),
    0x53: ("ADXL345 (also inside the AT24Cxx EEPROM range)",),
    0x57: ("AT24Cxx EEPROM, including the EEPROM on some DS3231 modules",),
    0x58: ("SGP30",),
    0x5A: ("MPR121 / CCS811 / DRV2605 / MLX90614 (these parts share 0x5A)",),
    0x60: ("MCP4725 DAC",),
    0x68: ("MPU-6050 / MPU-9250", "DS3231 / DS1307 RTC"),
    0x69: ("MPU-6050 / MPU-9250 (AD0 high)",),
    0x76: ("BME280 / BMP280 / BMP180",),
    0x77: ("BME280 / BMP280 / BME680 (alternate)",),
}

_TOKEN_RE = re.compile(
    r"\[S\]|\[P\]|\[Sr\]|\bSTART\b|\bSTOP\b|\bRESTART\b|\bADDR\b|\bDATA\b|"
    r"0x[0-9A-Fa-f]+|\bW\b|\bR\b|\bACK\b|\bNACK\b",
    re.IGNORECASE,
)


def _mode(clock_khz: float) -> tuple[str, float, float] | None:
    """Return (name, max rise time in seconds, IOL in amps), or None for Hs-mode."""
    if clock_khz <= 100:
        return ("standard", 1000e-9, 0.003)
    if clock_khz <= 400:
        return ("fast", 300e-9, 0.003)
    if clock_khz <= 1000:
        return ("fast_plus", 120e-9, 0.020)
    return None


def _e12_between(low: float, high: float) -> float | None:
    if not math.isfinite(low) or not math.isfinite(high) or low <= 0 or high <= 0 or low > high:
        return None
    target = math.sqrt(low * high)
    best: float | None = None
    best_score = float("inf")
    for decade in (1, 10, 100, 1000, 10_000, 100_000):
        for mantissa in _E12:
            value = mantissa * decade
            if low <= value <= high:
                score = abs(math.log(value) - math.log(target))
                if score < best_score:
                    best = value
                    best_score = score
    return best


def _format_ohms(value: float | None) -> str | None:
    if value is None:
        return None
    if value >= 1000:
        kohm = value / 1000
        text = f"{kohm:.1f}".rstrip("0").rstrip(".")
        return f"{text} kΩ"
    return f"{value:.0f} Ω"


def pullup(
    *,
    bus_voltage: float,
    bus_capacitance_pf: float,
    clock_khz: float,
    capacitance_assumed: bool,
) -> dict[str, Any]:
    if bus_voltage <= _VOL:
        raise HdaError(
            "INVALID_INPUT",
            f"bus_voltage must be above V_OL ({_VOL} V) to compute a pull-up.",
            field="bus_voltage",
        )
    if bus_capacitance_pf <= 0:
        raise HdaError(
            "INVALID_INPUT", "bus_capacitance_pf must be positive.", field="bus_capacitance_pf"
        )
    if clock_khz <= 0:
        raise HdaError("INVALID_INPUT", "clock_khz must be positive.", field="clock_khz")
    spec = _mode(clock_khz)
    result: dict[str, Any] = {
        "bus_voltage_v": bus_voltage,
        "bus_capacitance_pf": bus_capacitance_pf,
        "capacitance_assumed": capacitance_assumed,
        "clock_khz": clock_khz,
        "formula": "Rp_max = t_r / (0.8473 * C_b); Rp_min = (V_DD - 0.4 V) / I_OL (NXP UM10204)",
    }
    if spec is None:
        result.update(
            {
                "mode": "high_speed",
                "feasible": False,
                "rp_min_ohm": None,
                "rp_max_ohm": None,
                "recommended_ohm": None,
                "recommended": None,
                "message": (
                    "Above 1 MHz is Hs-mode. Hs-mode uses a current source, not the open-drain "
                    "resistor formula, so no resistor is recommended."
                ),
            }
        )
        return result
    name, tr_max, iol = spec
    cb = bus_capacitance_pf * 1e-12
    rp_max = tr_max / (_RISE_FACTOR * cb)
    rp_min = (bus_voltage - _VOL) / iol
    recommended = _e12_between(rp_min, rp_max)
    result.update(
        {
            "mode": name,
            "rise_time_max_ns": tr_max * 1e9,
            "iol_a": iol,
            "rp_min_ohm": round(rp_min, 2),
            "rp_max_ohm": round(rp_max, 2),
            "recommended_ohm": recommended,
            "recommended": _format_ohms(recommended),
            "feasible": recommended is not None,
        }
    )
    if recommended is None:
        result["message"] = (
            f"No E12 resistor sits between Rp_min ({rp_min:.0f} Ω) and Rp_max ({rp_max:.0f} Ω). "
            "The bus capacitance is too high for this mode, or V_DD leaves no room under the rise-time limit."
        )
    elif capacitance_assumed:
        result["message"] = (
            f"Pull-up uses the default bus capacitance of {bus_capacitance_pf:.0f} pF because none was measured."
        )
    else:
        result["message"] = (
            "Pull-up is inside the UM10204 window for the capacitance and voltage given."
        )
    return result


def _devices_for(seven_bit: int) -> list[str]:
    found = list(_DEVICES.get(seven_bit, ()))
    if 0x50 <= seven_bit <= 0x57 and seven_bit not in (0x53, 0x57):
        found.append("AT24Cxx EEPROM (0x50-0x57)")
    return found


def interpret_address(address: int) -> dict[str, Any]:
    if address < 0 or address > 0xFF:
        raise HdaError("INVALID_ADDRESS", "I2C address must fit in 8 bits.", field="address_hex")
    if address > 0x7F:
        seven = address >> 1
        read_write = "read" if address & 1 else "write"
        form = "8-bit"
        note = (
            f"0x{address:02X} is outside the 7-bit range. As an 8-bit {read_write} address it is "
            f"7-bit 0x{seven:02X} (8-bit write 0x{seven << 1:02X}, 8-bit read 0x{(seven << 1) | 1:02X})."
        )
    else:
        seven = address
        form = "7-bit"
        note = (
            f"0x{address:02X} is a 7-bit address. The 8-bit write form is 0x{seven << 1:02X} "
            f"and the 8-bit read form is 0x{(seven << 1) | 1:02X}."
        )
    warnings: list[str] = []
    if seven <= 0x07 or seven >= 0x78:
        warnings.append(
            f"7-bit address 0x{seven:02X} is reserved (general call, start byte, or the 0x78-0x7F block)."
        )
    return {
        "input_address": f"0x{address:02X}",
        "input_form": form,
        "seven_bit_address": f"0x{seven:02X}",
        "eight_bit_write": f"0x{seven << 1:02X}",
        "eight_bit_read": f"0x{(seven << 1) | 1:02X}",
        "possible_devices": _devices_for(seven),
        "note": note,
        "warnings": warnings,
    }


def parse_bus_log(text: str) -> list[dict[str, Any]]:
    """Parse a small text log.

    Recognized tokens: ``START``/``[S]``, ``STOP``/``[P]``, ``RESTART``/``[Sr]``,
    ``ADDR 0xD0 W NACK``, ``0x68 W ACK``, ``DATA 0x75 ACK``, ``0x75 NACK``.
    """
    tokens = [match.group(0).upper() for match in _TOKEN_RE.finditer(text)]
    if not tokens or not any(
        token in {"START", "[S]", "ADDR"} or token.startswith("0X") for token in tokens
    ):
        raise HdaError(
            "UNRECOGNIZED_LOG",
            "I2C bus log has no START/address tokens HDA understands.",
            field="bus_log",
        )
    transactions: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    def finish(stopped: bool) -> None:
        nonlocal current
        if current is not None:
            current["stopped"] = stopped
            transactions.append(current)
            current = None

    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in {"START", "[S]", "RESTART", "[SR]"}:
            finish(stopped=False)
            current = {
                "repeated_start": token in {"RESTART", "[SR]"},
                "address": None,
                "direction": None,
                "address_ack": None,
                "data": [],
            }
            index += 1
            continue
        if token in {"STOP", "[P]"}:
            finish(stopped=True)
            index += 1
            continue
        if token == "ADDR":
            index += 1
            continue
        if token == "DATA":
            index += 1
            continue
        if token.startswith("0X"):
            value = int(token, 16)
            direction = None
            ack = None
            if index + 1 < len(tokens) and tokens[index + 1] in {"W", "R"}:
                direction = "write" if tokens[index + 1] == "W" else "read"
                index += 1
            if index + 1 < len(tokens) and tokens[index + 1] in {"ACK", "NACK"}:
                ack = tokens[index + 1] == "ACK"
                index += 1
            if current is None:
                current = {
                    "repeated_start": False,
                    "address": None,
                    "direction": None,
                    "address_ack": None,
                    "data": [],
                }
            if direction is not None and current["address"] is None:
                current["address"] = value
                current["direction"] = direction
                current["address_ack"] = ack
            else:
                current["data"].append({"byte": value, "ack": ack})
            index += 1
            continue
        index += 1
    finish(stopped=False)
    if not transactions:
        raise HdaError(
            "UNRECOGNIZED_LOG", "I2C bus log did not form a transaction.", field="bus_log"
        )
    return transactions


def _analyze_transactions(transactions: list[dict[str, Any]]) -> dict[str, Any]:
    issues: list[str] = []
    for index, txn in enumerate(transactions, start=1):
        address = txn["address"]
        if address is None:
            issues.append(f"Transaction {index} has no address byte.")
            continue
        interpreted = interpret_address(address)
        if txn["address_ack"] is False:
            issues.append(
                f"Transaction {index}: address {interpreted['input_address']} was NACKed. {interpreted['note']}"
            )
        if txn["direction"] == "write":
            for byte_index, data in enumerate(txn["data"], start=1):
                if data["ack"] is False:
                    issues.append(
                        f"Transaction {index}: slave NACKed written byte {byte_index} (0x{data['byte']:02X})."
                    )
        if txn["direction"] == "read":
            for byte_index, data in enumerate(txn["data"], start=1):
                last = byte_index == len(txn["data"])
                if data["ack"] is False and not last:
                    issues.append(
                        f"Transaction {index}: master NACKed read byte {byte_index} before the last byte."
                    )
            if txn["data"] and txn["data"][-1]["ack"] is False:
                # A master NACK on the final read byte is how a read ends. Not a fault.
                pass
    return {"transactions": transactions, "issues": issues}


def analyze_i2c_bus_log(
    address_hex: str | int,
    acknowledged: bool,
    bus_voltage: float = 3.3,
    clock_khz: float = 100.0,
    bus_capacitance_pf: float | None = None,
    bus_log: str | None = None,
) -> dict[str, Any]:
    """Diagnose an address phase and, when given, a text bus log."""
    if isinstance(address_hex, str):
        try:
            # Bare digits are hex, matching the parameter name. int(..., 0) would
            # read "68" as decimal 68 (0x44) instead of address 0x68.
            address = int(address_hex.strip(), 16)
        except ValueError as exc:
            raise HdaError(
                "INVALID_HEX",
                f"address_hex is not hexadecimal: {address_hex!r}",
                field="address_hex",
            ) from exc
    else:
        address = int(address_hex)
    interpreted = interpret_address(address)
    assumed = bus_capacitance_pf is None
    resistors = pullup(
        bus_voltage=float(bus_voltage),
        bus_capacitance_pf=200.0 if bus_capacitance_pf is None else float(bus_capacitance_pf),
        clock_khz=float(clock_khz),
        capacitance_assumed=assumed,
    )
    log_report = None
    log_issues: list[str] = []
    if bus_log:
        log_report = _analyze_transactions(parse_bus_log(bus_log))
        log_issues = log_report["issues"]

    warnings = list(interpreted["warnings"])
    if log_report is not None:
        saw_ack = any(txn["address_ack"] is True for txn in log_report["transactions"])
        saw_nack = any(txn["address_ack"] is False for txn in log_report["transactions"])
        if acknowledged and saw_nack:
            warnings.append(
                "acknowledged=True disagrees with the bus log, which shows an address NACK. The log is used."
            )
        if not acknowledged and saw_ack and not saw_nack:
            warnings.append(
                "acknowledged=False disagrees with the bus log, which shows an address ACK. The log is used."
            )
        failed = bool(log_issues)
    else:
        failed = not acknowledged

    steps: list[str] = [interpreted["note"]]
    if not interpreted["possible_devices"]:
        steps.append(
            "No common part is tabulated at this 7-bit address. The list is not exhaustive."
        )
    else:
        steps.append(
            "Possible parts at the 7-bit address (an address is not unique): "
            + "; ".join(interpreted["possible_devices"])
            + "."
        )
    if failed and not log_issues:
        steps.append(
            "The address phase was NACKed. The slave did not recognize the address, is unpowered, or the bus is stuck."
        )
    steps.extend(log_issues)
    if resistors["feasible"]:
        steps.append(
            f"UM10204 {resistors['mode']} mode at {bus_voltage} V and {resistors['bus_capacitance_pf']} pF: "
            f"Rp between {resistors['rp_min_ohm']} Ω and {resistors['rp_max_ohm']} Ω, "
            f"suggested {resistors['recommended']}."
        )
    else:
        steps.append(resistors["message"])

    status = "FAIL" if failed else "PASS"
    return {
        "status": status,
        "fault_type": "I2C Address NACK"
        if failed and not log_issues
        else ("I2C bus log" if log_issues else None),
        "summary": "Address phase was NACKed."
        if failed and not log_issues
        else ("Bus log shows a protocol fault." if log_issues else "Address phase was ACKed."),
        "device_address": interpreted["seven_bit_address"],
        "target_address": interpreted["input_address"],
        "address": interpreted,
        "diagnostic_steps": steps,
        "pullup": resistors,
        "recommended_pullup": resistors["recommended"],
        "bus_speed_khz": clock_khz,
        "bus_log": log_report,
        "warnings": warnings,
    }
