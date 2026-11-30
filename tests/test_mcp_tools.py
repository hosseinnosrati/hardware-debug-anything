"""Exercise each MCP tool by name and check its annotation hints.

The handlers are pure analysis of caller-supplied data: they do not modify
firmware, buses, files, or any external system. The hints on every tool match
that behaviour.
"""

import asyncio
import struct

import pytest

from hda.server import (
    decode_arm_hardfault,
    decode_esp32_panic_log,
    diagnose_i2c_bus_failure,
    estimate_uart_baud_rate,
    mcp,
    verify_arm_vector_table,
)

TOOL_NAMES = (
    "decode_arm_hardfault",
    "decode_esp32_panic_log",
    "diagnose_i2c_bus_failure",
    "estimate_uart_baud_rate",
    "verify_arm_vector_table",
)

# Wire names from the MCP ToolAnnotations schema. Identical for every tool
# because each handler is a closed-world, read-only, deterministic function.
EXPECTED_HINTS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

EXPECTED_TITLES = {
    "decode_arm_hardfault": "Decode ARM HardFault",
    "decode_esp32_panic_log": "Decode ESP32 Panic Log",
    "diagnose_i2c_bus_failure": "Diagnose I2C Bus Failure",
    "estimate_uart_baud_rate": "Estimate UART Baud Rate",
    "verify_arm_vector_table": "Verify ARM Vector Table",
}

ESP32_PANIC_LOG = """
Guru Meditation Error: Core 0 panic'ed (LoadProhibited). Exception was unhandled.
Backtrace: 0x40081234:0x3ffb0000 0x40085678:0x3ffb0020
"""

# 115200 baud bit time is about 8.68 microseconds.
UART_PULSES_US = [8.7, 17.4, 8.65, 26.1]


def _vector_hex() -> str:
    """Valid Cortex-M table: MSP in SRAM, Reset handler in Flash with Thumb bit."""
    raw = struct.pack("<4I", 0x20005000, 0x08000101, 0x08000141, 0x08000161)
    return " ".join(raw.hex()[i : i + 2] for i in range(0, len(raw.hex()), 2))


def test_decode_arm_hardfault_precise_busfault():
    first = decode_arm_hardfault(
        cfsr_hex="0x00008200",
        hfsr_hex="0x40000000",
        bfar_hex="0x20001004",
        pc_hex="0x08001234",
    )
    second = decode_arm_hardfault(
        cfsr_hex="00008200",
        hfsr_hex="40000000",
        bfar_hex="20001004",
        pc_hex="08001234",
    )
    assert first == second
    assert first["fault_type"] == "BusFault (Precise)"
    assert first["severity"] == "FATAL"
    assert first["fault_address"] == "0x20001004"
    assert first["pc_address"] == "0x08001234"
    assert "peripheral" in first["cause_summary"]
    assert "0x20001004" in first["suggested_fix"]


def test_decode_arm_hardfault_usage_faults_and_bad_hex():
    div = decode_arm_hardfault(cfsr_hex="0x02000000")
    assert div["fault_type"] == "UsageFault (DIVBYZERO)"
    assert div["fault_address"] is None
    assert "zero" in div["cause_summary"]

    unaligned = decode_arm_hardfault(cfsr_hex="0x01000000")
    assert unaligned["fault_type"] == "UsageFault (UNALIGNED)"

    with pytest.raises(ValueError):
        decode_arm_hardfault(cfsr_hex="not-hex")


def test_decode_esp32_panic_log_load_prohibited():
    result = decode_esp32_panic_log(ESP32_PANIC_LOG)
    again = decode_esp32_panic_log(ESP32_PANIC_LOG)
    assert result == again
    assert result["target"] == "ESP32 / ESP-IDF"
    assert result["panic_reason"] == "LoadProhibited"
    assert result["core_id"] == 0
    assert result["backtrace_frames"] == [
        {"pc": "0x40081234", "sp": "0x3ffb0000"},
        {"pc": "0x40085678", "sp": "0x3ffb0020"},
    ]
    assert "NULL pointer" in result["root_cause"]


def test_decode_esp32_panic_log_without_backtrace():
    result = decode_esp32_panic_log("Guru Meditation Error: Core 1 panic'ed (StoreProhibited).")
    assert result["panic_reason"] == "StoreProhibited"
    assert result["core_id"] == 1
    assert result["backtrace_frames"] == []
    assert "read-only" in result["root_cause"]


def test_diagnose_i2c_bus_failure_nack_and_ack():
    nack = diagnose_i2c_bus_failure("0x68", acknowledged=False, clock_khz=400.0)
    assert nack == diagnose_i2c_bus_failure("68", acknowledged=False, clock_khz=400.0)
    assert nack["status"] == "FAIL"
    assert nack["fault_type"] == "I2C Address NACK"
    assert nack["target_address"] == "0x68"
    assert nack["recommended_pullup"] == "2.2 kΩ"
    assert any("7-bit" in step for step in nack["diagnostic_steps"])

    slow = diagnose_i2c_bus_failure("0x3C", acknowledged=False, clock_khz=100.0)
    assert slow["recommended_pullup"] == "4.7 kΩ"

    ack = diagnose_i2c_bus_failure("0x68", acknowledged=True)
    assert ack["status"] == "PASS"
    assert ack["device_address"] == "0x68"


def test_estimate_uart_baud_rate_matches_standard_rates():
    detected = estimate_uart_baud_rate(UART_PULSES_US)
    assert detected == estimate_uart_baud_rate(list(UART_PULSES_US))
    assert detected["status"] == "SUCCESS"
    assert detected["detected_baud"] == 115200
    assert detected["timing_error_percent"] == pytest.approx(0.0, abs=1.0)

    slow = estimate_uart_baud_rate([104.0])
    assert slow["detected_baud"] == 9600

    empty = estimate_uart_baud_rate([])
    assert empty["status"] == "FAIL"
    assert "No pulse" in empty["reason"]


def test_verify_arm_vector_table_accepts_spaced_hex():
    vector = _vector_hex()
    result = verify_arm_vector_table(vector)
    assert result == verify_arm_vector_table(vector.replace(" ", ""))
    assert result["integrity"] == "PASS"
    assert result["thumb_mode_set"] is True
    assert result["initial_stack_pointer"] == "0x20005000"
    assert result["reset_handler"] == "0x08000101"
    assert result["valid_ram_stack"] is True
    assert result["valid_flash_reset"] is True


def test_verify_arm_vector_table_rejects_short_image():
    result = verify_arm_vector_table("00112233")
    assert result["status"] == "ERROR"
    assert result["integrity"] == "FAIL"


def test_registered_tools_are_the_five_handlers():
    tools = asyncio.run(mcp.list_tools())
    names = {tool.name for tool in tools}
    assert names == set(TOOL_NAMES)
    for name in TOOL_NAMES:
        assert name in names


def test_listed_tools_expose_annotation_hints():
    tools = asyncio.run(mcp.list_tools())
    by_name = {tool.name: tool for tool in tools}
    assert set(by_name) == set(TOOL_NAMES)

    for name in TOOL_NAMES:
        tool = by_name[name]
        wire = tool.to_mcp_tool().model_dump(by_alias=True)
        annotations = wire["annotations"]
        assert annotations is not None
        for hint, expected in EXPECTED_HINTS.items():
            assert hint in annotations
            assert annotations[hint] is expected
            assert isinstance(annotations[hint], bool)
        assert wire["title"] == EXPECTED_TITLES[name]
        assert annotations["title"] == EXPECTED_TITLES[name]

        # Python attributes are the snake_case form of the same four hints.
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False
        assert tool.annotations.idempotent_hint is True
        assert tool.annotations.open_world_hint is False


@pytest.mark.parametrize(
    ("tool_name", "arguments", "field", "expected"),
    [
        (
            "decode_arm_hardfault",
            {"cfsr_hex": "0x00008200", "bfar_hex": "0x20001004", "pc_hex": "0x08001234"},
            "fault_type",
            "BusFault (Precise)",
        ),
        (
            "decode_esp32_panic_log",
            {"serial_log": ESP32_PANIC_LOG},
            "panic_reason",
            "LoadProhibited",
        ),
        (
            "diagnose_i2c_bus_failure",
            {"address_hex": "0x68", "acknowledged": False, "clock_khz": 400.0},
            "fault_type",
            "I2C Address NACK",
        ),
        (
            "estimate_uart_baud_rate",
            {"pulse_widths_us": UART_PULSES_US},
            "detected_baud",
            115200,
        ),
        (
            "verify_arm_vector_table",
            {"vector_hex_bytes": "00 50 00 20 01 01 00 08 41 01 00 08 61 01 00 08"},
            "integrity",
            "PASS",
        ),
    ],
)
def test_mcp_call_invokes_each_tool_by_name(tool_name, arguments, field, expected):
    assert tool_name in TOOL_NAMES
    result = asyncio.run(mcp.call_tool(tool_name, arguments))
    assert result.is_error is False
    assert result.structured_content[field] == expected
    repeated = asyncio.run(mcp.call_tool(tool_name, arguments))
    assert repeated.structured_content == result.structured_content
