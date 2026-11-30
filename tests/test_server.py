"""Tool surface: names, annotation hints, and structured hex errors."""

from __future__ import annotations

import unittest
from pathlib import Path

from hda.server import (
    capture_gdb_fault_state,
    classify_cortexm_address,
    decode_arm_hardfault,
    decode_esp32_panic_log,
    decode_exc_return_value,
    decode_exception_frame,
    decode_svd_address,
    diagnose_i2c_bus_failure,
    diagnose_spi_bus,
    estimate_uart_baud_rate,
    generate_qemu_invocation,
    generate_renode_script,
    parse_gdb_output,
    resolve_elf_symbols,
    run_qemu_headless,
    run_renode_headless,
    verify_arm_vector_table,
)

_ROOT = Path(__file__).resolve().parents[1]
_HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
_TOOLS = (
    decode_arm_hardfault,
    decode_esp32_panic_log,
    diagnose_i2c_bus_failure,
    estimate_uart_baud_rate,
    verify_arm_vector_table,
    decode_exception_frame,
    classify_cortexm_address,
    parse_gdb_output,
    capture_gdb_fault_state,
    decode_svd_address,
    diagnose_spi_bus,
    generate_renode_script,
    run_renode_headless,
    generate_qemu_invocation,
    run_qemu_headless,
    resolve_elf_symbols,
    decode_exc_return_value,
)


class TestToolSurface(unittest.TestCase):
    def test_original_names_and_four_hints(self) -> None:
        names = {tool.__name__ for tool in _TOOLS}
        for required in (
            "decode_arm_hardfault",
            "decode_esp32_panic_log",
            "diagnose_i2c_bus_failure",
            "estimate_uart_baud_rate",
            "verify_arm_vector_table",
        ):
            self.assertIn(required, names)
        for tool in _TOOLS:
            annotations = tool.__fastmcp__.annotations
            self.assertIsNotNone(annotations, tool.__name__)
            dumped = annotations.model_dump(by_alias=True)
            for hint in _HINTS:
                self.assertIn(hint, dumped, tool.__name__)
                self.assertIsInstance(dumped[hint], bool, tool.__name__)

    def test_bad_hex_is_a_structured_error(self) -> None:
        cases = [
            decode_arm_hardfault("zz"),
            decode_arm_hardfault("0x1", hfsr_hex="nope"),
            diagnose_i2c_bus_failure("zz", False),
            verify_arm_vector_table("zz"),
            verify_arm_vector_table("0x1"),
            decode_exception_frame("abc"),
            classify_cortexm_address("0x1gg"),
            decode_svd_address("<device></device>", "zz"),
            decode_exc_return_value("0xGG"),
        ]
        for result in cases:
            self.assertIsInstance(result, dict)
            self.assertEqual(result["status"], "ERROR")
            self.assertEqual(result["error"]["code"], "INVALID_HEX")

    def test_tools_delegate_to_the_fixed_behavior(self) -> None:
        fault = decode_arm_hardfault("0x00008200", bfar_hex="0x20001004", pc_hex="0x08001234")
        self.assertEqual(fault["fault_region"]["region"], "sram")
        panic = decode_esp32_panic_log("rst:0x1 (POWERON_RESET),boot:0x13 (SPI_FAST_FLASH_BOOT)\n")
        self.assertEqual(panic["status"], "NO_PANIC")
        uart = estimate_uart_baud_rate([5.79, 11.58, 5.79])
        self.assertEqual(uart["status"], "FAIL")
        renode = generate_renode_script("firmware.elf", board="stm32f103")
        self.assertEqual(renode["repl"], "platforms/cpus/stm32f103.repl")
        qemu = generate_qemu_invocation("firmware.elf", "mps2-an505")
        self.assertEqual(qemu["cpu"], "cortex-m33")
        missing_gdb = capture_gdb_fault_state("localhost:3333", gdb_path="hda-no-such-gdb")
        self.assertEqual(missing_gdb["status"], "UNAVAILABLE")
        parsed = parse_gdb_output("CFSR = 0x00008200\nBFAR = 0x40023800\n")
        self.assertEqual(parsed["diagnosis"]["fault_region"]["region"], "peripheral")

    def test_console_script_name(self) -> None:
        text = (_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('hardware-debug-anything = "hda.server:main"', text)
        self.assertIn('hda = "hda.server:main"', text)
        self.assertIn('hda-mcp = "hda.server:main"', text)


if __name__ == "__main__":
    unittest.main()
