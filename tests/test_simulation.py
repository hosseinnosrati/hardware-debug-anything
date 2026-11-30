"""Vector-table, Renode path, and QEMU regressions."""

from __future__ import annotations

import struct
import unittest

from hda.errors import HdaError
from hda.simulation.qemu import generate_qemu_invocation, run_qemu_headless
from hda.simulation.renode import VirtualSiliconRunner, run_renode_script


def _vectors(stack: int, reset: int, nmi: int | None = None, hardfault: int | None = None) -> bytes:
    if nmi is None:
        nmi = (reset & ~1) + 0x10 | 1
    if hardfault is None:
        hardfault = (reset & ~1) + 0x20 | 1
    return struct.pack("<4I", stack, reset, nmi, hardfault)


class TestVectorTable(unittest.TestCase):
    def test_classic_stm32_still_passes(self) -> None:
        image = _vectors(0x20005000, 0x08000101)
        result = VirtualSiliconRunner.inspect_arm_vector_table(image)
        self.assertEqual(result["integrity"], "PASS")
        self.assertTrue(result["thumb_mode_set"])
        self.assertTrue(result["valid_ram_stack"])
        self.assertTrue(result["valid_flash_reset"])

    def test_stm32h7_axi_stack_passes(self) -> None:
        image = _vectors(0x24020000, 0x08000101)
        result = VirtualSiliconRunner.inspect_arm_vector_table(image)
        self.assertEqual(result["family"], "stm32h7")
        self.assertTrue(result["valid_ram_stack"])
        self.assertEqual(result["integrity"], "PASS")

    def test_rp2040_reset_in_xip_is_flash(self) -> None:
        passed = VirtualSiliconRunner.inspect_arm_vector_table(_vectors(0x20042000, 0x10000101))
        self.assertEqual(passed["family"], "rp2040")
        self.assertTrue(passed["valid_flash_reset"])
        self.assertEqual(passed["integrity"], "PASS")
        # Thumb bit clear: the region is still flash, and the image does not pass.
        bare = VirtualSiliconRunner.inspect_arm_vector_table(_vectors(0x20042000, 0x10000000))
        self.assertTrue(bare["valid_flash_reset"])
        self.assertFalse(bare["thumb_mode_set"])
        self.assertEqual(bare["integrity"], "FAIL")
        self.assertNotEqual(bare["integrity"], "SUSPECT")

    def test_illegal_stack_does_not_pass(self) -> None:
        image = _vectors(0x40001000, 0x08000101)
        result = VirtualSiliconRunner.inspect_arm_vector_table(image)
        self.assertFalse(result["valid_ram_stack"])
        self.assertNotEqual(result["integrity"], "PASS")
        self.assertEqual(result["integrity"], "FAIL")

    def test_short_image(self) -> None:
        result = VirtualSiliconRunner.inspect_arm_vector_table(b"\x00" * 8)
        self.assertEqual(result["status"], "ERROR")
        self.assertEqual(result["integrity"], "FAIL")


class TestRenodeAndQemu(unittest.TestCase):
    def test_stm32f103_uses_a_real_repl(self) -> None:
        script = VirtualSiliconRunner.generate_renode_script("firmware.elf", board="stm32f103")
        self.assertIn("sysbus LoadELF", script)
        self.assertIn("platforms/cpus/stm32f103.repl", script)
        self.assertNotIn("stm32f103c8.repl", script)
        self.assertNotIn("platforms/cpus/stm32f103c8.repl", script)

    def test_stm32f4_discovery_path(self) -> None:
        report = VirtualSiliconRunner.generate_renode_script_report("firmware.elf", board="stm32f4")
        self.assertEqual(report["repl"], "platforms/boards/stm32f4_discovery.repl")
        self.assertIn(report["repl"], report["script"])

    def test_esp32_is_not_a_fake_repl(self) -> None:
        with self.assertRaises(HdaError) as caught:
            VirtualSiliconRunner.generate_renode_script("firmware.elf", board="esp32_c3")
        self.assertEqual(caught.exception.code, "UNKNOWN_BOARD")
        self.assertNotIn("esp32", str(caught.exception.details).lower() + "repl")

    def test_missing_renode_is_unavailable(self) -> None:
        script = VirtualSiliconRunner.generate_renode_script("firmware.elf", board="nrf52840")
        self.assertIn("platforms/cpus/nrf52840.repl", script)
        result = run_renode_script(script, renode_bin="hda-no-such-renode")
        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertIn("platforms/cpus/nrf52840.repl", result["script"])

    def test_qemu_command_and_missing_binary(self) -> None:
        plan = generate_qemu_invocation("firmware.elf", "netduinoplus2")
        self.assertEqual(plan["status"], "OK")
        self.assertIn("netduinoplus2", plan["argv"])
        self.assertIn("qemu-system-arm", plan["argv"][0])
        self.assertNotIn("esp32", " ".join(plan["argv"]))
        missing = run_qemu_headless("firmware.elf", "microbit", qemu_bin="hda-no-such-qemu")
        self.assertEqual(missing["status"], "UNAVAILABLE")
        with self.assertRaises(HdaError):
            generate_qemu_invocation("firmware.elf", "esp32")


if __name__ == "__main__":
    unittest.main()
