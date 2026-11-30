"""ESP32, I2C, SPI, and UART regressions."""

from __future__ import annotations

import unittest

from hda.analyzer.esp32 import decode_esp32_panic
from hda.analyzer.i2c import analyze_i2c_bus_log
from hda.analyzer.protocol import ProtocolAnalyzer
from hda.analyzer.spi import diagnose_spi
from hda.analyzer.uart import estimate_uart_baud
from hda.errors import HdaError


class TestEsp32(unittest.TestCase):
    def test_load_prohibited_keeps_excvaddr_and_backtrace(self) -> None:
        log = """
        Guru Meditation Error: Core  0 panic'ed (LoadProhibited). Exception was unhandled.
        Core  0 register dump:
        PC      : 0x400d1234  PS      : 0x00060030  A0      : 0x800d5678  A1      : 0x3ffb1230
        EXCVADDR: 0x00000000  EXCCAUSE: 0x0000001c
        Backtrace: 0x400d1234:0x3ffb1230 0x400d5678:0x3ffb1250
        """
        result = ProtocolAnalyzer.decode_esp32_panic(log)
        self.assertTrue(result["panic_found"])
        self.assertEqual(result["panic_reason"], "LoadProhibited")
        self.assertEqual(result["core_id"], 0)
        self.assertEqual(result["fault_address"], "0x00000000")
        self.assertEqual(result["fault_region"]["region"], "null_low")
        self.assertEqual(len(result["backtrace_frames"]), 2)
        self.assertIn("NULL", result["root_cause"])
        self.assertIn("PC", result["registers"])
        self.assertEqual(result["architecture"], "xtensa")

    def test_riscv_load_access_fault_is_specific(self) -> None:
        log = """
        Guru Meditation Error: Core  0 panic'ed (Load access fault). Exception was unhandled.
        MEPC    : 0x42001234  RA      : 0x42005678  SP      : 0x3fc81230
        MCAUSE  : 0x00000005  MTVAL   : 0x00000004
        Backtrace: 0x42001234:0x3fc81230
        """
        result = decode_esp32_panic(log)
        self.assertEqual(result["architecture"], "riscv")
        self.assertEqual(result["fault_address"], "0x00000004")
        self.assertIn("mcause 5", result["root_cause"])
        self.assertNotIn("watchdog", result["suggested_action"].lower())

    def test_poweron_reset_is_not_a_panic(self) -> None:
        log = "rst:0x1 (POWERON_RESET),boot:0x13 (SPI_FAST_FLASH_BOOT)\n"
        result = decode_esp32_panic(log)
        self.assertEqual(result["status"], "NO_PANIC")
        self.assertFalse(result["panic_found"])
        self.assertIsNone(result["panic_reason"])
        self.assertIsNone(result["core_id"])
        self.assertEqual(result["reset"]["reason"], "POWERON_RESET")
        self.assertNotIn("Unknown Panic", str(result))

    def test_empty_log_is_no_panic(self) -> None:
        result = decode_esp32_panic("hello from the monitor\n")
        self.assertEqual(result["status"], "NO_PANIC")

    def test_unknown_reason_is_not_a_canned_fix(self) -> None:
        log = "Guru Meditation Error: Core 1 panic'ed (SomeNewReason).\n"
        result = decode_esp32_panic(log)
        self.assertFalse(result["explanation_known"])
        self.assertIn("SomeNewReason", result["root_cause"])
        self.assertNotIn("NULL pointer", result["suggested_action"])
        watchdog = decode_esp32_panic(
            "Guru Meditation Error: Core 0 panic'ed (Interrupt wdt timeout).\n"
        )
        self.assertNotEqual(result["suggested_action"], watchdog["suggested_action"])

    def test_abort_is_a_panic(self) -> None:
        result = decode_esp32_panic("abort() was called at PC 0x400d1234 on core 1\n")
        self.assertTrue(result["panic_found"])
        self.assertEqual(result["panic_reason"], "abort()")
        self.assertEqual(result["core_id"], 1)


class TestI2C(unittest.TestCase):
    def test_eight_bit_address_and_known_device(self) -> None:
        result = analyze_i2c_bus_log("0xD0", acknowledged=False, clock_khz=100)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["address"]["seven_bit_address"], "0x68")
        self.assertEqual(result["address"]["input_form"], "8-bit")
        self.assertTrue(any("MPU-6050" in name for name in result["address"]["possible_devices"]))
        self.assertTrue(any("DS3231" in name for name in result["address"]["possible_devices"]))

    def test_pullup_uses_voltage_and_capacitance(self) -> None:
        fast = analyze_i2c_bus_log(
            "0x68", False, clock_khz=400, bus_voltage=3.3, bus_capacitance_pf=200
        )
        low_v = analyze_i2c_bus_log(
            "0x68", False, clock_khz=400, bus_voltage=1.8, bus_capacitance_pf=200
        )
        small_c = analyze_i2c_bus_log(
            "0x68", False, clock_khz=400, bus_voltage=3.3, bus_capacitance_pf=50
        )
        pull = fast["pullup"]
        self.assertTrue(pull["feasible"])
        self.assertLessEqual(pull["rp_min_ohm"], pull["recommended_ohm"])
        self.assertLessEqual(pull["recommended_ohm"], pull["rp_max_ohm"])
        self.assertNotEqual(pull["rp_min_ohm"], low_v["pullup"]["rp_min_ohm"])
        self.assertNotEqual(pull["rp_max_ohm"], small_c["pullup"]["rp_max_ohm"])
        self.assertEqual(pull["mode"], "fast")
        self.assertFalse(pull["capacitance_assumed"])
        assumed = analyze_i2c_bus_log("0x68", False, clock_khz=100)
        self.assertTrue(assumed["pullup"]["capacitance_assumed"])
        self.assertEqual(assumed["pullup"]["mode"], "standard")
        # 100 kHz and 400 kHz do not share one hardcoded resistor.
        self.assertNotEqual(fast["recommended_pullup"], assumed["recommended_pullup"])
        self.assertNotEqual(fast["recommended_pullup"], "2.2 kΩ")

    def test_high_speed_has_no_fake_resistor(self) -> None:
        result = analyze_i2c_bus_log("0x68", False, clock_khz=3400)
        self.assertFalse(result["pullup"]["feasible"])
        self.assertIsNone(result["recommended_pullup"])

    def test_bus_log_address_nack_and_normal_read_nack(self) -> None:
        nack = analyze_i2c_bus_log(
            "0x68",
            True,
            bus_log="START\nADDR 0xD0 W NACK\nSTOP\n",
        )
        self.assertEqual(nack["status"], "FAIL")
        self.assertTrue(nack["bus_log"]["issues"])
        read = analyze_i2c_bus_log(
            "0x68",
            True,
            bus_log="[S] 0x68 R ACK 0x75 NACK [P]",
        )
        self.assertEqual(read["status"], "PASS")
        self.assertEqual(read["bus_log"]["issues"], [])

    def test_bad_address_and_unrecognized_log(self) -> None:
        with self.assertRaises(HdaError):
            analyze_i2c_bus_log("zz", False)
        with self.assertRaises(HdaError):
            analyze_i2c_bus_log("0x68", False, bus_log="this is not a bus log")


class TestSpi(unittest.TestCase):
    def test_mode_and_clock_mismatches(self) -> None:
        mismatch = diagnose_spi(0, 1_000_000, expected_mode=3)
        self.assertEqual(mismatch["status"], "FAIL")
        self.assertIn("CPOL", mismatch["summary"])
        self.assertIn("CPHA", mismatch["summary"])
        fast = diagnose_spi(0, 20_000_000, device_max_hz=8_000_000)
        self.assertEqual(fast["status"], "FAIL")
        self.assertIn("limit", fast["summary"])
        wire = diagnose_spi(0, 1_000_000, observed_cpol=1)
        self.assertEqual(wire["status"], "FAIL")
        ok = diagnose_spi(3, 1_000_000, expected_mode=3, device_max_hz=8_000_000)
        self.assertEqual(ok["status"], "PASS")
        self.assertEqual(ok["cpol"], 1)
        self.assertEqual(ok["cpha"], 1)

    def test_stuck_miso_is_suspect_not_a_pass(self) -> None:
        stuck = diagnose_spi(0, 1_000_000, miso_hex="FF FF FF")
        self.assertEqual(stuck["status"], "SUSPECT")
        with self.assertRaises(HdaError):
            diagnose_spi(4, 1_000_000)


class TestUart(unittest.TestCase):
    def test_classic_115200_trace(self) -> None:
        result = estimate_uart_baud([8.7, 17.4, 8.65, 26.1])
        self.assertEqual(result["status"], "SUCCESS")
        self.assertEqual(result["detected_baud"], 115200)
        self.assertLess(result["timing_error_percent"], 2.5)
        self.assertIn(result["confidence"], {"high", "medium"})

    def test_glitch_is_rejected(self) -> None:
        result = estimate_uart_baud([0.2, 8.68, 17.36, 26.04])
        self.assertEqual(result["status"], "SUCCESS")
        self.assertEqual(result["detected_baud"], 115200)
        self.assertGreaterEqual(result["glitches_rejected"], 1)

    def test_two_bit_and_three_bit_recover_the_fundamental(self) -> None:
        # Shortest pulse is two bit times. The old min-pulse estimator returned 57600.
        result = estimate_uart_baud([17.36, 26.04, 43.40])
        self.assertEqual(result["status"], "SUCCESS")
        self.assertEqual(result["detected_baud"], 115200)

    def test_two_bit_only_is_not_success(self) -> None:
        result = estimate_uart_baud([17.36, 34.72, 17.36])
        self.assertNotEqual(result["status"], "SUCCESS")
        self.assertIsNone(result["detected_baud"])
        self.assertIn(115200, result["candidates"])
        self.assertIn(57600, result["candidates"])

    def test_large_error_is_fail(self) -> None:
        # ~172800 baud, about 50% off 115200 and not a standard rate.
        result = estimate_uart_baud([5.79, 11.58, 5.79])
        self.assertEqual(result["status"], "FAIL")
        self.assertIsNone(result["detected_baud"])
        self.assertEqual(result["confidence"], "none")

    def test_empty_is_fail(self) -> None:
        result = ProtocolAnalyzer.estimate_uart_baud([])
        self.assertEqual(result["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
