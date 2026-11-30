"""GDB/MI and CMSIS-SVD regressions."""

from __future__ import annotations

import unittest
from unittest import mock

from hda.analyzer.svd import decode_address_hex
from hda.debugger.gdb_mi import parse_gdb_mi
from hda.debugger.gdb_session import (
    build_gdb_argv,
    capture_gdb_fault_state,
    diagnose_gdb_text,
)
from hda.errors import HdaError

_SVD = """<?xml version="1.0"?>
<device>
  <name>DEMO</name>
  <width>32</width>
  <peripherals>
    <peripheral>
      <name>GPIOA</name>
      <baseAddress>0x40020000</baseAddress>
      <addressBlock><offset>0</offset><size>0x400</size></addressBlock>
      <registers>
        <register>
          <name>MODER</name>
          <addressOffset>0x00</addressOffset>
          <fields>
            <field>
              <name>MODER0</name>
              <bitOffset>0</bitOffset>
              <bitWidth>2</bitWidth>
              <enumeratedValues>
                <enumeratedValue><name>Output</name><value>0x1</value></enumeratedValue>
              </enumeratedValues>
            </field>
          </fields>
        </register>
        <register>
          <name>DATA[%s]</name>
          <addressOffset>0x10</addressOffset>
          <dim>2</dim>
          <dimIncrement>4</dimIncrement>
        </register>
      </registers>
    </peripheral>
    <peripheral derivedFrom="GPIOA">
      <name>GPIOB</name>
      <baseAddress>0x40020400</baseAddress>
    </peripheral>
  </peripherals>
</device>
"""


class TestGdb(unittest.TestCase):
    def test_mi_parser_and_memory_contents(self) -> None:
        text = "\n".join(
            [
                '=thread-group-added,id="i1"',
                '~"0xe000ed28:\\t0x00008200\\n"',
                '^done,memory=[{begin="0xe000ed28",offset="0x0",end="0xe000ed2c",contents="00820000"}]',
                '*stopped,reason="signal-received",frame={addr="0x08001234",func="HardFault_Handler"}',
                '^error,msg="localhost:3333: Connection timed out."',
                "(gdb)",
            ]
        )
        parsed = parse_gdb_mi(text)
        kinds = [record["kind"] for record in parsed["records"]]
        self.assertIn("result", kinds)
        self.assertIn("exec", kinds)
        self.assertIn("console", kinds)
        done = next(record for record in parsed["records"] if record.get("class") == "done")
        self.assertEqual(done["results"]["memory"][0]["contents"], "00820000")
        stopped = next(record for record in parsed["records"] if record["kind"] == "exec")
        self.assertEqual(stopped["results"]["frame"]["func"], "HardFault_Handler")
        console = next(record for record in parsed["records"] if record["kind"] == "console")
        self.assertIn("0x00008200", console["text"])

    def test_pasted_log_decodes_sram_fault(self) -> None:
        text = "\n".join(
            [
                "0xe000ed28: 0x00008200",
                "0xe000ed2c: 0x40000000",
                "0xe000ed34: 0x20001004",
                "pc = 0x08001234",
            ]
        )
        result = diagnose_gdb_text(text, core="M4")
        self.assertEqual(result["status"], "DIAGNOSED")
        self.assertEqual(result["diagnosis"]["fault_region"]["region"], "sram")
        self.assertNotRegex(result["diagnosis"]["suggested_fix"], r"enable.*clock")

    def test_conflicting_values_are_not_decoded(self) -> None:
        text = "CFSR = 0x00008200\nCFSR = 0x00000001\n"
        result = diagnose_gdb_text(text)
        self.assertEqual(result["status"], "CONFLICT")
        self.assertNotIn("diagnosis", result)

    def test_incomplete_log_is_not_a_fault(self) -> None:
        result = diagnose_gdb_text("(gdb) bt\n#0  0x08000000 in Reset_Handler ()\n")
        self.assertIn(result["status"], {"INCOMPLETE", "ERROR"})
        self.assertNotEqual(result["status"], "DIAGNOSED")

    def test_m0_command_line_does_not_read_cfsr(self) -> None:
        argv = build_gdb_argv("arm-none-eabi-gdb", "localhost:3333", core="M0")
        self.assertIn("--batch", argv)
        self.assertNotIn("0xE000ED28", " ".join(argv))
        m4 = build_gdb_argv("arm-none-eabi-gdb", "localhost:3333", core="M4")
        self.assertIn("0xE000ED28", " ".join(m4))

    def test_missing_gdb_is_unavailable(self) -> None:
        result = capture_gdb_fault_state("localhost:3333", gdb_path="hda-no-such-gdb")
        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertNotIn("diagnosis", result)

    def test_scripted_gdb_run(self) -> None:
        class Completed:
            returncode = 0
            stdout = "0xe000ed28:\t0x02000000\n$1 = 0x08001234\n"
            stderr = ""

        def runner(argv: list[str], **kwargs: object) -> Completed:
            self.assertIn("--interpreter=mi2", argv)
            return Completed()

        with mock.patch("hda.debugger.gdb_session.find_gdb", return_value="/usr/bin/gdb"):
            result = capture_gdb_fault_state("localhost:3333", core="M4", runner=runner)
        self.assertEqual(result["diagnosis"]["fault_type"], "UsageFault (DIVBYZERO)")

    def test_bad_remote_and_bad_mi(self) -> None:
        with self.assertRaises(HdaError):
            build_gdb_argv("gdb", "not a remote")
        with self.assertRaises(HdaError):
            parse_gdb_mi("^this is not mi")


class TestSvd(unittest.TestCase):
    def test_names_register_and_bitfield(self) -> None:
        result = decode_address_hex(_SVD, "0x40020000", "0x1")
        self.assertEqual(result["status"], "OK")
        self.assertEqual(result["peripheral"], "GPIOA")
        self.assertEqual(result["register"], "MODER")
        self.assertEqual(result["fields"][0]["name"], "MODER0")
        self.assertEqual(result["fields"][0]["value"], 1)
        self.assertEqual(result["fields"][0]["enum"], "Output")

    def test_derived_and_dim_and_hole(self) -> None:
        derived = decode_address_hex(_SVD, "0x40020400")
        self.assertEqual(derived["peripheral"], "GPIOB")
        self.assertEqual(derived["register"], "MODER")
        dim = decode_address_hex(_SVD, "0x40020014")
        self.assertEqual(dim["register"], "DATA[1]")
        hole = decode_address_hex(_SVD, "0x40020020")
        self.assertEqual(hole["status"], "NO_REGISTER")
        self.assertEqual(hole["peripheral"], "GPIOA")
        self.assertIsNone(hole["register"])

    def test_bad_xml_and_missing_path(self) -> None:
        bad = decode_address_hex("<not-xml", "0x0")
        self.assertEqual(bad["status"], "ERROR")
        missing = decode_address_hex("/no/such/file.svd", "0x0")
        self.assertEqual(missing["status"], "ERROR")
        self.assertEqual(missing["error"]["code"], "INVALID_SVD")


if __name__ == "__main__":
    unittest.main()
