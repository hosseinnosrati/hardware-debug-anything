"""Cortex-M fault, region, stack-frame, and ELF regressions."""

from __future__ import annotations

import struct
import unittest

from hda.debugger.cores import known_cores, normalize_core
from hda.debugger.elf import parse_symbols, resolve_address
from hda.debugger.fault import ArmFaultDecoder
from hda.debugger.memory import classify_address
from hda.debugger.stack import decode_exc_return, decode_stack_frame
from hda.errors import HdaError
from tests.elfutil import build_elf32


class TestRegions(unittest.TestCase):
    def test_sram_bus_fault_is_not_a_peripheral_clock_problem(self) -> None:
        # The README example: CFSR PRECISERR|BFARVALID, BFAR in SRAM.
        diag = ArmFaultDecoder.decode_cfsr(
            cfsr_val=0x00008200,
            hfsr_val=0x40000000,
            bfar_val=0x20001004,
            pc_val=0x08001234,
        )
        self.assertEqual(diag.status, "DIAGNOSED")
        self.assertEqual(diag.fault_type, "BusFault (Precise)")
        self.assertEqual(diag.fault_address, "0x20001004")
        self.assertEqual(diag.fault_address_register, "BFAR")
        self.assertTrue(diag.fault_address_reliable)
        assert diag.fault_region is not None
        self.assertEqual(diag.fault_region["region"], "sram")
        self.assertIn("SRAM", diag.cause_summary)
        self.assertNotRegex(diag.suggested_fix, r"enable.*clock")
        self.assertIn("FORCED", diag.bits_set)

    def test_peripheral_region_mentions_clock(self) -> None:
        diag = ArmFaultDecoder.decode_cfsr(cfsr_val=0x00008200, bfar_val=0x40023800)
        assert diag.fault_region is not None
        self.assertEqual(diag.fault_region["region"], "peripheral")
        self.assertIn("clock", diag.suggested_fix.lower())

    def test_null_flash_external_and_ppb(self) -> None:
        self.assertEqual(classify_address(0x0).region, "null_low")
        self.assertEqual(classify_address(0x00000040).region, "null_low")
        self.assertEqual(classify_address(0x08001234).region, "flash")
        self.assertEqual(classify_address(0x60001000).region, "external")
        self.assertEqual(classify_address(0xA0001000).region, "external")
        self.assertEqual(classify_address(0xE000ED28).region, "ppb_system")
        ccm = classify_address(0x10000010, family="stm32f4")
        self.assertEqual(ccm.region, "sram")
        xip = classify_address(0x10000010, family="rp2040")
        self.assertEqual(xip.region, "flash")
        bare = classify_address(0x10000010)
        self.assertTrue(bare.ambiguous)

    def test_every_cfsr_and_hfsr_bit_is_named(self) -> None:
        masks = {
            ArmFaultDecoder.MMFSR_IACCVIOL: "IACCVIOL",
            ArmFaultDecoder.MMFSR_DACCVIOL: "DACCVIOL",
            ArmFaultDecoder.MMFSR_MUNSTKERR: "MUNSTKERR",
            ArmFaultDecoder.MMFSR_MSTKERR: "MSTKERR",
            ArmFaultDecoder.BFSR_IBUSERR: "IBUSERR",
            ArmFaultDecoder.BFSR_PRECISERR: "PRECISERR",
            ArmFaultDecoder.BFSR_IMPRECISERR: "IMPRECISERR",
            ArmFaultDecoder.BFSR_UNSTKERR: "UNSTKERR",
            ArmFaultDecoder.BFSR_STKERR: "STKERR",
            ArmFaultDecoder.UFSR_UNDEFINSTR: "UNDEFINSTR",
            ArmFaultDecoder.UFSR_INVSTATE: "INVSTATE",
            ArmFaultDecoder.UFSR_INVPC: "INVPC",
            ArmFaultDecoder.UFSR_NOCP: "NOCP",
            ArmFaultDecoder.UFSR_UNALIGNED: "UNALIGNED",
            ArmFaultDecoder.UFSR_DIVBYZERO: "DIVBYZERO",
        }
        for mask, name in masks.items():
            diag = ArmFaultDecoder.decode_cfsr(cfsr_val=mask, core="M4")
            self.assertIn(name, diag.bits_set, name)
        hfsr_bits = {
            ArmFaultDecoder.HFSR_VECTTBL: "VECTTBL",
            ArmFaultDecoder.HFSR_FORCED: "FORCED",
            ArmFaultDecoder.HFSR_DEBUGEVT: "DEBUGEVT",
        }
        for mask, name in hfsr_bits.items():
            diag = ArmFaultDecoder.decode_cfsr(cfsr_val=0, hfsr_val=mask, core="M4")
            self.assertIn(name, diag.bits_set, name)

    def test_invstate_unstkerr_and_vecttbl_text(self) -> None:
        inv = ArmFaultDecoder.decode_cfsr(cfsr_val=ArmFaultDecoder.UFSR_INVSTATE, core="M4")
        self.assertIn("Thumb", inv.cause_summary)
        unstk = ArmFaultDecoder.decode_cfsr(
            cfsr_val=ArmFaultDecoder.BFSR_UNSTKERR | ArmFaultDecoder.BFSR_BFARVALID,
            bfar_val=0x20001004,
            core="M4",
        )
        self.assertIn("UNSTKERR", unstk.bits_set)
        self.assertIsNone(unstk.fault_address)
        self.assertIn("unstack", unstk.cause_summary.lower())
        vect = ArmFaultDecoder.decode_cfsr(
            cfsr_val=0, hfsr_val=ArmFaultDecoder.HFSR_VECTTBL, core="M7"
        )
        self.assertIn("vector table", vect.cause_summary.lower())

    def test_mmfar_used_only_when_valid(self) -> None:
        used = ArmFaultDecoder.decode_cfsr(
            cfsr_val=ArmFaultDecoder.MMFSR_DACCVIOL | ArmFaultDecoder.MMFSR_MMARVALID,
            mmfar_val=0x20002000,
            core="M4",
        )
        self.assertEqual(used.fault_address, "0x20002000")
        self.assertEqual(used.fault_address_register, "MMFAR")
        assert used.fault_region is not None
        self.assertEqual(used.fault_region["region"], "sram")
        ignored = ArmFaultDecoder.decode_cfsr(
            cfsr_val=ArmFaultDecoder.MMFSR_DACCVIOL,
            mmfar_val=0x20002000,
            core="M4",
        )
        self.assertIsNone(ignored.fault_address)
        self.assertTrue(any("MMARVALID" in line for line in ignored.details))
        missing = ArmFaultDecoder.decode_cfsr(
            cfsr_val=ArmFaultDecoder.MMFSR_DACCVIOL | ArmFaultDecoder.MMFSR_MMARVALID,
            core="M4",
        )
        self.assertIsNone(missing.fault_address)
        self.assertTrue(any("no MMFAR" in line for line in missing.details))

    def test_v8m_bits_depend_on_the_core(self) -> None:
        stkof = 1 << 20
        m33 = ArmFaultDecoder.decode_cfsr(cfsr_val=stkof, core="M33")
        self.assertIn("STKOF", m33.bits_set)
        self.assertIn("stack", m33.cause_summary.lower())
        m4 = ArmFaultDecoder.decode_cfsr(cfsr_val=stkof, core="M4")
        self.assertNotIn("STKOF", m4.bits_set)
        self.assertTrue(
            any("reserved" in warning.lower() or "ARMv8-M" in warning for warning in m4.warnings)
        )
        lsp = ArmFaultDecoder.decode_cfsr(cfsr_val=(1 << 13) | (1 << 5), core="M55")
        self.assertIn("LSPERR", lsp.bits_set)
        self.assertIn("MLSPERR", lsp.bits_set)
        sfsr = ArmFaultDecoder.decode_cfsr(
            cfsr_val=0, sfsr_val=0x1 | (1 << 6), sfar_val=0x00000004, core="M33"
        )
        self.assertIn("INVEP", sfsr.bits_set)
        self.assertEqual(sfsr.fault_address_register, "SFAR")
        m4_sfsr = ArmFaultDecoder.decode_cfsr(cfsr_val=0, sfsr_val=0x1, core="M4")
        self.assertTrue(any("SFSR" in warning for warning in m4_sfsr.warnings))

    def test_m0_does_not_invent_a_cfsr_fault(self) -> None:
        diag = ArmFaultDecoder.decode_cfsr(cfsr_val=0x00008200, core="M0")
        self.assertEqual(diag.status, "UNSUPPORTED_CORE")
        self.assertNotIn("PRECISERR", diag.bits_set)
        self.assertIn("does not implement CFSR", diag.cause_summary)

    def test_no_bits_is_not_a_fake_fix(self) -> None:
        diag = ArmFaultDecoder.decode_cfsr(cfsr_val=0, hfsr_val=0, core="M4")
        self.assertEqual(diag.status, "NO_FAULT_BITS")
        self.assertNotIn("stack alignment", diag.suggested_fix.lower())

    def test_div_and_unaligned_still_decode(self) -> None:
        div = ArmFaultDecoder.decode_cfsr(cfsr_val=0x02000000)
        self.assertEqual(div.fault_type, "UsageFault (DIVBYZERO)")
        self.assertIn("zero", div.cause_summary)
        unaligned = ArmFaultDecoder.decode_cfsr(cfsr_val=0x01000000)
        self.assertEqual(unaligned.fault_type, "UsageFault (UNALIGNED)")

    def test_known_cores(self) -> None:
        self.assertEqual(normalize_core("cortex-m0+"), "M0+")
        self.assertEqual(normalize_core("CM55"), "M55")
        self.assertIn("M23", known_cores())
        with self.assertRaises(HdaError):
            normalize_core("not-a-core")


class TestStackAndElf(unittest.TestCase):
    def test_basic_frame_and_exc_return(self) -> None:
        words = [1, 2, 3, 4, 5, 0x08000101, 0x08001235, 0x01000000]
        frame = struct.pack("<8I", *words)
        decoded = decode_stack_frame(frame, exc_return=0xFFFFFFFD, core="M4")
        self.assertEqual(decoded["status"], "OK")
        self.assertEqual(decoded["registers"]["pc"], "0x08001235")
        self.assertTrue(decoded["xpsr"]["thumb"])
        assert decoded["exc_return"] is not None
        self.assertEqual(decoded["exc_return"]["return_mode"], "thread")
        self.assertEqual(decoded["exc_return"]["stack"], "PSP")
        self.assertFalse(decoded["exc_return"]["fpu_context_stacked"])
        extended = decode_exc_return(0xFFFFFFED, core="M4")
        self.assertTrue(extended["valid"])
        self.assertTrue(extended["fpu_context_stacked"])
        bogus = decode_exc_return(0x08000101, core="M4")
        self.assertFalse(bogus["valid"])

    def test_lazy_fpu_frame_is_not_read_as_registers(self) -> None:
        raw = struct.pack("<26I", *range(26))
        # T bit set in xPSR so the warning under test is the lazy one.
        words = list(range(26))
        words[7] = 0x01000000
        raw = struct.pack("<26I", *words)
        decoded = decode_stack_frame(raw, exc_return=0xFFFFFFED, core="M4", fpccr=0x1)
        self.assertTrue(decoded["lazy_stacking_active"])
        self.assertIsNone(decoded["fpu_registers"])
        self.assertTrue(any("LSPACT" in warning for warning in decoded["warnings"]))

    def test_truncated_frame_is_an_error(self) -> None:
        with self.assertRaises(HdaError) as caught:
            decode_stack_frame(b"\x00" * 8)
        self.assertEqual(caught.exception.code, "TRUNCATED_FRAME")

    def test_elf_symbol_and_missing_file(self) -> None:
        image = build_elf32([("HardFault_Handler", 0x08001000, 0x40)])
        symbols = parse_symbols(image)
        self.assertEqual(symbols[0].name, "HardFault_Handler")
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/fw.elf"
            with open(path, "wb") as handle:
                handle.write(image)
            hit = resolve_address(path, 0x08001010)
            self.assertEqual(hit["status"], "OK")
            self.assertEqual(hit["symbol"]["name"], "HardFault_Handler")
            self.assertEqual(hit["symbol"]["offset"], 0x10)
            self.assertIsNone(hit["addr2line"])
            missing = resolve_address(f"{directory}/nope.elf", 0x08001010)
            self.assertEqual(missing["status"], "ERROR")
            self.assertEqual(missing["error"]["code"], "ELF_NOT_FOUND")
        with self.assertRaises(HdaError):
            parse_symbols(b"not an elf")


if __name__ == "__main__":
    unittest.main()
