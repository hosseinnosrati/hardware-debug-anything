"""Branch coverage for error paths and optional-tool fallbacks."""

from __future__ import annotations

import logging
import os
import struct
import tempfile
import unittest
from unittest import mock

import hda.__main__
import hda.debugger.gdb as gdb_facade
from hda.analyzer.esp32 import decode_esp32_panic
from hda.analyzer.i2c import analyze_i2c_bus_log, interpret_address
from hda.analyzer.protocol import ProtocolAnalyzer
from hda.analyzer.spi import diagnose_spi
from hda.analyzer.svd import decode_address_hex, load_svd
from hda.analyzer.uart import estimate_uart_baud
from hda.debugger.elf import parse_symbols, resolve_addresses
from hda.debugger.fault import ArmFaultDecoder
from hda.debugger.gdb_mi import parse_gdb_mi
from hda.debugger.gdb_session import build_gdb_argv, capture_gdb_fault_state, diagnose_gdb_text
from hda.debugger.memory import classify_address, normalize_family
from hda.debugger.stack import decode_stack_frame
from hda.errors import HdaError, error_dict
from hda.hexutil import parse_hex_bytes, parse_optional_u32, parse_u32
from hda.log import configure_logging
from hda.server import (
    classify_cortexm_address,
    decode_exc_return_value,
    decode_exception_frame,
    parse_gdb_output,
    resolve_elf_symbols,
    run_qemu_headless,
    run_renode_headless,
    verify_arm_vector_table,
)
from hda.simulation.qemu import run_qemu_headless as qemu_run
from hda.simulation.renode import VirtualSiliconRunner, run_renode_script
from hda.simulation.vectors import inspect_arm_vector_table
from tests.elfutil import build_elf32, build_elf64


class TestEdges(unittest.TestCase):
    def test_imports_and_logging(self) -> None:
        self.assertTrue(hasattr(gdb_facade, "ArmFaultDecoder"))
        self.assertTrue(callable(hda.__main__.main))
        root = logging.getLogger()
        had = list(root.handlers)
        root.handlers.clear()
        with mock.patch.dict(os.environ, {"HDA_LOG_LEVEL": "NOT_A_LEVEL"}):
            configure_logging()
        self.assertTrue(root.handlers)
        root.handlers[:] = had
        with mock.patch.dict(os.environ, {"HDA_LOG_LEVEL": "DEBUG"}):
            configure_logging()

    def test_hex_edges(self) -> None:
        self.assertEqual(parse_u32("0x10", "a"), 0x10)
        self.assertEqual(parse_u32("ff_ff", "a"), 0xFFFF)
        self.assertIsNone(parse_optional_u32("  ", "a"))
        self.assertIsNone(parse_optional_u32(None, "a"))
        self.assertEqual(parse_hex_bytes("0x00 0x50", "b"), bytes([0x00, 0x50]))
        self.assertEqual(parse_hex_bytes("00,50", "b"), bytes([0x00, 0x50]))
        for bad in (
            lambda: parse_u32(1, "a"),  # type: ignore[arg-type]
            lambda: parse_u32("0x100000000", "a"),
            lambda: parse_u32("", "a"),
            lambda: parse_hex_bytes(1, "b"),  # type: ignore[arg-type]
            lambda: parse_hex_bytes("   ", "b"),
            lambda: parse_hex_bytes("0xGG", "b"),
            lambda: parse_hex_bytes("abc", "b"),
        ):
            with self.assertRaises(HdaError):
                bad()
        payload = error_dict("X", "y", field="f", details={"n": 1})
        self.assertEqual(payload["error"]["code"], "X")

    def test_mi_escapes_lists_and_duplicates(self) -> None:
        text = r'^done,a="hi\n\011\042",b={},c=[],d=[{name="x"},{name="y"}],a="2"'
        parsed = parse_gdb_mi(text)
        results = parsed["records"][0]["results"]
        self.assertEqual(results["b"], {})
        self.assertEqual(results["c"], [])
        self.assertEqual(results["d"][1]["name"], "y")
        self.assertIsInstance(results["a"], list)
        with self.assertRaises(HdaError):
            parse_gdb_mi("")
        with self.assertRaises(HdaError):
            parse_gdb_mi('~"unterminated')
        with self.assertRaises(HdaError):
            parse_gdb_mi("^done,=1")

    def test_gdb_fallbacks(self) -> None:
        m33 = " ".join(build_gdb_argv("gdb", "127.0.0.1:3333", core="M33", elf_path="fw.elf"))
        self.assertIn("0xE000EDE4", m33)
        with self.assertRaises(HdaError):
            build_gdb_argv("gdb", "localhost:3333", elf_path="has space.elf")
        mi = "\n".join(
            [
                '^done,memory=[{begin="0xe000ed28",contents="00000002"}]',
                '^error,msg="remote closed"',
            ]
        )
        decoded = diagnose_gdb_text(mi, core="M4")
        self.assertEqual(decoded["status"], "DIAGNOSED")
        self.assertEqual(decoded["diagnosis"]["fault_type"], "UsageFault (DIVBYZERO)")

        class Boom(Exception):
            pass

        def explode(*args: object, **kwargs: object) -> None:
            raise OSError("nope")

        with mock.patch("hda.debugger.gdb_session.find_gdb", return_value="/usr/bin/gdb"):
            failed = capture_gdb_fault_state("localhost:1", runner=explode)
        self.assertEqual(failed["status"], "ERROR")

        def timeout(*args: object, **kwargs: object) -> None:
            import subprocess

            raise subprocess.TimeoutExpired(cmd="gdb", timeout=1)

        with mock.patch("hda.debugger.gdb_session.find_gdb", return_value="/usr/bin/gdb"):
            timed = capture_gdb_fault_state("localhost:1", runner=timeout)
        self.assertEqual(timed["status"], "TIMEOUT")

        class Empty:
            returncode = 1
            stdout = ""
            stderr = "connection refused"

        with mock.patch("hda.debugger.gdb_session.find_gdb", return_value="/usr/bin/gdb"):
            quiet = capture_gdb_fault_state("localhost:1", runner=lambda *a, **k: Empty())
        self.assertEqual(quiet["status"], "ERROR")
        with mock.patch("hda.debugger.gdb_session.shutil.which", return_value="/bin/gdb"):
            self.assertEqual(gdb_facade.find_gdb(), "/bin/gdb")

    def test_memory_family_and_more_windows(self) -> None:
        self.assertEqual(classify_address(0x1FFF0000).subtype, "system_memory")
        self.assertEqual(classify_address(0x00001000).subtype, "flash_at_zero")
        self.assertEqual(classify_address(0x18000000).subtype, "code")
        self.assertEqual(classify_address(0x22000000).subtype, "architectural_sram")
        self.assertEqual(classify_address(0xE0040000).subtype, "ppb")
        self.assertEqual(classify_address(0xF0000000).subtype, "vendor_system")
        self.assertEqual(classify_address(0xE000ED2C).notes[0][:10], "0xE000ED2C")
        self.assertEqual(classify_address(0xE000ED34).subtype, "scs")
        self.assertEqual(classify_address(0x24020000, family="stm32h7").subtype, "axi_sram")
        self.assertIsNone(normalize_family(None))
        with self.assertRaises(HdaError):
            normalize_family("not-a-family")
        with self.assertRaises(HdaError):
            classify_address(-1)

    def test_fault_edges_and_symbols(self) -> None:
        with self.assertRaises(HdaError):
            ArmFaultDecoder.decode_cfsr(cfsr_val=-1)
        imprecise = ArmFaultDecoder.decode_cfsr(
            cfsr_val=ArmFaultDecoder.BFSR_IMPRECISERR | ArmFaultDecoder.BFSR_BFARVALID,
            bfar_val=0x20000010,
            core="M7",
        )
        self.assertFalse(imprecise.fault_address_reliable)
        reserved = ArmFaultDecoder.decode_cfsr(cfsr_val=1 << 2, core="M3")
        self.assertTrue(reserved.warnings)
        both = ArmFaultDecoder.decode_cfsr(
            cfsr_val=0x00008200 | ArmFaultDecoder.MMFSR_MMARVALID | ArmFaultDecoder.MMFSR_DACCVIOL,
            bfar_val=0x40000000,
            mmfar_val=0x20000010,
            core="auto",
        )
        self.assertTrue(any("same physical register" in line for line in both.details))
        frame = struct.pack("<8I", 0, 0, 0, 0, 0, 0xFFFFFFFD, 0x08000100, 0x00000000)
        linked = ArmFaultDecoder.decode_cfsr(
            cfsr_val=ArmFaultDecoder.UFSR_INVSTATE,
            exc_return=0xFFFFFFFD,
            stacked_frame=frame,
            core="M4",
        )
        self.assertIn("stacked xPSR", " ".join(linked.details))
        only = ArmFaultDecoder.decode_cfsr(cfsr_val=0, exc_return=0xFFFFFFF9, core="M4")
        assert only.stack_frame is not None
        self.assertEqual(only.stack_frame["status"], "EXC_RETURN_ONLY")
        image = build_elf32([("handler", 0x08001200, 0x20)])
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/t.elf"
            with open(path, "wb") as handle:
                handle.write(image)
            named = ArmFaultDecoder.decode_cfsr(cfsr_val=0x200, pc_val=0x08001204, elf_path=path)
            assert named.symbols is not None
            self.assertEqual(named.symbols["pc"]["symbol"]["name"], "handler")
            missing = resolve_addresses(path, [0x1])
            self.assertEqual(missing["addresses"][0]["source"], "unresolved")

    def test_svd_file_cluster_and_errors(self) -> None:
        xml = """<device><width>32</width><peripherals>
          <peripheral><name>TIM</name><baseAddress>0x40000000</baseAddress>
            <registers>
              <cluster><name>CH</name><addressOffset>0x10</addressOffset>
                <register><name>CCR</name><addressOffset>0x0</addressOffset></register>
              </cluster>
            </registers>
          </peripheral>
          <peripheral><name>A</name><baseAddress>0x40001000</baseAddress>
            <addressBlock><offset>0</offset><size>0x10</size></addressBlock></peripheral>
          <peripheral><name>B</name><baseAddress>0x40001000</baseAddress>
            <addressBlock><offset>0</offset><size>0x10</size></addressBlock></peripheral>
        </peripherals></device>"""
        hit = decode_address_hex(xml, "0x40000010")
        self.assertEqual(hit["register"], "CCR")
        ambiguous = decode_address_hex(xml, "0x40001000")
        self.assertEqual(ambiguous["status"], "AMBIGUOUS")
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/chip.svd"
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(xml)
            loaded = load_svd(path)
            self.assertTrue(loaded)
        self.assertEqual(decode_address_hex("   ", "0x1")["status"], "ERROR")
        self.assertEqual(decode_address_hex("<device></device>", "0x1")["status"], "ERROR")
        bad_dim = "<device><peripherals><peripheral><name>P</name><baseAddress>0</baseAddress><registers><register><name>R</name><addressOffset>0</addressOffset><dim>99999</dim></register></registers></peripheral></peripherals></device>"
        self.assertEqual(decode_address_hex(bad_dim, "0x0")["status"], "ERROR")

    def test_bus_edges(self) -> None:
        reserved = interpret_address(0x00)
        self.assertTrue(reserved["warnings"])
        self.assertEqual(interpret_address(0x50)["possible_devices"][0][:7], "AT24Cxx")
        logged = analyze_i2c_bus_log(
            "0x68",
            True,
            bus_log="START ADDR 0x68 W ACK DATA 0x00 NACK STOP",
        )
        self.assertEqual(logged["status"], "FAIL")
        acked = analyze_i2c_bus_log(
            "0x3C", True, clock_khz=100, bus_voltage=3.3, bus_capacitance_pf=400
        )
        self.assertEqual(acked["status"], "PASS")
        with self.assertRaises(HdaError):
            analyze_i2c_bus_log("0x68", False, bus_voltage=0.2)
        with self.assertRaises(HdaError):
            analyze_i2c_bus_log(0x100, False)
        self.assertEqual(
            diagnose_spi(1, 1_000_000, cs_active_high=True, observed_cpha=0)["status"], "FAIL"
        )
        with self.assertRaises(HdaError):
            diagnose_spi(0, 0)
        with self.assertRaises(HdaError):
            diagnose_spi(True, 1000)  # type: ignore[arg-type]
        self.assertEqual(estimate_uart_baud("nope")["status"], "ERROR")  # type: ignore[arg-type]
        self.assertEqual(estimate_uart_baud([-1, -2])["status"], "FAIL")
        self.assertEqual(estimate_uart_baud([8.68])["status"], "FAIL")

    def test_stack_and_vectors(self) -> None:
        with self.assertRaises(HdaError):
            decode_stack_frame(b"1234")  # type: ignore[arg-type]
        words = [0, 0, 0, 0, 0, 0, 0x08000000, 0x01000200]
        frame = struct.pack("<8I", *words) + b"\x00"
        decoded = decode_stack_frame(frame, exc_return=0x08000001, core="M4")
        self.assertTrue(decoded["xpsr"]["stack_was_realigned"])
        self.assertEqual(decoded["status"], "INVALID_EXC_RETURN")
        short = decode_stack_frame(struct.pack("<8I", *words), exc_return=0xFFFFFFE9, core="M4")
        self.assertTrue(any("104" in warning for warning in short["warnings"]))
        image = struct.pack("<4I", 0x20000004, 0x08000101, 0x20000000, 0x08000141)
        suspect = inspect_arm_vector_table(image)
        self.assertEqual(suspect["integrity"], "SUSPECT")
        nrf = struct.pack("<4I", 0x20010000, 0x000002C1, 0x000002E1, 0x00000301)
        self.assertEqual(inspect_arm_vector_table(nrf)["family"], "nrf52840")
        with self.assertRaises(HdaError):
            inspect_arm_vector_table(nrf, family="nope")

    def test_renode_and_qemu_runners(self) -> None:
        script = VirtualSiliconRunner.generate_renode_script(
            "firmware.elf", board="sifive_fe310", timeout_sec=1
        )
        self.assertIn("platforms/cpus/sifive-fe310.repl", script)
        with self.assertRaises(HdaError):
            VirtualSiliconRunner.generate_renode_script("", board="stm32f103")

        class Done:
            returncode = 0
            stdout = "ok"
            stderr = ""

        # A real file so Windows and macOS take the runner path. /bin/true is not portable.
        handle = tempfile.NamedTemporaryFile(delete=False)
        fake_bin = handle.name
        handle.close()
        try:
            ran = run_renode_script(script, renode_bin=fake_bin, runner=lambda *a, **k: Done())
            self.assertEqual(ran["status"], "EXITED")

            def timeout(*args: object, **kwargs: object) -> None:
                import subprocess

                raise subprocess.TimeoutExpired(cmd="renode", timeout=1)

            self.assertEqual(
                run_renode_script(script, renode_bin=fake_bin, runner=timeout)["status"],
                "TIMEOUT",
            )
            with self.assertRaises(HdaError):
                run_renode_script("not a script", renode_bin=fake_bin)

            class QemuDone:
                returncode = 1
                stdout = ""
                stderr = "machine failed"

            failed = qemu_run(
                "firmware.elf", "microbit", qemu_bin=fake_bin, runner=lambda *a, **k: QemuDone()
            )
            self.assertEqual(failed["status"], "FAILED")
            self.assertEqual(
                qemu_run("firmware.elf", "microbit", qemu_bin=fake_bin, runner=timeout)["status"],
                "TIMEOUT",
            )

            def oserror(*args: object, **kwargs: object) -> None:
                raise OSError("boom")

            self.assertEqual(
                run_renode_script(script, renode_bin=fake_bin, runner=oserror)["status"],
                "ERROR",
            )
            self.assertEqual(
                qemu_run("firmware.elf", "microbit", qemu_bin=fake_bin, runner=oserror)["status"],
                "ERROR",
            )
        finally:
            os.remove(fake_bin)
        with self.assertRaises(HdaError):
            qemu_run("  ", "microbit")
        self.assertEqual(
            run_renode_headless(script, renode_bin="hda-missing")["status"], "UNAVAILABLE"
        )
        self.assertEqual(
            run_qemu_headless("firmware.elf", "microbit", qemu_bin="hda-missing")["status"],
            "UNAVAILABLE",
        )
        frame = decode_exception_frame("00000000" * 8, exc_return_hex="0xFFFFFFFD")
        self.assertEqual(frame["status"], "OK")
        symbols = resolve_elf_symbols("/no/such.elf", ["0x1000"])
        self.assertEqual(symbols["status"], "ERROR")
        checked = verify_arm_vector_table("00005020010100080011000821010008")
        self.assertIn(checked["integrity"], {"PASS", "SUSPECT", "FAIL"})
        classified = classify_cortexm_address("0x20001004")
        self.assertEqual(classified["region"], "sram")
        parsed = parse_gdb_output(
            '^done,memory=[{begin="0xe000ed28",contents="00000002"}]\n(gdb)\n'
        )
        self.assertIn("mi_records", parsed)
        bad_return = decode_exc_return_value("0x08000000")
        self.assertEqual(bad_return["status"], "INVALID_EXC_RETURN")
        self.assertEqual(
            ProtocolAnalyzer.decode_svd_address(
                "<device><width>32</width><peripherals></peripherals></device>",
                "0x1",
            )["status"],
            "NOT_FOUND",
        )

    def test_elf_rejects_and_addr2line(self) -> None:
        with self.assertRaises(HdaError):
            parse_symbols(b"\x7fELF" + b"\x01\x02" + b"\x00" * 60)
        with self.assertRaises(HdaError):
            parse_symbols(b"\x7fELF" + b"\x01\x01" + b"\x00" * 10)
        image = build_elf32([("main", 0x08000000, 0x10)])
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            path = f"{directory}/a.elf"
            with open(path, "wb") as handle:
                handle.write(image)

            def fake_which(name: str) -> str | None:
                return "/usr/bin/addr2line" if name == "addr2line" else None

            def fake_run(argv: list[str], **kwargs: object) -> object:
                class Result:
                    returncode = 0
                    stdout = "main\nfw.c:10\n"
                    stderr = ""

                return Result()

            with (
                mock.patch("hda.debugger.elf.shutil.which", side_effect=fake_which),
                mock.patch("hda.debugger.elf.subprocess.run", side_effect=fake_run),
            ):
                resolved = resolve_addresses(path, [0x08000004])
            self.assertEqual(resolved["addresses"][0]["addr2line"]["function"], "main")
            elf64 = build_elf64([("Reset_Handler", 0x08002000, 0x30)])
            self.assertEqual(parse_symbols(elf64)[0].name, "Reset_Handler")
            path64 = f"{directory}/a64.elf"
            with open(path64, "wb") as handle:
                handle.write(elf64)
            log = "Guru Meditation Error: Core 0 panic'ed (LoadProhibited).\nBacktrace: 0x08002004:0x3ffb0000\n"
            panic = decode_esp32_panic(log, elf_path=path64)
            self.assertEqual(
                panic["backtrace_frames"][0]["symbol"]["symbol"]["name"], "Reset_Handler"
            )
            broken = decode_esp32_panic(log, elf_path=f"{directory}/missing.elf")
            self.assertTrue(broken["warnings"])


if __name__ == "__main__":
    unittest.main()
