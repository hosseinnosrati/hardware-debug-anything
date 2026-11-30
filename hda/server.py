"""Hardware Debug Anything MCP server.

Tools decode evidence the caller already has (fault registers, a serial log, a
pulse list, an SVD file, a GDB transcript) or, where noted, run an external
program if it is installed. A missing program returns ``UNAVAILABLE``. Bad hex
returns ``status: ERROR``. Nothing here reports a successful diagnosis it did
not compute.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from mcp.types import ToolAnnotations

from hda.analyzer.esp32 import decode_esp32_panic
from hda.analyzer.i2c import analyze_i2c_bus_log
from hda.analyzer.spi import diagnose_spi
from hda.analyzer.svd import decode_address_hex
from hda.analyzer.uart import estimate_uart_baud
from hda.debugger.elf import resolve_addresses
from hda.debugger.fault import ArmFaultDecoder
from hda.debugger.gdb_mi import parse_gdb_mi
from hda.debugger.gdb_session import capture_gdb_fault_state as gdb_capture
from hda.debugger.gdb_session import diagnose_gdb_text
from hda.debugger.memory import classify_address
from hda.debugger.stack import decode_exc_return, decode_stack_frame
from hda.errors import HdaError
from hda.hexutil import fmt_u32, parse_hex_bytes, parse_optional_u32, parse_u32
from hda.log import configure_logging, get_logger
from hda.simulation.qemu import generate_qemu_invocation as qemu_plan
from hda.simulation.qemu import run_qemu_headless as qemu_run
from hda.simulation.renode import VirtualSiliconRunner, run_renode_script

log = get_logger(__name__)

try:
    from fastmcp import FastMCP
except ImportError as exc:  # pragma: no cover - packaging puts fastmcp on the path
    raise ImportError("fastmcp is required to run the HDA server") from exc

mcp = FastMCP("Hardware-Debug-Anything")


def _annotations(title: str, *, opens_world: bool = False) -> ToolAnnotations:
    """Four MCP hints. Tools that launch GDB, Renode, or QEMU are open-world."""
    return ToolAnnotations(
        title=title,
        read_only_hint=not opens_world,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=opens_world,
    )


def _guard(action: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        return action()
    except HdaError as exc:
        log.warning("%s: %s", exc.code, exc.message)
        return exc.to_dict()
    except (ValueError, UnicodeDecodeError) as exc:
        log.warning("bad input: %s", exc)
        return HdaError("INVALID_INPUT", str(exc)).to_dict()


@mcp.tool(
    title="Decode ARM HardFault",
    annotations=_annotations("Decode ARM HardFault"),
)
def decode_arm_hardfault(
    cfsr_hex: str,
    hfsr_hex: str | None = None,
    bfar_hex: str | None = None,
    pc_hex: str | None = None,
    mmfar_hex: str | None = None,
    sfsr_hex: str | None = None,
    sfar_hex: str | None = None,
    core: str = "auto",
    family: str | None = None,
    exc_return_hex: str | None = None,
    stacked_frame_hex: str | None = None,
    elf_path: str | None = None,
) -> dict[str, Any]:
    """Decode Cortex-M CFSR/HFSR/SFSR and classify BFAR or MMFAR.

    ``core`` is one of auto, M0, M0+, M3, M4, M7, M23, M33, M55. M0, M0+, and
    M23 have no CFSR; the result says so instead of inventing a fault. The
    address region (null, flash, SRAM, peripheral, external, PPB/system) selects
    the advice. ``stacked_frame_hex`` is the little-endian exception frame.
    ``elf_path`` is optional and is used only for symbol names.
    """

    def run() -> dict[str, Any]:
        frame = (
            parse_hex_bytes(stacked_frame_hex, "stacked_frame_hex") if stacked_frame_hex else None
        )
        diagnosis = ArmFaultDecoder.decode_cfsr(
            cfsr_val=parse_u32(cfsr_hex, "cfsr_hex"),
            hfsr_val=parse_optional_u32(hfsr_hex, "hfsr_hex"),
            bfar_val=parse_optional_u32(bfar_hex, "bfar_hex"),
            mmfar_val=parse_optional_u32(mmfar_hex, "mmfar_hex"),
            pc_val=parse_optional_u32(pc_hex, "pc_hex"),
            sfsr_val=parse_optional_u32(sfsr_hex, "sfsr_hex"),
            sfar_val=parse_optional_u32(sfar_hex, "sfar_hex"),
            core=core,
            family=family,
            exc_return=parse_optional_u32(exc_return_hex, "exc_return_hex"),
            stacked_frame=frame,
            elf_path=elf_path,
        )
        return diagnosis.to_dict()

    return _guard(run)


@mcp.tool(
    title="Decode ESP32 Panic Log",
    annotations=_annotations("Decode ESP32 Panic Log"),
)
def decode_esp32_panic_log(serial_log: str, elf_path: str | None = None) -> dict[str, Any]:
    """Parse an ESP-IDF log.

    A Guru Meditation line or ``abort()`` is a panic. A ROM line such as
    ``rst:0x1 (POWERON_RESET)`` is not, and the result is ``NO_PANIC``.
    RISC-V reasons (``Load access fault`` and the rest) are decoded separately
    from Xtensa reasons. ``elf_path`` optionally resolves backtrace PCs.
    """
    return _guard(lambda: decode_esp32_panic(serial_log, elf_path=elf_path))


@mcp.tool(
    title="Diagnose I2C Bus Failure",
    annotations=_annotations("Diagnose I2C Bus Failure"),
)
def diagnose_i2c_bus_failure(
    address_hex: str,
    acknowledged: bool,
    clock_khz: float = 100.0,
    bus_voltage: float = 3.3,
    bus_capacitance_pf: float | None = None,
    bus_log: str | None = None,
) -> dict[str, Any]:
    """Check an I2C address and compute a UM10204 pull-up.

    ``0xD0`` is treated as an 8-bit write address for 7-bit ``0x68``. Device
    names are candidates, not an identification. Pull-up uses ``bus_voltage``
    and bus capacitance (default 200 pF, and the result says when that default
    was assumed). ``bus_log`` accepts ``START`` / ``ADDR 0x68 W ACK`` / ``STOP``
    text. Hs-mode (above 1 MHz) does not get a fake resistor value.
    """
    return _guard(
        lambda: analyze_i2c_bus_log(
            address_hex=address_hex,
            acknowledged=acknowledged,
            bus_voltage=bus_voltage,
            clock_khz=clock_khz,
            bus_capacitance_pf=bus_capacitance_pf,
            bus_log=bus_log,
        )
    )


@mcp.tool(
    title="Estimate UART Baud Rate",
    annotations=_annotations("Estimate UART Baud Rate"),
)
def estimate_uart_baud_rate(pulse_widths_us: list[float]) -> dict[str, Any]:
    """Estimate a standard UART baud from pulse widths in microseconds.

    Glitches are rejected. A result is ``SUCCESS`` only when one standard baud
    fits within 2.5% and the trace is not also a perfect double-baud harmonic.
    Larger error is ``FAIL``. An ambiguous 2-bit-only trace is ``AMBIGUOUS``.
    """
    return _guard(lambda: estimate_uart_baud(pulse_widths_us))


@mcp.tool(
    title="Verify ARM Vector Table",
    annotations=_annotations("Verify ARM Vector Table"),
)
def verify_arm_vector_table(vector_hex_bytes: str, family: str | None = None) -> dict[str, Any]:
    """Check the first 16 bytes of a Cortex-M image.

    ``family`` may be stm32f1, stm32f4, stm32h7, rp2040, nrf52840, samd21, and
    the other ids listed by the tool description in the memory map. Omit it to
    detect the family from the stack and reset addresses. ``PASS`` requires a
    Thumb reset vector, an 8-byte-aligned stack inside that family's RAM, and a
    reset address inside that family's flash. An illegal stack does not pass.
    """

    def run() -> dict[str, Any]:
        raw = parse_hex_bytes(vector_hex_bytes, "vector_hex_bytes")
        return VirtualSiliconRunner.inspect_arm_vector_table(raw, family=family)

    return _guard(run)


@mcp.tool(title="Decode Exception Frame", annotations=_annotations("Decode Exception Frame"))
def decode_exception_frame(
    frame_hex: str,
    exc_return_hex: str | None = None,
    core: str = "auto",
    fpccr_hex: str | None = None,
) -> dict[str, Any]:
    """Decode a Cortex-M exception frame and EXC_RETURN.

    The frame is little-endian memory at the stacking SP: R0, R1, R2, R3, R12,
    LR, PC, xPSR, and S0-S15/FPSCR when EXC_RETURN says the extended frame was
    written. An illegal EXC_RETURN is reported as invalid.
    """

    def run() -> dict[str, Any]:
        frame = parse_hex_bytes(frame_hex, "frame_hex")
        return decode_stack_frame(
            frame,
            exc_return=parse_optional_u32(exc_return_hex, "exc_return_hex"),
            core=core,
            fpccr=parse_optional_u32(fpccr_hex, "fpccr_hex"),
        )

    return _guard(run)


@mcp.tool(
    title="Classify Cortex-M Address",
    annotations=_annotations("Classify Cortex-M Address"),
)
def classify_cortexm_address(address_hex: str, family: str | None = None) -> dict[str, Any]:
    """Classify one Cortex-M address into null, flash, SRAM, peripheral, external, or PPB/system."""

    def run() -> dict[str, Any]:
        classified = classify_address(parse_u32(address_hex, "address_hex"), family=family)
        payload = classified.to_dict()
        payload["status"] = "OK"
        return payload

    return _guard(run)


@mcp.tool(title="Parse GDB Output", annotations=_annotations("Parse GDB Output"))
def parse_gdb_output(
    gdb_output: str, core: str = "auto", family: str | None = None
) -> dict[str, Any]:
    """Parse a GDB/MI transcript or a console register dump and decode any fault registers it actually contains.

    Does not connect to a target. Conflicting values are ``CONFLICT``. A log
    with no CFSR and no stack frame is ``INCOMPLETE``, not a guessed fault.
    """

    def run() -> dict[str, Any]:
        parsed = None
        stripped = gdb_output.lstrip()
        if (
            stripped.startswith(("^", "~", "*", "=", "&", "(gdb)"))
            or "\n^" in gdb_output
            or "\n~" in gdb_output
        ):
            try:
                parsed = parse_gdb_mi(gdb_output)
            except HdaError:
                parsed = None
        diagnosis = diagnose_gdb_text(gdb_output, core=core, family=family)
        if parsed is not None:
            diagnosis["mi_records"] = len(parsed["records"])
        return diagnosis

    return _guard(run)


@mcp.tool(
    title="Capture GDB Fault State",
    annotations=_annotations("Capture GDB Fault State", opens_world=True),
)
def capture_gdb_fault_state(
    remote: str,
    core: str = "M4",
    family: str | None = None,
    elf_path: str | None = None,
    gdb_path: str | None = None,
    timeout_sec: float = 8.0,
) -> dict[str, Any]:
    """Read fault registers through GDB from ``host:port``.

    Looks for ``arm-none-eabi-gdb``, then ``gdb-multiarch``, then ``gdb``.
    If none is installed the result is ``UNAVAILABLE``. The session is a
    read of the SCB fault registers and ``$sp``; it does not reset the target.
    Cortex-M0/M0+ do not have CFSR, so those registers are not read.
    """
    return _guard(
        lambda: gdb_capture(
            remote,
            core=core,
            family=family,
            elf_path=elf_path,
            gdb_path=gdb_path,
            timeout_sec=timeout_sec,
        )
    )


@mcp.tool(title="Decode SVD Address", annotations=_annotations("Decode SVD Address"))
def decode_svd_address(
    svd_xml: str, address_hex: str, value_hex: str | None = None
) -> dict[str, Any]:
    """Name the CMSIS-SVD peripheral and register at an address, and decode bitfields when ``value_hex`` is set.

    ``svd_xml`` is either the XML document or a path to one. A path that does
    not exist is an error, not a parse of the path string.
    """
    return _guard(lambda: decode_address_hex(svd_xml, address_hex, value_hex))


@mcp.tool(title="Diagnose SPI Bus", annotations=_annotations("Diagnose SPI Bus"))
def diagnose_spi_bus(
    mode: int,
    clock_hz: float,
    expected_mode: int | None = None,
    device_max_hz: float | None = None,
    observed_cpol: int | None = None,
    observed_cpha: int | None = None,
    cs_active_high: bool = False,
    miso_hex: str | None = None,
) -> dict[str, Any]:
    """Check an SPI mode (CPOL/CPHA), clock limit, and stuck-MISO pattern.

    Mode 0..3 follow the Motorola CPOL/CPHA map. A mode or clock-limit mismatch
    is ``FAIL``. Stuck MISO alone is ``SUSPECT``.
    """
    return _guard(
        lambda: diagnose_spi(
            mode,
            clock_hz,
            expected_mode=expected_mode,
            device_max_hz=device_max_hz,
            observed_cpol=observed_cpol,
            observed_cpha=observed_cpha,
            cs_active_high=cs_active_high,
            miso_hex=miso_hex,
        )
    )


@mcp.tool(
    title="Generate Renode Script",
    annotations=_annotations("Generate Renode Script"),
)
def generate_renode_script(
    elf_path: str,
    board: str = "stm32f103",
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Write a Renode ``.resc`` script that loads a real upstream ``.repl``.

    Known boards include stm32f103 (``platforms/cpus/stm32f103.repl``) and
    stm32f4 (``platforms/boards/stm32f4_discovery.repl``). Unknown boards,
    including ESP32, are an error: Renode upstream has no ESP32 platform and
    this tool does not invent a path.
    """
    return _guard(
        lambda: VirtualSiliconRunner.generate_renode_script_report(
            elf_path,
            board=board,
            timeout_sec=timeout_sec,
        )
    )


@mcp.tool(
    title="Run Renode Headless",
    annotations=_annotations("Run Renode Headless", opens_world=True),
)
def run_renode_headless(
    script: str, timeout_sec: float = 15.0, renode_bin: str | None = None
) -> dict[str, Any]:
    """Run a Renode script when ``renode`` is installed.

    A missing binary is ``UNAVAILABLE`` and includes the script unchanged.
    Process exit is ``EXITED`` or ``FAILED``, not a claim that firmware passed.
    """
    return _guard(lambda: run_renode_script(script, timeout_sec=timeout_sec, renode_bin=renode_bin))


@mcp.tool(
    title="Generate QEMU Invocation",
    annotations=_annotations("Generate QEMU Invocation"),
)
def generate_qemu_invocation(elf_path: str, machine: str) -> dict[str, Any]:
    """Build a ``qemu-system-arm`` command for a machine mainline QEMU models.

    Examples: ``netduinoplus2``, ``stm32vldiscovery``, ``mps2-an386``,
    ``microbit``. Unknown machines are an error. This does not launch QEMU.
    """
    return _guard(lambda: qemu_plan(elf_path, machine))


@mcp.tool(
    title="Run QEMU Headless",
    annotations=_annotations("Run QEMU Headless", opens_world=True),
)
def run_qemu_headless(
    elf_path: str,
    machine: str,
    timeout_sec: float = 5.0,
    qemu_bin: str | None = None,
) -> dict[str, Any]:
    """Run ``generate_qemu_invocation`` when ``qemu-system-arm`` is installed.

    Missing QEMU is ``UNAVAILABLE``. A timeout is ``TIMEOUT`` (``-nographic``
    often waits). Exit status is not a firmware pass/fail.
    """
    return _guard(
        lambda: qemu_run(
            elf_path,
            machine,
            timeout_sec=timeout_sec,
            qemu_bin=qemu_bin,
        )
    )


@mcp.tool(title="Resolve ELF Symbols", annotations=_annotations("Resolve ELF Symbols"))
def resolve_elf_symbols(elf_path: str, addresses_hex: list[str]) -> dict[str, Any]:
    """Resolve addresses against an ELF symbol table, and addr2line if one is installed.

    A missing file or a non-ELF image is ``ERROR``. A missing addr2line leaves
    symbol-table names in place and sets ``addr2line`` to null.
    """

    def run() -> dict[str, Any]:
        addresses = [parse_u32(item, "addresses_hex") for item in addresses_hex]
        return resolve_addresses(elf_path, addresses)

    return _guard(run)


@mcp.tool(title="Decode EXC_RETURN", annotations=_annotations("Decode EXC_RETURN"))
def decode_exc_return_value(exc_return_hex: str, core: str = "auto") -> dict[str, Any]:
    """Decode one EXC_RETURN value (frame shape, thread/handler, MSP/PSP)."""

    def run() -> dict[str, Any]:
        decoded = decode_exc_return(parse_u32(exc_return_hex, "exc_return_hex"), core=core)
        decoded["status"] = "OK" if decoded["valid"] else "INVALID_EXC_RETURN"
        decoded["value"] = fmt_u32(parse_u32(exc_return_hex, "exc_return_hex"))
        return decoded

    return _guard(run)


def main() -> None:
    """Run the MCP server on stdio."""
    configure_logging()
    mcp.run()  # pragma: no cover


if __name__ == "__main__":
    main()
