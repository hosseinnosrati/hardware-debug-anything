"""QEMU machine command lines for boards mainline QEMU actually models.

Generating a command does not boot a board. Running it requires
``qemu-system-arm`` on PATH; otherwise the result is ``UNAVAILABLE``. A process
exit code is reported as ``EXITED`` or ``FAILED``, never as a firmware pass.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from typing import Any

from hda.errors import HdaError
from hda.log import get_logger

log = get_logger(__name__)

# Machine names from QEMU's ARM system emulator (hw/arm).
MACHINES: dict[str, dict[str, str]] = {
    "netduino2": {"machine": "netduino2", "cpu": "cortex-m3", "note": "STM32F205"},
    "netduinoplus2": {"machine": "netduinoplus2", "cpu": "cortex-m4", "note": "STM32F405"},
    "stm32vldiscovery": {"machine": "stm32vldiscovery", "cpu": "cortex-m3", "note": "STM32F100"},
    "olimex-stm32-h405": {"machine": "olimex-stm32-h405", "cpu": "cortex-m4", "note": "STM32F405"},
    "mps2-an385": {"machine": "mps2-an385", "cpu": "cortex-m3", "note": "ARM MPS2 AN385"},
    "mps2-an386": {"machine": "mps2-an386", "cpu": "cortex-m4", "note": "ARM MPS2 AN386"},
    "mps2-an500": {"machine": "mps2-an500", "cpu": "cortex-m7", "note": "ARM MPS2 AN500"},
    "mps2-an505": {"machine": "mps2-an505", "cpu": "cortex-m33", "note": "ARM MPS2 AN505"},
    "mps2-an521": {"machine": "mps2-an521", "cpu": "cortex-m33", "note": "ARM MPS2 AN521"},
    "microbit": {"machine": "microbit", "cpu": "cortex-m0", "note": "BBC micro:bit, nRF51822"},
}


def known_machines() -> list[str]:
    return sorted(MACHINES)


def generate_qemu_invocation(elf_path: str, machine: str) -> dict[str, Any]:
    """Build a ``qemu-system-arm`` command. Does not run it."""
    key = machine.strip().lower()
    if key not in MACHINES:
        raise HdaError(
            "UNKNOWN_MACHINE",
            (
                f"QEMU machine {machine!r} is not in the list HDA knows. "
                "Mainline QEMU has no ESP32 machine. "
                f"Known machines: {', '.join(known_machines())}."
            ),
            field="machine",
            details={"known_machines": known_machines()},
        )
    if not isinstance(elf_path, str) or not elf_path.strip():
        raise HdaError("INVALID_PATH", "elf_path is empty.", field="elf_path")
    spec = MACHINES[key]
    argv = [
        "qemu-system-arm",
        "-machine",
        spec["machine"],
        "-kernel",
        os.path.abspath(elf_path),
        "-nographic",
        "-serial",
        "mon:stdio",
    ]
    return {
        "status": "OK",
        "argv": argv,
        "command": shlex.join(argv),
        "machine": spec["machine"],
        "cpu": spec["cpu"],
        "note": (
            f"{spec['note']}. This is QEMU's functional model, not cycle-accurate silicon. "
            "Confirm the machine name with `qemu-system-arm -machine help` on the installed version."
        ),
        "elf_exists": os.path.isfile(elf_path),
    }


def run_qemu_headless(
    elf_path: str,
    machine: str,
    *,
    timeout_sec: float = 5.0,
    qemu_bin: str | None = None,
    runner: Any = None,
) -> dict[str, Any]:
    """Run the generated command if qemu-system-arm exists."""
    plan = generate_qemu_invocation(elf_path, machine)
    exe = qemu_bin or shutil.which("qemu-system-arm")
    if qemu_bin and not (os.path.isfile(qemu_bin) or shutil.which(qemu_bin)):
        exe = None
    if not exe:
        log.warning("qemu-system-arm not installed")
        return {
            "status": "UNAVAILABLE",
            "tool": "qemu-system-arm",
            "message": "qemu-system-arm is not on PATH. The command was not run.",
            "command": plan["command"],
            "argv": plan["argv"],
            "machine": plan["machine"],
        }
    argv = [exe, *plan["argv"][1:]]
    run = runner or subprocess.run
    try:
        completed = run(argv, check=False, capture_output=True, text=True, timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        return {
            "status": "TIMEOUT",
            "message": f"qemu-system-arm did not exit within {timeout_sec} seconds. A timeout is not a firmware failure by itself; -nographic often waits forever.",
            "argv": argv,
        }
    except OSError as exc:
        return {
            "status": "ERROR",
            "error": {"code": "QEMU_FAILED", "message": str(exc)},
            "argv": argv,
        }
    code = getattr(completed, "returncode", 1)
    return {
        "status": "EXITED" if code == 0 else "FAILED",
        "returncode": code,
        "stdout": getattr(completed, "stdout", "") or "",
        "stderr": getattr(completed, "stderr", "") or "",
        "argv": argv,
        "note": "Process exit is not a statement that the firmware is correct.",
    }
