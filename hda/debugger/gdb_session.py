"""Drive GDB in MI mode, and interpret a pasted GDB session.

``arm-none-eabi-gdb`` (or ``gdb-multiarch`` / ``gdb``) is optional. When it is
not installed, capture returns ``status: UNAVAILABLE`` and does not invent
register values. A pasted log is decoded only from registers the log actually
contains.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any

from hda.debugger.cores import core_profile, normalize_core
from hda.debugger.fault import ArmFaultDecoder
from hda.debugger.gdb_mi import parse_gdb_mi
from hda.debugger.stack import decode_stack_frame
from hda.errors import HdaError
from hda.hexutil import fmt_u32
from hda.log import get_logger

log = get_logger(__name__)

_GDB_CANDIDATES = ("arm-none-eabi-gdb", "gdb-multiarch", "gdb")
_REMOTE_RE = re.compile(
    r"^(?:(?:[A-Za-z0-9._-]+)|(?:\d{1,3}(?:\.\d{1,3}){3})|(?:[A-Za-z0-9:._-]*:[0-9A-Fa-f:]+)):\d{1,5}$"
)
_MEM_RE = re.compile(r"(?i)\b(0x[0-9a-f]+)\s*(?:<[^>\n]*>)?\s*:\s*(0x[0-9a-f]+(?:\s+0x[0-9a-f]+)*)")
_NAMED_RE = re.compile(
    r"(?i)\b(cfsr|hfsr|dfsr|bfar|mmfar|afsr|sfsr|sfar|pc|lr|sp|xpsr)\b\s*[:=]\s*(0x[0-9a-f]+)"
)
_SCB = {
    0xE000ED28: "cfsr",
    0xE000ED2C: "hfsr",
    0xE000ED30: "dfsr",
    0xE000ED34: "bfar",
    0xE000ED38: "afsr",
    0xE000EDE4: "sfsr",
    0xE000EDE8: "sfar",
}


def find_gdb(explicit: str | None = None) -> str | None:
    if explicit:
        if os.path.isfile(explicit) and os.access(explicit, os.X_OK):
            return explicit
        found = shutil.which(explicit)
        return found
    for name in _GDB_CANDIDATES:
        found = shutil.which(name)
        if found:
            return found
    return None


def validate_remote(remote: str) -> str:
    if not isinstance(remote, str) or _REMOTE_RE.fullmatch(remote.strip()) is None:
        raise HdaError(
            "INVALID_REMOTE",
            "GDB remote must look like host:port (for example localhost:3333).",
            field="remote",
        )
    return remote.strip()


def build_gdb_argv(
    gdb: str,
    remote: str,
    *,
    core: str = "auto",
    elf_path: str | None = None,
) -> list[str]:
    """Argv for a one-shot ``--batch`` MI session. Does not run GDB."""
    core_id = normalize_core(core)
    profile = core_profile(core_id)
    remote = validate_remote(remote)
    argv = [gdb, "--interpreter=mi2", "-nx", "-q", "--batch"]
    if elf_path:
        argv.extend(["-ex", f"file {_gdb_quote(elf_path)}"])
    argv.extend(["-ex", f"target remote {remote}"])
    read_cfsr = profile is None or profile.has_cfsr
    if read_cfsr:
        argv.extend(
            [
                "-ex",
                "x/wx 0xE000ED28",
                "-ex",
                "x/wx 0xE000ED2C",
                "-ex",
                "x/wx 0xE000ED34",
            ]
        )
    if profile is not None and profile.has_sfsr:
        argv.extend(["-ex", "x/wx 0xE000EDE4", "-ex", "x/wx 0xE000EDE8"])
    argv.extend(
        ["-ex", "print/x $pc", "-ex", "print/x $lr", "-ex", "print/x $sp", "-ex", "x/8wx $sp"]
    )
    return argv


def _gdb_quote(path: str) -> str:
    if re.search(r"[\s\"$`]", path):
        raise HdaError(
            "INVALID_PATH", "ELF path contains characters GDB would misparse", field="elf_path"
        )
    return path


def _le_u32(contents: str) -> int:
    raw = bytes.fromhex(contents)
    if len(raw) < 4:
        raise HdaError("INVALID_GDB_MI", "GDB memory contents are shorter than 4 bytes")
    return int.from_bytes(raw[:4], "little")


def _collect_named(text: str, found: dict[str, list[int]]) -> None:
    for match in _NAMED_RE.finditer(text):
        found.setdefault(match.group(1).lower(), []).append(int(match.group(2), 16))
    for match in _MEM_RE.finditer(text):
        address = int(match.group(1), 16)
        words = [int(part, 16) for part in match.group(2).split()]
        name = _SCB.get(address)
        if name is not None and words:
            found.setdefault(name, []).append(words[0])
        elif len(words) >= 2:
            # x/8wx prints 4 or 8 words per line. Keep non-SCB runs and let the
            # caller take the first 8 as the exception frame.
            bucket = found.setdefault("_frame_words", [])
            bucket.extend(words)


def _absorb_mi_memory(record: dict[str, Any], found: dict[str, list[int]]) -> None:
    memory = record.get("results", {}).get("memory")
    if not isinstance(memory, list):
        return
    for entry in memory:
        if not isinstance(entry, dict):
            continue
        begin = entry.get("begin")
        contents = entry.get("contents")
        if not isinstance(begin, str) or not isinstance(contents, str):
            continue
        try:
            address = int(begin, 16)
            value = _le_u32(contents)
        except (ValueError, HdaError):
            continue
        name = _SCB.get(address)
        if name:
            found.setdefault(name, []).append(value)


def extract_registers(text: str) -> dict[str, Any]:
    """Pull fault registers out of an MI transcript or a console log.

    Conflicting values for the same register produce ``status: CONFLICT`` and
    no diagnosis. Missing registers produce ``status: INCOMPLETE``.
    """
    found: dict[str, list[int]] = {}
    mi_error: str | None = None
    parsed_mi = False
    if "^" in text or text.lstrip().startswith(("~", "*", "=", "&")):
        try:
            parsed = parse_gdb_mi(text)
        except HdaError:
            parsed = None
        if parsed is not None:
            parsed_mi = True
            for record in parsed["records"]:
                if record["kind"] in {"console", "target", "log"}:
                    _collect_named(record.get("text", ""), found)
                elif record["kind"] == "result":
                    _absorb_mi_memory(record, found)
                    if record.get("class") == "error":
                        msg = record.get("results", {}).get("msg")
                        if isinstance(msg, str):
                            mi_error = msg
    _collect_named(text, found)

    conflicts = {
        name: values
        for name, values in found.items()
        if name != "_frame_words" and len(set(values)) > 1
    }
    if conflicts:
        return {
            "status": "CONFLICT",
            "message": "The GDB log reports more than one value for the same register. No fault was decoded.",
            "conflicts": {
                name: [fmt_u32(value) for value in values] for name, values in conflicts.items()
            },
        }
    registers = {
        name: values[0] for name, values in found.items() if name != "_frame_words" and values
    }
    frame_words = found.get("_frame_words")
    if "cfsr" not in registers and not frame_words:
        payload: dict[str, Any] = {
            "status": "INCOMPLETE",
            "message": "The log does not contain CFSR (0xE000ED28) or an 8-word stack frame.",
            "registers": {name: fmt_u32(value) for name, value in registers.items()},
        }
        if mi_error and not registers:
            payload["status"] = "ERROR"
            payload["error"] = {"code": "GDB_ERROR", "message": mi_error}
        return payload
    return {
        "status": "OK",
        "registers": registers,
        "frame_words": frame_words,
        "mi_parsed": parsed_mi,
        "gdb_error": mi_error,
    }


def diagnose_gdb_text(
    text: str, *, core: str = "auto", family: str | None = None
) -> dict[str, Any]:
    """Decode a pasted GDB session. Never invents a register the log does not contain."""
    extracted = extract_registers(text)
    if extracted["status"] != "OK":
        return extracted
    regs: dict[str, int] = extracted["registers"]
    frame = None
    words = extracted.get("frame_words")
    if isinstance(words, list) and len(words) >= 8:
        raw = b"".join(int(word).to_bytes(4, "little") for word in words[:8])
        exc = regs.get("lr")
        frame = decode_stack_frame(
            raw, exc_return=exc if exc and exc >= 0xFF000000 else None, core=core
        )
    if "cfsr" not in regs:
        return {
            "status": "DIAGNOSED" if frame else "INCOMPLETE",
            "source": "gdb",
            "registers": {name: fmt_u32(value) for name, value in regs.items()},
            "stack_frame": frame,
            "diagnosis": None,
            "message": "No CFSR in the log. The stack frame is decoded; fault-status bits are not guessed.",
        }
    # BFAR and MMFAR share 0xE000ED34. Pass the value only for the valid bit
    # that is actually set, so a BusFault is not also described as an MMFAR hit.
    shared = regs.get("bfar", regs.get("mmfar"))
    cfsr = regs["cfsr"]
    diagnosis = ArmFaultDecoder.decode_cfsr(
        cfsr_val=cfsr,
        hfsr_val=regs.get("hfsr"),
        bfar_val=shared if cfsr & ArmFaultDecoder.BFSR_BFARVALID else None,
        mmfar_val=shared if cfsr & ArmFaultDecoder.MMFSR_MMARVALID else None,
        pc_val=regs.get("pc"),
        sfsr_val=regs.get("sfsr"),
        sfar_val=regs.get("sfar"),
        core=core,
        family=family,
        exc_return=regs.get("lr") if regs.get("lr", 0) >= 0xFF000000 else None,
        stacked_frame=b"".join(int(word).to_bytes(4, "little") for word in words[:8])
        if isinstance(words, list) and len(words) >= 8
        else None,
    )
    return {
        "status": diagnosis.status,
        "source": "gdb",
        "registers": {name: fmt_u32(value) for name, value in regs.items()},
        "diagnosis": diagnosis.to_dict(),
        "stack_frame": frame,
    }


def capture_gdb_fault_state(
    remote: str,
    *,
    core: str = "auto",
    family: str | None = None,
    elf_path: str | None = None,
    gdb_path: str | None = None,
    timeout_sec: float = 8.0,
    runner: Any = None,
) -> dict[str, Any]:
    """Run GDB against ``remote`` and decode whatever registers come back.

    ``runner`` is for tests. It is called with ``(argv, timeout)`` and must
    return an object with ``returncode``, ``stdout``, and ``stderr``.
    """
    core_id = normalize_core(core)
    gdb = find_gdb(gdb_path)
    if gdb is None:
        log.warning("gdb not installed; capture degraded")
        return {
            "status": "UNAVAILABLE",
            "tool": "gdb",
            "looked_for": list(_GDB_CANDIDATES) if gdb_path is None else [gdb_path],
            "message": (
                "No GDB executable was found (arm-none-eabi-gdb, gdb-multiarch, or gdb). "
                "Paste a log into parse_gdb_output, or install a toolchain GDB. "
                "No fault registers were invented."
            ),
        }
    argv = build_gdb_argv(gdb, remote, core=core_id, elf_path=elf_path)
    log.info("gdb argv: %s", argv)
    run = runner or subprocess.run
    try:
        completed = run(
            argv,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "TIMEOUT",
            "message": f"GDB did not finish within {timeout_sec} seconds. The target may be wedged or the remote is wrong.",
            "argv": argv,
        }
    except OSError as exc:
        return {
            "status": "ERROR",
            "error": {"code": "GDB_FAILED", "message": str(exc)},
            "argv": argv,
        }
    stdout = getattr(completed, "stdout", "") or ""
    stderr = getattr(completed, "stderr", "") or ""
    combined = stdout + ("\n" + stderr if stderr else "")
    decoded = diagnose_gdb_text(combined, core=core_id, family=family)
    decoded["gdb"] = gdb
    decoded["returncode"] = getattr(completed, "returncode", None)
    decoded["argv"] = argv
    if decoded.get("status") == "INCOMPLETE" and not stdout.strip():
        decoded["status"] = "ERROR"
        decoded["error"] = {
            "code": "GDB_NO_OUTPUT",
            "message": stderr.strip()
            or "GDB produced no output. The remote may have refused the connection.",
        }
    return decoded
