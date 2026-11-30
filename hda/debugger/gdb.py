"""GDB/MI front door.

``ArmFaultDecoder`` lives in :mod:`hda.debugger.fault` and is re-exported here
so ``from hda.debugger.gdb import ArmFaultDecoder`` keeps working. The MI
parser and the optional GDB driver are the parts that actually talk to GDB.
"""

from __future__ import annotations

from hda.debugger.fault import ArmFaultDecoder, FaultDiagnosis
from hda.debugger.gdb_mi import parse_gdb_mi
from hda.debugger.gdb_session import (
    build_gdb_argv,
    capture_gdb_fault_state,
    diagnose_gdb_text,
    find_gdb,
)

__all__ = [
    "ArmFaultDecoder",
    "FaultDiagnosis",
    "build_gdb_argv",
    "capture_gdb_fault_state",
    "diagnose_gdb_text",
    "find_gdb",
    "parse_gdb_mi",
]
