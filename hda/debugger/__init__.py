"""Cortex-M fault decoding, address classification, and optional GDB/MI."""

from hda.debugger.fault import ArmFaultDecoder, FaultDiagnosis

__all__ = ["ArmFaultDecoder", "FaultDiagnosis"]
