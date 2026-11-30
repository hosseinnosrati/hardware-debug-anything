"""Facade kept so ``from hda.analyzer.protocol import ProtocolAnalyzer`` still works."""

from __future__ import annotations

from typing import Any

from hda.analyzer.esp32 import decode_esp32_panic
from hda.analyzer.i2c import analyze_i2c_bus_log
from hda.analyzer.spi import diagnose_spi
from hda.analyzer.uart import estimate_uart_baud


class ProtocolAnalyzer:
    """Parses panic logs and bus measurements.

    The methods delegate to the modules that implement them. Call those modules
    directly if you do not need this class.
    """

    decode_esp32_panic = staticmethod(decode_esp32_panic)
    analyze_i2c_bus_log = staticmethod(analyze_i2c_bus_log)
    estimate_uart_baud = staticmethod(estimate_uart_baud)
    diagnose_spi = staticmethod(diagnose_spi)

    @staticmethod
    def decode_svd_address(
        svd_xml: str, address_hex: str, value_hex: str | None = None
    ) -> dict[str, Any]:
        from hda.analyzer.svd import decode_address_hex

        return decode_address_hex(svd_xml, address_hex, value_hex)
