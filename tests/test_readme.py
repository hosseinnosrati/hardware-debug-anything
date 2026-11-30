"""The README example is produced by the tools, and the hygiene claims stay true."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from hda.server import decode_arm_hardfault, decode_esp32_panic_log

_ROOT = Path(__file__).resolve().parents[1]
_README = (_ROOT / "README.md").read_text(encoding="utf-8")
_M8VEN = (
    "[![M8ven Score](https://m8ven.ai/badge/mcp/hosseinnosrati-hardware-debug-anything-asd3hg"
    "?v=1758286c5fbd1b07e0925e242071c317)]"
    "(https://m8ven.ai/mcp/hosseinnosrati-hardware-debug-anything-asd3hg?s=readme)"
)


def _block(name: str) -> dict:
    start = _README.index(f"<!-- hda-example:{name} -->")
    end = _README.index(f"<!-- /hda-example:{name} -->")
    body = _README[start:end]
    raw = body.split("```json", 1)[1].split("```", 1)[0]
    loaded = json.loads(raw)
    assert isinstance(loaded, dict)
    return loaded


class TestReadme(unittest.TestCase):
    def test_hygiene(self) -> None:
        self.assertIn(_M8VEN, _README)
        self.assertNotIn("Tests-8", _README)
        self.assertNotIn("Ran 8 tests", _README)
        self.assertIn("](#architecture)", _README)
        self.assertIn("## Architecture", _README)
        self.assertIn("git+https://github.com/hosseinnosrati/hardware-debug-anything.git", _README)
        self.assertIn("hardware-debug-anything", _README)
        self.assertIn("mcp.json", _README)
        self.assertIn("claude_desktop_config.json", _README)
        license_text = (_ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION", license_text)
        self.assertIn("APPENDIX: How to apply the Apache License", license_text)
        self.assertIn("Copyright 2026 Hossein Nosrati", license_text)

    def test_sram_example_matches_the_tool(self) -> None:
        documented = _block("sram-busfault")
        live = decode_arm_hardfault(
            "0x00008200",
            hfsr_hex="0x40000000",
            bfar_hex="0x20001004",
            pc_hex="0x08001234",
        )
        for key, value in documented.items():
            if key in {"fault_region", "pc_region"}:
                assert isinstance(value, dict)
                for subkey, subvalue in value.items():
                    self.assertEqual(live[key][subkey], subvalue)
            else:
                self.assertEqual(live[key], value)
        self.assertEqual(live["fault_region"]["region"], "sram")
        self.assertNotRegex(live["suggested_fix"], r"enable.*clock")

    def test_reset_example_matches_the_tool(self) -> None:
        documented = _block("esp-reset")
        live = decode_esp32_panic_log("rst:0x1 (POWERON_RESET),boot:0x13 (SPI_FAST_FLASH_BOOT)\n")
        for key, value in documented.items():
            self.assertEqual(live[key], value)
        self.assertFalse(live["panic_found"])


if __name__ == "__main__":
    unittest.main()
