"""Hardware Debug Anything.

Decodes Cortex-M fault registers, ESP-IDF panic logs, and I2C/SPI/UART
measurements, and writes Renode and QEMU scripts. External programs (GDB,
addr2line, Renode, QEMU) are used only when they are installed.
"""

__version__ = "0.2.0"
__author__ = "Hossein Nosrati"
