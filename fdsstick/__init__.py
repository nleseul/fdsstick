"""Cross-platform FDSStick tool.

A clean-room reimplementation of the Windows-only ``FDSStick_20160926.exe`` USB
protocol, derived by reverse-engineering the original binary. See PROTOCOL.md for
the wire-protocol notes.
"""

from .device import DeviceInfo, FdsStick
from .transport import FdsStickError, FdsStickNotFound, Transport

__version__ = "0.1.0"
__all__ = [
    "FdsStick",
    "DeviceInfo",
    "Transport",
    "FdsStickError",
    "FdsStickNotFound",
]
