"""USB-HID transport for the FDSStick.

The device communicates over **HID feature reports** (HidD_SetFeature /
HidD_GetFeature in the original; the binary's ``DeviceIoControl(0xB0192, ...)`` is
``IOCTL_HID_GET_FEATURE``). Report IDs *are* the command bytes; each report ID has a
fixed size given in the device's report descriptor. See ../PROTOCOL.md sections 1-3.
"""

from __future__ import annotations

import time

try:
    import hid  # type: ignore
except ImportError:  # pragma: no cover
    hid = None

VID = 0x16D0
PID = 0x0AAA
PRODUCT_STRING = "FDSStick"

# Commands = feature-report IDs (report[0]). Data payload size per report ID comes
# from the HID report descriptor (see REPORT_SIZE).
CMD_READ_MORE = 0x01        # get-feature: read data, more follows   (255 B)
CMD_READ_FINAL = 0x02       # get-feature: read data, final          (255 B)
CMD_SPI_XFER = 0x03         # set-feature: SPI command transfer      (63 B)
CMD_SPI_READ_ADDR = 0x04    # set-feature: SPI read w/ address setup (8 B)
CMD_DISK_READ_START = 0x10  # set-feature: start RAM-adapter read (mode byte 0)
CMD_DISK_READ_CHUNK = 0x11  # get-feature: read raw disk chunk       (255 B)
# Live RAM-adapter disk emulation ("play from PC"):
CMD_EMU_INSERT = 0x20       # set-feature: insert(1)/eject(0) the emulated disk
CMD_EMU_STATE = 0x21        # get-feature: emulation state (bit0=read req, bit1=write/save)
CMD_EMU_FEED = 0x22         # OUTPUT report: feed one 256-byte built-format data chunk
CMD_EMU_DIRTY = 0x23        # get-feature: 32-byte bitmap of written 256-byte pages
EMU_STATE_READ = 0x01
EMU_STATE_WRITE = 0x02

# Payload sizes (excluding the leading report-id byte) from the report descriptor.
REPORT_SIZE = {
    0x01: 255, 0x02: 255, 0x03: 63, 0x04: 8, 0x05: 261, 0x06: 3, 0x07: 63,
    0x08: 512, 0x09: 512, 0x10: 1, 0x11: 255, 0x12: 255, 0x20: 1, 0x21: 1,
    0x22: 256, 0x23: 32, 0xF0: 1, 0xF1: 1,
}

# SPI-NOR opcodes (PROTOCOL.md section 3).
SPI_RDID = 0x9F
SPI_RDSR = 0x05
SPI_WRSR = 0x01
SPI_WREN = 0x06
SPI_READ = 0x03
SPI_PP = 0x02
SPI_SE = 0x20    # 4KB sector erase


class FdsStickError(RuntimeError):
    pass


class FdsStickNotFound(FdsStickError):
    pass


class Transport:
    """Low-level HID feature-report command channel."""

    def __init__(self, device, enum_info: dict | None = None):
        self._dev = device
        self._enum = enum_info or {}

    # -- discovery / lifecycle -------------------------------------------- #
    @classmethod
    def enumerate(cls) -> list[dict]:
        if hid is None:
            raise FdsStickError("The 'hid' (hidapi) package is not installed.")
        return [d for d in hid.enumerate(VID, PID)
                if (d.get("product_string") or "") == PRODUCT_STRING]

    @classmethod
    def open(cls, path: bytes | None = None) -> "Transport":
        if hid is None:
            raise FdsStickError("The 'hid' (hidapi) package is not installed.")
        matches = cls.enumerate()
        if not matches:
            raise FdsStickNotFound("Device not found.")
        chosen = matches[0]
        dev = hid.device()
        dev.open_path(path if path is not None else chosen["path"])
        return cls(dev, chosen)

    def device_info(self) -> dict:
        """USB/HID descriptor strings for diagnostics."""
        def _try(fn):
            try:
                return fn()
            except Exception:
                return None
        return {
            "product": _try(self._dev.get_product_string) or self._enum.get("product_string"),
            "manufacturer": _try(self._dev.get_manufacturer_string)
            or self._enum.get("manufacturer_string"),
            "serial": _try(self._dev.get_serial_number_string)
            or self._enum.get("serial_number"),
            "release_number": self._enum.get("release_number"),
            "path": self._enum.get("path"),
        }

    def close(self) -> None:
        try:
            self._dev.close()
        except Exception:
            pass

    def __enter__(self) -> "Transport":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- raw feature-report I/O ------------------------------------------- #
    def _set_feature(self, report_id: int, payload: bytes = b"") -> None:
        size = REPORT_SIZE.get(report_id, len(payload))
        buf = (bytes([report_id]) + payload).ljust(size + 1, b"\x00")
        n = self._dev.send_feature_report(buf)
        if n < 0:
            raise FdsStickError(f"SetFeature(0x{report_id:02X}) failed: {self._dev.error()}")

    def _get_feature(self, report_id: int) -> bytes:
        size = REPORT_SIZE.get(report_id, 255)
        data = self._dev.get_feature_report(report_id, size + 1)
        if not data:
            raise FdsStickError(f"GetFeature(0x{report_id:02X}) failed: {self._dev.error()}")
        return bytes(data)  # includes report-id at [0]; payload from [1]

    # -- read primitive (FUN_00401630) ------------------------------------ #
    def read(self, length: int, more: bool = False) -> bytes:
        """Fetch ``length`` payload bytes via get-feature. Data starts at [1].

        ``more`` selects report 0x01 (more follows) vs 0x02 (final), matching
        FUN_00401630's ``report[0] = (continue==0) ? 2 : 1``.
        """
        data = self._get_feature(CMD_READ_MORE if more else CMD_READ_FINAL)
        return data[1:1 + length]

    # -- SPI command transfer (FUN_004073b0 / FUN_004075b0) --------------- #
    def spi_read(self, opcode: int, read_len: int, args: bytes = b"") -> bytes:
        """Clock out ``opcode``+``args`` on SPI, then read ``read_len`` bytes (<=0x3F).

        Report 0x03 payload: [nWrite, 0x01, 0x01, opcode, args...].
        """
        if read_len > 0x3F:
            raise FdsStickError("Read too big.")
        n_write = 1 + len(args)
        self._set_feature(CMD_SPI_XFER, bytes([n_write, 0x01, 0x01, opcode]) + args)
        return self.read(read_len, more=False)

    def spi_command(self, opcode: int, args: bytes = b"") -> None:
        """Issue a short SPI command with no read-back (e.g. WREN, SE); one chunk."""
        n_write = 1 + len(args)
        self._set_feature(CMD_SPI_XFER, bytes([n_write, 0x01, 0x00, opcode]) + args)

    def spi_write_stream(self, spi_bytes: bytes) -> None:
        """Clock out a full SPI write transaction (opcode + addr + data), no read-back.

        Port of FUN_004016f0/FUN_00407890: report 0x03 = [len, is_first, more, bytes...]
        in <=0x3C-byte chunks; is_first asserts CS, more keeps it asserted.
        """
        n = len(spi_bytes)
        pos = 0
        while pos < n:
            chunk = spi_bytes[pos:pos + 0x3C]
            first = 1 if pos == 0 else 0
            more = 1 if (n - pos) > 0x3C else 0
            self._set_feature(CMD_SPI_XFER, bytes([len(chunk), first, more]) + chunk)
            pos += 0x3C

    # -- identify --------------------------------------------------------- #
    def read_jedec_id(self) -> bytes:
        return self.spi_read(SPI_RDID, 3)

    def read_status(self) -> int:
        return self.spi_read(SPI_RDSR, 1)[0]

    def wait_ready(self, timeout_s: float = 10.0) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if not (self.read_status() & 0x01):  # WIP clear
                return
        raise FdsStickError("SPI flash busy timeout.")

    # -- bulk SPI read with address (FUN_00406f20) ------------------------ #
    def spi_read_stream(self, addr: int, length: int, four_byte: bool) -> bytes:
        """Read ``length`` sequential flash bytes starting at ``addr``.

        Exact port of FUN_00406f20. Report 0x04 payload:
        ``[cmd_len, readLen, 0x03, opcode, addr(BE)]`` where cmd_len = 1 + nAddr
        (opcode + address) and the standalone 0x03 is a fixed field. Data then
        streams via get-feature report 0x01 (more) / 0x02 (final).
        """
        n_addr = 4 if four_byte else 3
        cmd_len = 1 + n_addr
        addr_bytes = addr.to_bytes(n_addr, "big")
        read_len = min(length, 0xFF)
        self._set_feature(
            CMD_SPI_READ_ADDR,
            bytes([cmd_len, read_len, 0x03, SPI_READ]) + addr_bytes,
        )
        out = bytearray()
        remaining = length
        while remaining > 0:
            chunk = min(remaining, 0xFF)
            more = remaining > 0xFF
            out += self.read(chunk, more=more)
            remaining -= chunk
        return bytes(out)

    # -- live disk emulation / "play from PC" (FUN_00408db0) -------------- #
    def emu_insert(self, inserted: bool = True) -> None:
        """Insert (or eject) the emulated disk (feature report 0x20, FUN_00408840)."""
        self._set_feature(CMD_EMU_INSERT, bytes([1 if inserted else 0]))

    def emu_state(self) -> int:
        """Poll the emulation state byte (feature report 0x21, FUN_00401900).

        Bit 0 = the Famicom is requesting to read; bit 1 = it is writing (save).
        """
        return self._get_feature(CMD_EMU_STATE)[1]

    def emu_feed(self, chunk: bytes) -> bool:
        """Feed one 256-byte built-format data chunk (OUTPUT report 0x22, FUN_004019a0).

        Returns True if the device accepted it. ``hid_write`` blocks/paces to the
        Famicom's real-time read; when it isn't reading, the write is refused.
        """
        buf = bytes([CMD_EMU_FEED]) + bytes(chunk[:0x100]).ljust(0x100, b"\x00")
        return self._dev.write(buf) == len(buf)

    def emu_dirty_map(self) -> bytes:
        """Get the 32-byte bitmap of pages the Famicom wrote (feature report 0x23)."""
        return self._get_feature(CMD_EMU_DIRTY)[1:1 + 32]

    def emu_read_buffer(self, addr: int, length: int) -> bytes:
        """Read the device's emulation disk buffer (same report 0x04 as flash read)."""
        return self.spi_read_stream(addr, length, four_byte=True)

    # -- disk read stream (FUN_00402fd0 / FUN_00401ca0) ------------------- #
    def disk_read(self, max_bytes: int = 0x23F02) -> bytes:
        """Read a raw disk from the RAM adapter. (Requires a disk in the adapter.)"""
        self._set_feature(CMD_DISK_READ_START)
        out = bytearray()
        while len(out) < max_bytes:
            data = self._get_feature(CMD_DISK_READ_CHUNK)
            payload = data[2:]  # report[1]=sequence byte
            n = len(payload.rstrip(b"\x00")) if payload else 0
            out += payload[:0xFE]
            if n < 0xFE:
                break
        return bytes(out)
