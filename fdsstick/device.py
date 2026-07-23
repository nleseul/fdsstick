"""High-level FDSStick operations built on the transport + codec layers."""

from __future__ import annotations

from dataclasses import dataclass

from . import fdscodec, flashfs
from .flash import Flash
from .transport import Transport


@dataclass
class DeviceInfo:
    jedec_id: bytes
    flash_size: int          # bytes
    four_byte_addr: bool

    @property
    def flash_megabits(self) -> int:
        return (self.flash_size * 8) // (1024 * 1024)

    @property
    def manufacturer(self) -> str:
        return flashfs.SPI_MANUFACTURERS.get(self.jedec_id[0], "unknown") if self.jedec_id else "unknown"

    def __str__(self) -> str:
        jid = self.jedec_id.hex().upper()
        return f"FDSStick (JEDEC {jid}, {self.flash_megabits}Mbit flash)"


class FdsStick:
    def __init__(self, transport: Transport):
        self.t = transport
        self._info: DeviceInfo | None = None

    @classmethod
    def open(cls) -> "FdsStick":
        return cls(Transport.open())

    def close(self) -> None:
        self.t.close()

    def __enter__(self) -> "FdsStick":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- identify --------------------------------------------------------- #
    def identify(self) -> DeviceInfo:
        jid = self.t.read_jedec_id()
        # capacity byte: flash size = 1 << jid[2] (matches FUN_004012c0).
        size = 1 << jid[2] if jid[2] else 0
        four_byte = size > 0x1FFFFFF
        self._info = DeviceInfo(jid, size, four_byte)
        return self._info

    @property
    def flash(self) -> Flash:
        info = self._info or self.identify()
        return Flash(self.t, info.flash_size, info.four_byte_addr)

    # -- stored disk images (internal flash) ------------------------------ #
    def list_disks(self) -> list[flashfs.DiskEntry]:
        """List the disk images stored in internal flash."""
        return flashfs.list_disks(self.flash)

    def export_disk(self, index: int) -> bytes:
        """Read stored disk ``index`` from internal flash as a standard .fds image."""
        return flashfs.read_disk_fds(self.flash, index)

    def add_disks(self, items: list[tuple[bytes, str]]) -> list[flashfs.DiskEntry]:
        """Write .fds image(s) to internal flash and add them to the boot menu.

        ``items`` is a list of ``(fds_bytes, display_name)``. Returns the added entries.
        """
        return flashfs.add_disks(self.flash, items)

    def remove_disk(self, index: int, wipe: bool = False) -> flashfs.DiskEntry:
        """Remove stored disk ``index`` from the boot menu (optionally erase its data)."""
        return flashfs.remove_disk(self.flash, index, wipe)

    def remove_disks(self, indices: list[int], wipe: bool = False) -> list[flashfs.DiskEntry]:
        """Remove several stored disks by index in one operation."""
        return flashfs.remove_disks(self.flash, indices, wipe)

    def backup(self, progress=None) -> bytes:
        """Snapshot the in-use flash region (menu + all disks)."""
        return flashfs.backup(self.flash, progress)

    def restore(self, data: bytes, progress=None) -> None:
        """Restore a backup image to flash."""
        flashfs.restore(self.flash, data, progress)

    def usage(self) -> tuple[int, int]:
        """Return (used_bytes, total_bytes) for the flash."""
        info = self._info or self.identify()
        return flashfs.used_bytes(self.list_disks()), info.flash_size

    def device_info(self) -> dict:
        """USB/HID descriptor strings for diagnostics."""
        return self.t.device_info()

    # -- read a physical disk -------------------------------------------- #
    def read_disk_raw(self) -> bytes:
        """Read one raw disk from the RAM adapter (device bytes, undecoded)."""
        return self.t.disk_read()

    def read_disk_fds(self) -> bytes:
        """Read one disk and decode a single .fds side (best-effort, needs HW)."""
        raw = self.read_disk_raw()
        demod = fdscodec.demodulate(raw)
        samples = fdscodec.expand_2bit(demod)
        # Full block decode from the sample stream (FUN_00402db0) is intricate and
        # can only be validated with real flux; expose the samples for now.
        return samples

    # -- write a disk to the RAM adapter --------------------------------- #
    def build_write_stream(self, fds_data: bytes) -> list[bytes]:
        """Encode a .fds image into per-side marked byte streams (no device I/O).

        Offline-testable; the actual streaming command to the adapter is [hw?].
        """
        return [fdscodec.build_side(side) for side in fdscodec.split_sides(fds_data)]
