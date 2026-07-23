"""SPI-NOR flash access over the FDSStick transport.

Read/erase/page-program are well understood from the binary (PROTOCOL.md section 3).
The on-flash *slot directory* record layout is not fully decoded (tagged [hw?] in
PROTOCOL.md section 5); :func:`read_directory` is a best-effort stub to be completed
against hardware.
"""

from __future__ import annotations

from .transport import SPI_PP, SPI_READ, SPI_WREN, Transport

PAGE_SIZE = 0x100
SECTOR_SIZE = 0x1000
BLOCK64_SIZE = 0x10000

SPI_SE = 0x20     # 4 KB sector erase
SPI_BE64 = 0xD8   # 64 KB block erase


def _addr_bytes(addr: int, four_byte: bool) -> bytes:
    if four_byte:
        return bytes((addr >> 24 & 0xFF, addr >> 16 & 0xFF, addr >> 8 & 0xFF, addr & 0xFF))
    return bytes((addr >> 16 & 0xFF, addr >> 8 & 0xFF, addr & 0xFF))


class Flash:
    def __init__(self, transport: Transport, size: int, four_byte: bool = False):
        self.t = transport
        self.size = size
        self.four_byte = four_byte

    def read(self, addr: int, length: int) -> bytes:
        """Read ``length`` bytes starting at ``addr`` using the bulk SPI read stream."""
        return self.t.spi_read_stream(addr, length, self.four_byte)

    def dump(self, length: int | None = None, progress=None, chunk: int = 0x10000) -> bytes:
        """Read the whole flash (or ``length`` bytes), reporting progress."""
        total = length if length is not None else self.size
        out = bytearray()
        while len(out) < total:
            n = min(chunk, total - len(out))
            out += self.t.spi_read_stream(len(out), n, self.four_byte)
            if progress:
                progress(len(out), total)
        return bytes(out)

    def erase_sector(self, addr: int) -> None:
        """Erase one 4 KB sector containing ``addr``."""
        self.t.spi_command(SPI_WREN)
        self.t.spi_write_stream(bytes([SPI_SE]) + _addr_bytes(addr, self.four_byte))
        self.t.wait_ready()

    def erase_block64(self, addr: int) -> None:
        """Erase one 64 KB block at ``addr`` (must be 64 KB-aligned)."""
        self.t.spi_command(SPI_WREN)
        self.t.spi_write_stream(bytes([SPI_BE64]) + _addr_bytes(addr, self.four_byte))
        self.t.wait_ready()

    def page_program(self, addr: int, data: bytes) -> None:
        """Program up to one page (0x100 bytes) at ``addr``; must not cross a page.

        Port of FUN_00407890: WREN, then stream [PP, addr, data], then poll-until-ready.
        """
        if (addr & 0xFF) + len(data) > PAGE_SIZE:
            raise ValueError("pageProgram overflow (crosses page boundary).")
        self.t.spi_command(SPI_WREN)
        self.t.spi_write_stream(bytes([SPI_PP]) + _addr_bytes(addr, self.four_byte) + data)
        self.t.wait_ready()

    def write(self, addr: int, data: bytes, progress=None) -> None:
        """Program an arbitrary range, split across page boundaries.

        The caller is responsible for erasing the target region first.
        """
        pos = 0
        while pos < len(data):
            page_end = (addr // PAGE_SIZE + 1) * PAGE_SIZE
            chunk = min(len(data) - pos, page_end - addr)
            self.page_program(addr, data[pos:pos + chunk])
            addr += chunk
            pos += chunk
            if progress:
                progress(pos, len(data))

    # -- slot directory (needs hardware confirmation) --------------------- #
    def read_directory(self) -> list[dict]:
        """Best-effort read of the on-flash game/slot directory.

        The exact record layout (DAT_0043a938 / count DAT_0043a930 in the binary) is
        not yet decoded; returns an empty list until confirmed on hardware.
        """
        return []
