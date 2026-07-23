"""FDSStick on-flash storage layout: directory, game list, and stored-disk export.

Reverse-engineered from a real device (16 stored disks). Layout on the 32 MB flash:

- ``0x00000``..``0x0FFFF``  reserved / unused (erased).
- ``0x10000``..``0x1FFFF``  system block: the FDSStick boot-menu FDS image, which
  embeds the human-readable game-name list (and the menu font).
- disks are packed from ``0x20000`` on 64 KB-block boundaries; a disk is *not* at a
  fixed slot. Each **game-list entry** is ``<2-byte pointer><name>\\xff``; the pointer
  is the disk's start sector (address = ``pointer << 12``). One-sided disks take one
  64 KB block, two-sided take two, so entries are packed, not evenly spaced.

Each disk block begins with a 256-byte header::

    fd 55 71 cc  ver  nSides  sideB_sector(2, BE)  ??(2)  <alloc table: 16-bit
    BE sector numbers...>  ff ff ...

``nSides`` is 1 or 2; ``sideB_sector`` (0xFFFF if one-sided) is the start sector of
side B. Side blocks carry a ``fd..``/``42..`` first/continuation signature. The disk
itself follows the header at ``+0x100`` in FDSStick "built" byte-format: per FDS
block, ``0x80`` start-mark + block bytes + CRC-16 (LE) + zero gap. Stored disks are
converted to standard ``.fds`` by walking those blocks (validated via
:func:`fdscodec.fds_crc`) and stripping marks/CRC/gaps. The file-amount block (type 2)
is present on some disks and synthesised on others, matching the firmware.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import fdscodec
from .transport import FdsStickError


class FlashFullError(FdsStickError):
    """Not enough contiguous free flash to place a disk image."""

DIR_ADDR = 0x10000        # system/menu block holding the game-name list; backup base
DISK_BASE = 0x20000       # first disk slot
HEADER_LEN = 0x100        # per-disk allocation-table header
BLOCK = 0x10000           # 64 KB side block
MAX_DISKS = 16

# SPI-NOR JEDEC manufacturer IDs (byte 0 of RDID), for diagnostics.
SPI_MANUFACTURERS = {
    0xEF: "Winbond", 0x20: "Micron", 0xC2: "Macronix", 0x01: "Spansion/Cypress",
    0xBF: "SST", 0x9D: "ISSI", 0xC8: "GigaDevice", 0x1F: "Adesto/Atmel",
}


def used_end(flash) -> int:
    """Highest in-use flash address (end of the last stored disk's blocks)."""
    end = DISK_BASE
    for d in list_disks(flash):
        end = max(end, d.addr + d.sides * BLOCK)
    return end


def used_bytes(disks: list["DiskEntry"]) -> int:
    """Bytes occupied by the reserved/system area plus all stored disks."""
    return DISK_BASE + sum(d.sides * BLOCK for d in disks)


def backup(flash, progress=None) -> bytes:
    """Snapshot the in-use flash region (menu + all disks) as a restorable image."""
    total = used_end(flash) - DIR_ADDR
    out = bytearray()
    while len(out) < total:
        n = min(BLOCK, total - len(out))
        out += flash.read(DIR_ADDR + len(out), n)
        if progress:
            progress(len(out), total)
    return bytes(out)


def restore(flash, data: bytes, progress=None) -> None:
    """Write a :func:`backup` image back to flash (erases the covered blocks first)."""
    n_blocks = (len(data) + BLOCK - 1) // BLOCK
    for i in range(n_blocks):
        flash.erase_block64(DIR_ADDR + i * BLOCK)
    pos = 0
    while pos < len(data):
        n = min(BLOCK, len(data) - pos)
        flash.write(DIR_ADDR + pos, data[pos:pos + n])
        pos += n
        if progress:
            progress(pos, len(data))

_SIDE_MAGIC = b"\x80\x01*NINTENDO-HVC*"
_HDR_SIG = b"\xfd\x55\x71\xcc"       # side A / first block
_HDR_SIG_CONT = b"\x42\x55\x71\xcc"  # side B / continuation block
SECTORS_PER_BLOCK = 0x10             # 64 KB / 4 KB


def make_disk_header(sectors: list[int], side_b_sector: int = 0xFFFF,
                     n_sides: int = 1, cont: bool = False) -> bytes:
    """Build the 256-byte per-disk header (see module docstring).

    ``sectors`` are the 4KB sector numbers this side occupies (BE in the alloc table);
    ``side_b_sector`` is side B's start sector (0xFFFF if none). ``cont`` selects the
    ``42..`` side-B signature (byte 5 = 0xFF) instead of the ``fd..`` side-A one.
    """
    b = bytearray(_HDR_SIG_CONT if cont else _HDR_SIG)
    b.append(0x03)                                   # version
    b.append(0xFF if cont else n_sides)              # side count (0xFF for continuation)
    b += side_b_sector.to_bytes(2, "big")            # side B start sector
    b += len(sectors).to_bytes(2, "little")          # sector count for this side
    for s in sectors:
        b += s.to_bytes(2, "big")                    # allocation table
    return bytes(b).ljust(HEADER_LEN, b"\xff")


def write_disk_image(flash, addr: int, fds_data: bytes) -> int:
    """Encode a .fds and write it (header + built data) to ``addr`` (64 KB-aligned).

    One 64 KB block per side, packed contiguously. Returns the number of 64 KB blocks
    written. Erases the target blocks first. Does **not** update the boot-menu list.
    """
    sides = fdscodec.split_sides(fds_data)
    base_sector = addr >> 12
    for i, side in enumerate(sides):
        block_addr = addr + i * BLOCK
        sector0 = base_sector + i * SECTORS_PER_BLOCK
        sectors = list(range(sector0, sector0 + SECTORS_PER_BLOCK))
        if i == 0:
            side_b = (base_sector + SECTORS_PER_BLOCK) if len(sides) == 2 else 0xFFFF
            hdr = make_disk_header(sectors, side_b, len(sides), cont=False)
        else:
            hdr = make_disk_header(sectors, 0xFFFF, len(sides), cont=True)
        built = fdscodec.build_side(side)
        flash.erase_block64(block_addr)
        flash.write(block_addr, hdr + built)
    return len(sides)


@dataclass
class DiskEntry:
    index: int
    name: str
    addr: int             # flash address of the disk (pointer << 12)
    sides: int


# --------------------------------------------------------------------------- #
# Directory / game list
# --------------------------------------------------------------------------- #
def list_disks(flash) -> list[DiskEntry]:
    """Return the stored disks with menu names and true flash addresses."""
    entries = []
    for i, (ptr, name) in enumerate(_read_directory(flash)):
        addr = ptr << 12
        hdr = flash.read(addr, 8)
        sides = hdr[5] if hdr[:4] == _HDR_SIG else 1
        entries.append(DiskEntry(i, name, addr, sides))
    return entries


def _read_directory(flash) -> list[tuple[int, str]]:
    """Parse ``(pointer, name)`` records from the boot-menu game list.

    The list is one FDS file whose data block is a sequence of ``<2-byte pointer>
    <name>\\xFF`` records. We locate that block, then read records directly.
    """
    built = flash.read(DIR_ADDR, BLOCK)[0x100:]
    _, d_mark, size = _locate_list_block(built)
    return _parse_records(built[d_mark + 2:d_mark + 2 + size])


def _parse_records(data: bytes) -> list[tuple[int, str]]:
    out = []
    for seg in data.split(b"\xff"):
        if len(seg) >= 3 and seg[0] in (0, 1, 2):
            name = seg[2:].decode("latin1").rstrip()
            if name:
                out.append(((seg[0] << 8) | seg[1], name))
    return out


def _locate_list_block(built: bytes) -> tuple[int, int, int]:
    """Find the game-list file's ``(header_mark, data_mark, size)`` in the menu data.

    The list file is the one whose data block parses into the most ``<pointer><name>``
    records — robust to menu layout and independent of load address.
    """
    best = None
    best_count = -1
    for m in re.finditer(b"\x80\x03", built):
        h = m.start()
        size = built[h + 1 + 0x0D] | (built[h + 1 + 0x0E] << 8)
        d = built.find(b"\x80\x04", h)
        if d == -1 or size == 0:
            continue
        count = sum(1 for seg in built[d + 2:d + 2 + size].split(b"\xff")
                    if len(seg) >= 4 and seg[0] in (0, 1, 2)
                    and all(0x20 <= c < 0x7F for c in seg[2:6]))
        if count > best_count:
            best_count, best = count, (h, d, size)
    if best is None:
        raise ValueError("Could not locate the boot-menu game list.")
    return best


# --------------------------------------------------------------------------- #
# Stored disk -> .fds
# --------------------------------------------------------------------------- #
def add_disks(flash, items: list[tuple[bytes, str]]) -> list[DiskEntry]:
    """Write new disk image(s) to free flash and add them to the boot-menu list.

    ``items`` is a list of ``(fds_bytes, display_name)``. Disks are placed in the first
    free 64 KB blocks past the existing ones; the menu game list is spliced to include
    them (pointer = each disk's start sector) so they appear on the Famicom boot menu.
    Returns the newly added entries.
    """
    # Occupied 64 KB blocks (by currently-listed disks); pick the earliest free run
    # that fits each new disk (first-fit) so removed-disk gaps are reclaimed.
    occupied = set()
    for d in list_disks(flash):
        b0 = d.addr >> 16
        occupied.update(range(b0, b0 + d.sides))
    total_blocks = getattr(flash, "size", 0x2000000) >> 16

    new_records: list[tuple[int, bytes]] = []
    added: list[DiskEntry] = []
    for fds, name in items:
        n_sides = len(fdscodec.split_sides(fds))
        block = _first_fit(occupied, n_sides, total_blocks)
        addr = block << 16
        write_disk_image(flash, addr, fds)
        occupied.update(range(block, block + n_sides))
        new_records.append((addr >> 12, name.encode("latin1", "replace")[:30]))
        added.append(DiskEntry(-1, name, addr, n_sides))

    _splice_menu(flash, new_records)
    return added


def _first_fit(occupied: set[int], n_blocks: int, total_blocks: int,
               first: int = DISK_BASE >> 16) -> int:
    """Return the earliest 64 KB block index with ``n_blocks`` free blocks after it."""
    b = first
    while b + n_blocks <= total_blocks:
        if all((b + i) not in occupied for i in range(n_blocks)):
            return b
        b += 1
    raise FlashFullError("Not enough contiguous free flash for the disk image.")


def remove_disk(flash, index: int, wipe: bool = False) -> DiskEntry:
    """Remove one stored disk by index (see :func:`remove_disks`)."""
    return remove_disks(flash, [index], wipe)[0]


def remove_disks(flash, indices: list[int], wipe: bool = False) -> list[DiskEntry]:
    """Remove stored disks ``indices`` from the boot menu (optionally erasing data).

    Indices are resolved against the current list *before* any removal, so passing
    several is safe (no index-shifting surprises). The menu is rewritten once. With
    ``wipe=True`` each removed disk's 64 KB block(s) are erased. Returns the entries.
    """
    disks = list_disks(flash)
    targets = []
    for i in sorted(set(indices)):
        if not (0 <= i < len(disks)):
            raise ValueError(f"Disk index {i} out of range (0..{len(disks)-1}).")
        targets.append(disks[i])
    drop = {e.addr >> 12 for e in targets}
    _rebuild_menu(flash, [r for r in _current_records(flash) if r[0] not in drop])
    if wipe:
        for e in targets:
            for j in range(e.sides):
                flash.erase_block64(e.addr + j * BLOCK)
    return targets


def _current_records(flash) -> list[tuple[int, bytes]]:
    """Read the raw ``(pointer, name_bytes)`` records from the current menu list."""
    built = flash.read(DIR_ADDR, BLOCK)[0x100:]
    _, d_mark, size = _locate_list_block(built)
    out = []
    for seg in built[d_mark + 2:d_mark + 2 + size].split(b"\xff"):
        if len(seg) >= 3 and seg[0] in (0, 1, 2):
            out.append(((seg[0] << 8) | seg[1], seg[2:]))
    return out


def _splice_menu(flash, new_records: list[tuple[int, bytes]]) -> None:
    """Rebuild the boot-menu game list with ``new_records`` added to the existing set."""
    _rebuild_menu(flash, _current_records(flash) + list(new_records))


def _rebuild_menu(flash, records: list[tuple[int, bytes]]) -> None:
    """Rewrite the boot-menu game-list file to hold exactly ``records`` (sorted).

    Rewrites the list file's header block (new size + CRC) and data block (0x80 + 0x04
    + records + 0xFF terminator + CRC), copying the remaining menu blocks verbatim (FDS
    blocks are position-independent). The trailing 0xFF terminator is required: the menu
    reads records until the next pointer's high byte is 0xFF, else it runs into garbage.
    """
    block = flash.read(DIR_ADDR, BLOCK)
    built = block[0x100:]
    h_mark, d_mark, size = _locate_list_block(built)

    records = sorted(records, key=lambda r: bytes(r[1]).lower())
    recs = b"".join(bytes([p >> 8, p & 0xFF]) + n + b"\xff" for p, n in records) + b"\xff"
    if 0x100 + d_mark + 3 + len(recs) + 2 > BLOCK:
        raise ValueError("Menu game list too large for the menu block.")

    b = bytearray(built)
    hoff = h_mark + 1
    b[hoff + 0x0D] = len(recs) & 0xFF
    b[hoff + 0x0E] = (len(recs) >> 8) & 0xFF
    hcrc = fdscodec.fds_crc(bytes(b[hoff:hoff + 0x10]) + b"\x00\x00")
    b[hoff + 0x10] = hcrc & 0xFF
    b[hoff + 0x11] = (hcrc >> 8) & 0xFF

    content = bytes([0x04]) + recs
    dcrc = fdscodec.fds_crc(content + b"\x00\x00")
    new_data_block = b"\x80" + content + bytes([dcrc & 0xFF, dcrc >> 8])
    suffix = built[d_mark + size + 4:]          # 0x80 + 0x04 + size + 2 CRC
    new_built = bytes(b[:d_mark]) + new_data_block + suffix

    new_block = (block[:0x100] + new_built).ljust(BLOCK, b"\xff")[:BLOCK]
    flash.erase_block64(DIR_ADDR)
    flash.write(DIR_ADDR, new_block)


def read_disk_fds(flash, index: int) -> bytes:
    """Read stored disk ``index`` and return a standard (fwNES-headered) .fds image."""
    disks = list_disks(flash)
    if not (0 <= index < len(disks)):
        raise ValueError(f"Disk index {index} out of range (0..{len(disks)-1}).")
    return _read_disk(flash, disks[index])


def _read_disk(flash, entry: DiskEntry) -> bytes:
    hdr = flash.read(entry.addr, HEADER_LEN)
    sides = hdr[5] if hdr[:4] == _HDR_SIG else 1
    side_b_sector = int.from_bytes(hdr[6:8], "big")

    side_addrs = [entry.addr]
    if sides == 2 and side_b_sector not in (0xFFFF, 0x0000):
        side_addrs.append(side_b_sector << 12)

    fds_sides = []
    for a in side_addrs:
        block = flash.read(a, BLOCK)
        pos = block.find(_SIDE_MAGIC)
        side = _decode_built_side(block, pos) if pos != -1 else None
        if side is None:
            raise ValueError(f"Failed to decode side at 0x{a:06X} for '{entry.name}'.")
        fds_sides.append(side)

    body = b"".join(s.ljust(fdscodec.FDS_SIDE_SIZE, b"\x00") for s in fds_sides)
    header = fdscodec.FWNES_MAGIC + bytes([len(fds_sides)]) + b"\x00" * 11
    return header + body


def _decode_built_side(data: bytes, start: int) -> bytes | None:
    """Decode one FDS side from built-byte format starting at its 0x80,0x01 mark.

    Walks blocks by their FDS-defined length, verifying each CRC and skipping the CRC
    and zero gap to the next 0x80. Handles the optional file-amount block (type 2),
    synthesising it from the file count when absent (as the firmware does).
    """
    out = bytearray()

    def take(pos: int, blen: int):
        block = data[pos + 1:pos + 1 + blen]
        if len(block) < blen or pos + 2 + blen >= len(data):
            return None
        crc = data[pos + 1 + blen] | (data[pos + 2 + blen] << 8)
        if fdscodec.fds_crc(block + bytes([crc & 0xFF, crc >> 8])) != 0:
            return None
        out.extend(block)
        return data.find(b"\x80", pos + 3 + blen)

    pos = take(start, 0x38)                       # block 1: disk info
    if pos is None or pos == -1:
        return None

    have_amount = pos + 1 < len(data) and data[pos + 1] == 0x02
    if have_amount:
        pos = take(pos, 2)                        # block 2: file amount (stored)
        if pos is None or pos == -1:
            return None

    n_files = 0
    while pos is not None and pos != -1 and pos + 1 < len(data) and data[pos + 1] == 0x03:
        size = data[pos + 1 + 0x0D] | (data[pos + 1 + 0x0E] << 8)
        pos = take(pos, 0x10)                     # block 3: file header
        if pos is None or pos == -1 or data[pos + 1] != 0x04:
            break
        pos = take(pos, 1 + size)                 # block 4: file data
        if pos is None:
            break
        n_files += 1

    if have_amount:
        return bytes(out)
    # Synthesise the file-amount block right after the 0x38-byte disk info.
    return bytes(out[:0x38]) + bytes([0x02, n_files]) + bytes(out[0x38:])
