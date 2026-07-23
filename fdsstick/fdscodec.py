"""FDS disk codec — CRC, block parsing, and raw-disk (flux) encode/decode.

Every routine here is a faithful port of the corresponding function in the
original ``FDSStick_20160926.exe``; Ghidra addresses are cited in comments so the
behaviour can be re-checked against the binary. These functions are pure (no I/O,
no device) so they can be unit-tested without hardware.

See ../PROTOCOL.md section 4 for the reverse-engineering notes.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# fwNES header prepended to multi-side .fds files (DAT_0042716c).
FWNES_MAGIC = b"FDS\x1a"

# Standard size of one FDS disk side once expanded, without any header
# (decoder pads to this for .fds output; FUN_00402db0 returns 0xFFDC).
FDS_SIDE_SIZE = 0xFFDC  # 65500

# Disk-info block starts with 0x01 then the ASCII "*NINTENDO-HVC*" string.
DISK_INFO_MAGIC = b"\x01*NINTENDO-HVC*"

# Write-modulation nibble LUT (DAT_004219f8), used by FUN_00403440 when turning an
# encoded disk into the on-wire form streamed to the RAM adapter.
WRITE_LUT = bytes(
    (0xAA, 0xAD, 0xB6, 0xB5, 0xDA, 0xDD, 0xD6, 0xD5,
     0x6A, 0x6D, 0x76, 0x75, 0x5A, 0x5D, 0x56, 0x55)
)


# --------------------------------------------------------------------------- #
# CRC-16 (FUN_00402450 @ 0x402450)
# --------------------------------------------------------------------------- #
def fds_crc(data: bytes) -> int:
    """Nintendo FDS block CRC-16.

    Faithful transcription of FUN_00402450. The accumulator starts at 0x8000 and
    each byte folds in ``byte << 16`` followed by 8 shift/xor steps with the
    polynomial constant 0x10810.

    To produce the CRC that is *stored* after a block, pass ``block + b"\\x00\\x00"``
    (the two zero bytes come from the leading gap in the original encoder). To
    *verify* a block, pass ``block + stored_crc`` and expect a result of 0.
    """
    acc = 0x8000
    for b in data:
        acc |= b << 16
        for _ in range(8):
            if acc & 1:
                acc ^= 0x10810
            acc >>= 1
    return acc & 0xFFFF


# --------------------------------------------------------------------------- #
# .fds file structure
# --------------------------------------------------------------------------- #
def strip_fwnes_header(data: bytes) -> tuple[bytes, int]:
    """Return (body, side_count). Handles the optional 16-byte fwNES header.

    Matches the ``local_8[0] == 'F'`` check in FUN_00403660 / FUN_004024d0.
    """
    if data[:4] == FWNES_MAGIC:
        count = data[4] or (len(data) - 16) // FDS_SIDE_SIZE
        return data[16:], count
    # Headerless: infer side count from length.
    count = max(1, len(data) // FDS_SIDE_SIZE)
    return data, count


def split_sides(data: bytes) -> list[bytes]:
    """Split a (possibly headered) .fds image into fixed-size side images."""
    body, _ = strip_fwnes_header(data)
    sides = [body[i:i + FDS_SIDE_SIZE] for i in range(0, len(body), FDS_SIDE_SIZE)]
    # Pad a trailing short side up to full length (disks are fixed-size).
    if sides and len(sides[-1]) < FDS_SIDE_SIZE:
        sides[-1] = sides[-1].ljust(FDS_SIDE_SIZE, b"\x00")
    return sides or [body.ljust(FDS_SIDE_SIZE, b"\x00")]


@dataclass
class FdsBlock:
    block_type: int          # 1=disk info, 2=file amount, 3=file header, 4=file data
    data: bytes              # block payload (without the 0x00 lead-in or CRC)
    crc_ok: bool = True


@dataclass
class FdsSide:
    blocks: list[FdsBlock] = field(default_factory=list)

    @property
    def file_count(self) -> int:
        for b in self.blocks:
            if b.block_type == 2:
                return b.data[1]
        return 0


def parse_side(side: bytes) -> FdsSide:
    """Parse one raw (already-decoded) FDS side image into its logical blocks.

    This mirrors the block layout the decoder emits (disk-info 0x38, file-amount 2,
    per-file header 0x10, per-file data size+1). It is byte-oriented (no flux), so
    it round-trips against :func:`build_side`.
    """
    out = FdsSide()
    if side[:1] != b"\x01":
        return out
    pos = 0
    # Block 1: disk info (0x38 bytes)
    out.blocks.append(FdsBlock(1, side[pos:pos + 0x38]))
    pos += 0x38
    # Block 2: file amount (2 bytes)
    if side[pos:pos + 1] != b"\x02":
        return out
    amount_block = side[pos:pos + 2]
    out.blocks.append(FdsBlock(2, amount_block))
    n_files = amount_block[1]
    pos += 2
    for _ in range(n_files):
        if side[pos:pos + 1] != b"\x03":
            break
        hdr = side[pos:pos + 0x10]
        out.blocks.append(FdsBlock(3, hdr))
        # file size is little-endian at header offset 0x0D
        size = hdr[0x0D] | (hdr[0x0E] << 8)
        pos += 0x10
        if side[pos:pos + 1] != b"\x04":
            break
        out.blocks.append(FdsBlock(4, side[pos:pos + 1 + size]))
        pos += 1 + size
    return out


# --------------------------------------------------------------------------- #
# Byte-level disk build (port of FUN_004024d0 @ 0x4024d0)
# --------------------------------------------------------------------------- #
def build_side(side: bytes, gap: int = 0x70, out_size: int = 0x10F00) -> bytes:
    """Turn one decoded FDS side into the marked/CRC'd byte stream.

    Each block is written as ``0x80`` start-mark + block bytes + CRC(LE), followed
    by a ``gap`` of zero bytes. Port of FUN_004024d0. Raises ``ValueError`` on the
    "Out of space" condition the original reports.
    """
    if side[:3] != b"\x01*N":
        raise ValueError("Not an FDS file (bad disk-info magic).")
    out = bytearray(b"\xff" * out_size)

    def put_block(pos: int, payload: bytes) -> int:
        end = pos + 1 + len(payload) + 2 + gap
        if end > out_size:
            raise ValueError(
                f"Out of space ({end - out_size} bytes short), adjust GAP size?"
            )
        out[pos] = 0x80
        out[pos + 1:pos + 1 + len(payload)] = payload
        crc = fds_crc(payload + b"\x00\x00")
        out[pos + 1 + len(payload)] = crc & 0xFF
        out[pos + 2 + len(payload)] = (crc >> 8) & 0xFF
        # gap already 0x00? out was 0xff-filled; explicitly zero the gap region.
        out[pos + 3 + len(payload):pos + 3 + len(payload) + gap] = b"\x00" * gap
        return end

    parsed = parse_side(side)
    pos = 0
    for blk in parsed.blocks:
        pos = put_block(pos, blk.data)
    return bytes(out[:pos])


# --------------------------------------------------------------------------- #
# Disk-read demodulation (port of FUN_00402fd0 @ 0x402fd0)
# --------------------------------------------------------------------------- #
def demodulate(raw: bytes) -> bytes:
    """Bit/nibble-reverse each raw byte read from the device.

    out = ((b & 0x30 | b>>4) >> 2) | ((b & 0x0C | b<<4) << 2), masked to a byte.
    """
    out = bytearray(len(raw))
    for i, b in enumerate(raw):
        out[i] = (((b & 0x30) | (b >> 4)) >> 2 | ((b & 0x0C) | ((b << 4) & 0xFF)) * 4) & 0xFF
    return bytes(out)


def expand_2bit(demod: bytes) -> bytes:
    """Expand each demodulated byte to four 2-bit samples (values 0..3).

    Matches the ``pbVar9`` loop in FUN_00402fd0.
    """
    out = bytearray(len(demod) * 4)
    for i, b in enumerate(demod):
        out[i * 4 + 0] = b & 3
        out[i * 4 + 1] = (b >> 2) & 3
        out[i * 4 + 2] = (b >> 4) & 3
        out[i * 4 + 3] = (b >> 6) & 3
    return bytes(out)


# 32-sample sync pattern the decoder scans for (DAT_004216d4).
SYNC_PATTERN = bytes(
    (1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 2, 2, 1, 0, 1, 0,
     0, 1, 1, 2, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0)
)
