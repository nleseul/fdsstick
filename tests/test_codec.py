import struct

from fdsstick import fdscodec


def _disk_info_block() -> bytes:
    b = bytearray(0x38)
    b[0] = 0x01
    b[1:15] = b"*NINTENDO-HVC*"
    return bytes(b)


def _minimal_side(files=((b"HELLO ", b"\x01\x02\x03\x04"),)) -> bytes:
    """Build one decoded FDS side image (0x01-led blocks, no marks/CRC)."""
    side = bytearray()
    side += _disk_info_block()                       # block 1 (0x38)
    side += bytes([0x02, len(files)])                # block 2: file amount
    for i, (name, data) in enumerate(files):
        hdr = bytearray(0x10)
        hdr[0] = 0x03
        hdr[1] = i                                    # file number
        hdr[2] = i                                    # file id
        hdr[3:11] = name[:8].ljust(8, b" ")
        struct.pack_into("<H", hdr, 0x0D, len(data))  # size at 0x0D
        side += hdr                                    # block 3
        side += bytes([0x04]) + data                   # block 4
    return bytes(side)


class TestCrc:
    def test_crc_verify_property(self):
        # The firmware validates a block by CRC'ing block+CRC and expecting 0
        # (FUN_00402ae0). Our CRC must satisfy the same property.
        block = _disk_info_block()
        crc = fdscodec.fds_crc(block + b"\x00\x00")
        stored = block + bytes([crc & 0xFF, (crc >> 8) & 0xFF])
        assert fdscodec.fds_crc(stored) == 0

    def test_crc_deterministic_nonzero(self):
        crc = fdscodec.fds_crc(_disk_info_block() + b"\x00\x00")
        assert 0 <= crc <= 0xFFFF
        assert crc != 0


class TestSideStructure:
    def test_parse_minimal_side(self):
        side = _minimal_side()
        parsed = fdscodec.parse_side(side)
        types = [b.block_type for b in parsed.blocks]
        assert types == [1, 2, 3, 4]
        assert parsed.file_count == 1
        assert parsed.blocks[3].data[1:] == b"\x01\x02\x03\x04"

    def test_build_side_marks_and_crc(self):
        side = _minimal_side()
        stream = fdscodec.build_side(side)
        # First block: 0x80 mark, then disk-info bytes, then a valid CRC.
        assert stream[0] == 0x80
        assert stream[1:4] == b"\x01*N"
        block = stream[1:1 + 0x38]
        crc = stream[1 + 0x38] | (stream[2 + 0x38] << 8)
        assert fdscodec.fds_crc(block + bytes([crc & 0xFF, crc >> 8])) == 0

    def test_build_rejects_non_fds(self):
        try:
            fdscodec.build_side(b"\x00" * 0x40)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for non-FDS input")


class TestSplitSides:
    def test_fwnes_header_stripped(self):
        body = _minimal_side().ljust(fdscodec.FDS_SIDE_SIZE, b"\x00")
        img = fdscodec.FWNES_MAGIC + bytes([1]) + b"\x00" * 11 + body
        sides = fdscodec.split_sides(img)
        assert len(sides) == 1
        assert len(sides[0]) == fdscodec.FDS_SIDE_SIZE
        assert sides[0][:3] == b"\x01*N"


class TestDemodulation:
    def test_expand_2bit_roundtrip(self):
        data = bytes([0b11_10_01_00, 0xFF, 0x00])
        samples = fdscodec.expand_2bit(data)
        assert samples[:4] == bytes([0, 1, 2, 3])
        assert samples[4:8] == bytes([3, 3, 3, 3])
        assert samples[8:12] == bytes([0, 0, 0, 0])

    def test_demodulate_is_byte_involution_shape(self):
        # Output is always a byte; exercise the exact bit math for a few values.
        out = fdscodec.demodulate(bytes([0x00, 0xFF]))
        assert out[0] == 0x00
        assert out[1] == 0xFF
        assert all(0 <= x <= 0xFF for x in fdscodec.demodulate(bytes(range(256))))
