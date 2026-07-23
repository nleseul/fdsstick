"""Offline tests for the on-flash storage layer using an in-memory fake flash."""

from fdsstick import fdscodec, flashfs


class FakeFlash:
    """In-memory NOR-like flash: 0xFF when erased, program only clears bits."""

    def __init__(self, size=0x800000):
        self.mem = bytearray(b"\xff" * size)
        self.four_byte = True
        self.size = size

    def read(self, addr, length):
        return bytes(self.mem[addr:addr + length])

    def erase_block64(self, addr):
        self.mem[addr:addr + 0x10000] = b"\xff" * 0x10000

    def write(self, addr, data, progress=None):
        # Emulate program: AND into current contents (erased = 0xFF).
        for i, b in enumerate(data):
            self.mem[addr + i] &= b


def _make_fds(sides=1, files=1):
    side = bytearray()
    info = bytearray(0x38)
    info[0] = 0x01
    info[1:15] = b"*NINTENDO-HVC*"
    side += info
    side += bytes([0x02, files])
    for i in range(files):
        hdr = bytearray(0x10)
        hdr[0] = 0x03
        hdr[0x0D] = 8
        side += hdr
        side += bytes([0x04]) + b"ABCDEFGH"
    body = bytes(side).ljust(fdscodec.FDS_SIDE_SIZE, b"\x00") * sides
    return fdscodec.FWNES_MAGIC + bytes([sides]) + b"\x00" * 11 + body


class TestHeader:
    def test_header_fields(self):
        h = flashfs.make_disk_header(list(range(0x400, 0x410)),
                                     side_b_sector=0x410, n_sides=2)
        assert h[:4] == b"\xfd\x55\x71\xcc"
        assert h[4] == 0x03 and h[5] == 2
        assert h[6:8] == (0x410).to_bytes(2, "big")     # side B sector, BE
        assert h[8:10] == (0x10).to_bytes(2, "little")  # sector count, LE
        assert h[10:12] == (0x400).to_bytes(2, "big")   # first alloc entry
        assert len(h) == flashfs.HEADER_LEN

    def test_continuation_header(self):
        h = flashfs.make_disk_header(list(range(0x410, 0x420)), cont=True)
        assert h[:4] == b"\x42\x55\x71\xcc"
        assert h[5] == 0xFF


class TestWriteReadRoundTrip:
    def test_one_sided(self):
        fds = _make_fds(sides=1, files=2)
        f = FakeFlash()
        n = flashfs.write_disk_image(f, 0x400000, fds)
        assert n == 1
        entry = flashfs.DiskEntry(0, "t", 0x400000, 1)
        got = flashfs._read_disk(f, entry)
        assert got[:4] == fdscodec.FWNES_MAGIC
        assert got[4] == 1
        assert got[16:16 + fdscodec.FDS_SIDE_SIZE] == fdscodec.split_sides(fds)[0].ljust(
            fdscodec.FDS_SIDE_SIZE, b"\x00")

    def test_menu_splice_terminates_list(self):
        # A minimal menu block: header + one FDS side whose sole file is a game list.
        recs = b"\x00\x20Alpha\xff\x00\x30Beta\xff\xff"  # 2 records + 0xFF terminator
        side = bytearray()
        info = bytearray(0x38)
        info[0] = 0x01
        info[1:15] = b"*NINTENDO-HVC*"
        side += info
        side += bytes([0x02, 1])
        hdr = bytearray(0x10)
        hdr[0] = 0x03
        hdr[0x0D] = len(recs) & 0xFF
        hdr[0x0E] = (len(recs) >> 8) & 0xFF
        side += hdr
        side += bytes([0x04]) + recs
        built = fdscodec.build_side(bytes(side).ljust(fdscodec.FDS_SIDE_SIZE, b"\x00"))
        f = FakeFlash()
        f.mem[flashfs.DIR_ADDR + 0x100:flashfs.DIR_ADDR + 0x100 + len(built)] = built
        # Add one record; the rewritten list must still end in the 0xFF terminator.
        flashfs._splice_menu(f, [(0x40, b"Gamma")])
        nb = f.read(flashfs.DIR_ADDR, flashfs.BLOCK)[0x100:]
        _, d, size = flashfs._locate_list_block(nb)
        filedata = nb[d + 2:d + 2 + size]
        assert filedata[-1] == 0xFF
        assert len(flashfs._parse_records(filedata)) == 3

    def test_remove_unlinks_and_optionally_wipes(self):
        recs = b"\x00\x20Alpha\xff\x02\x10Tennis\xff\xff"
        side = bytearray()
        info = bytearray(0x38)
        info[0] = 0x01
        info[1:15] = b"*NINTENDO-HVC*"
        side += info + bytes([0x02, 1])
        hdr = bytearray(0x10)
        hdr[0] = 0x03
        hdr[0x0D] = len(recs) & 0xFF
        hdr[0x0E] = (len(recs) >> 8) & 0xFF
        side += hdr + bytes([0x04]) + recs
        built = fdscodec.build_side(bytes(side).ljust(fdscodec.FDS_SIDE_SIZE, b"\x00"))
        f = FakeFlash()
        f.mem[flashfs.DIR_ADDR + 0x100:flashfs.DIR_ADDR + 0x100 + len(built)] = built
        # Put a real disk image at Tennis's sector (0x210 -> 0x210000) so it lists.
        flashfs.write_disk_image(f, 0x210000, _make_fds(sides=1, files=1))
        assert any(n == b"Tennis" for _, n in flashfs._current_records(f))
        idx = next(d.index for d in flashfs.list_disks(f) if d.name == "Tennis")
        flashfs.remove_disk(f, idx, wipe=True)
        names = [n for _, n in flashfs._current_records(f)]
        assert b"Tennis" not in names and b"Alpha" in names
        assert f.read(0x210000, 16) == b"\xff" * 16   # data block erased

    def test_add_first_fit_reclaims_gap(self):
        # Menu with a game list, plus three 1-sided disks at sectors 0x20, 0x30, 0x40.
        recs = b"\x00\x20A\x00\x00\xff\x00\x30B\x00\x00\xff\x00\x40C\x00\x00\xff\xff"
        side = bytearray()
        info = bytearray(0x38)
        info[0] = 0x01
        info[1:15] = b"*NINTENDO-HVC*"
        side += info + bytes([0x02, 1])
        hdr = bytearray(0x10)
        hdr[0] = 0x03
        hdr[0x0D] = len(recs) & 0xFF
        hdr[0x0E] = (len(recs) >> 8) & 0xFF
        side += hdr + bytes([0x04]) + recs
        built = fdscodec.build_side(bytes(side).ljust(fdscodec.FDS_SIDE_SIZE, b"\x00"))
        f = FakeFlash()
        f.mem[flashfs.DIR_ADDR + 0x100:flashfs.DIR_ADDR + 0x100 + len(built)] = built
        for sec in (0x20, 0x30, 0x40):
            flashfs.write_disk_image(f, sec << 12, _make_fds(sides=1))
        # Remove the middle disk (sector 0x30) without wiping, leaving a 1-block gap.
        mid = next(d.index for d in flashfs.list_disks(f) if (d.addr >> 12) == 0x30)
        flashfs.remove_disk(f, mid, wipe=False)
        # Adding a 1-sided disk should reuse the gap at 0x30, not append past 0x40.
        added = flashfs.add_disks(f, [(_make_fds(sides=1), "New")])
        assert added[0].addr == 0x30 << 12

    def test_remove_multiple_indices(self):
        recs = (b"\x00\x20Alpha\xff\x00\x30Beta\xff\x00\x40Gamma\xff"
                b"\x00\x50Delta\xff\xff")
        side = bytearray()
        info = bytearray(0x38)
        info[0] = 0x01
        info[1:15] = b"*NINTENDO-HVC*"
        side += info + bytes([0x02, 1])
        hdr = bytearray(0x10)
        hdr[0] = 0x03
        hdr[0x0D] = len(recs) & 0xFF
        hdr[0x0E] = (len(recs) >> 8) & 0xFF
        side += hdr + bytes([0x04]) + recs
        built = fdscodec.build_side(bytes(side).ljust(fdscodec.FDS_SIDE_SIZE, b"\x00"))
        f = FakeFlash()
        f.mem[flashfs.DIR_ADDR + 0x100:flashfs.DIR_ADDR + 0x100 + len(built)] = built
        for sec in (0x20, 0x30, 0x40, 0x50):
            flashfs.write_disk_image(f, sec << 12, _make_fds(sides=1))
        # Remove indices 0 and 2 (Alpha, Gamma) — resolved before any shift.
        removed = flashfs.remove_disks(f, [2, 0], wipe=True)
        names = {n for _, n in flashfs._current_records(f)}
        assert names == {b"Beta", b"Delta"}
        assert {e.name for e in removed} == {"Alpha", "Gamma"}
        assert f.read(0x20 << 12, 4) == b"\xff" * 4   # Alpha wiped
        assert f.read(0x40 << 12, 4) == b"\xff" * 4   # Gamma wiped

    def test_two_sided(self):
        fds = _make_fds(sides=2, files=1)
        f = FakeFlash()
        n = flashfs.write_disk_image(f, 0x400000, fds)
        assert n == 2
        # Side B header lands in the next 64 KB block with the continuation signature.
        assert f.read(0x410000, 4) == b"\x42\x55\x71\xcc"
        entry = flashfs.DiskEntry(0, "t", 0x400000, 2)
        got = flashfs._read_disk(f, entry)
        assert got[4] == 2
