"""Golden-vector tests: assert our HID *feature-report* bytes match what the original
binary constructs (HidD_SetFeature / HidD_GetFeature), verified against the device's
report descriptor. No hardware needed — a fake HID backend records the reports.
"""

from fdsstick import transport
from fdsstick.transport import Transport


class FakeHid:
    """Records feature-report writes; replays queued feature reads."""

    def __init__(self):
        self.writes = []          # list of bytes sent via send_feature_report
        self._reads = []          # queued get_feature_report responses

    def queue_read(self, data: bytes):
        self._reads.append(data)

    def send_feature_report(self, buf):
        self.writes.append(bytes(buf))
        return len(buf)

    def get_feature_report(self, report_id, length):
        return self._reads.pop(0) if self._reads else bytes([report_id]) + bytes(length - 1)

    def error(self):
        return "fake"

    def close(self):
        pass


def make():
    fake = FakeHid()
    return Transport(fake), fake


class TestReportFraming:
    def test_spi_read_rdid_matches_binary(self):
        # identify sends set-feature report 0x03 = [03, 01,01,01, 9F] then reads via
        # get-feature report 0x02. Data payload begins at byte[1].
        t, fake = make()
        fake.queue_read(bytes([0x02, 0x20, 0xBA, 0x18]))
        result = t.read_jedec_id()
        report = fake.writes[0]
        assert report[0] == transport.CMD_SPI_XFER            # 0x03
        assert report[1:5] == bytes([0x01, 0x01, 0x01, 0x9F])
        # padded to descriptor size (63 payload + 1 report-id = 64).
        assert len(report) == transport.REPORT_SIZE[0x03] + 1
        assert result == bytes([0x20, 0xBA, 0x18])

    def test_spi_command_wren(self):
        t, fake = make()
        t.spi_command(transport.SPI_WREN)
        report = fake.writes[0]
        assert report[0] == transport.CMD_SPI_XFER
        assert report[1:5] == bytes([0x01, 0x01, 0x00, transport.SPI_WREN])

    def test_spi_read_stream_sets_up_report4(self):
        # bulk read (FUN_00406f20): set-feature report 0x04 =
        # [cmd_len, readLen, 0x03, opcode, addr(BE)] where cmd_len = 1 + nAddr.
        # Then stream via get-feature report 0x01 (more) / 0x02 (final).
        t, fake = make()
        fake.queue_read(bytes([0x02]) + bytes([0xAB]) * 0x40)
        data = t.spi_read_stream(0x10000, 0x40, four_byte=True)
        report = fake.writes[0]
        assert report[0] == transport.CMD_SPI_READ_ADDR       # 0x04
        assert report[1] == 5                                  # cmd_len = opcode+4 addr
        assert report[2] == 0x40                               # readLen
        assert report[3] == 0x03                               # fixed field
        assert report[4] == transport.SPI_READ                 # 0x03
        assert report[5:9] == (0x10000).to_bytes(4, "big")
        assert data == bytes([0xAB]) * 0x40

    def test_report_sizes_match_descriptor(self):
        # Values read from the device's HID report descriptor.
        assert transport.REPORT_SIZE[0x01] == 255
        assert transport.REPORT_SIZE[0x03] == 63
        assert transport.REPORT_SIZE[0x04] == 8
        assert transport.REPORT_SIZE[0x10] == 1
