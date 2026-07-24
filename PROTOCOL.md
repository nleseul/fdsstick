# FDSStick USB protocol — reverse-engineering notes

Source: `provided_resources/FDSStick_20160926.exe` (PE32 x86, GUI, statically-linked
hidapi). All addresses below refer to that binary as loaded in Ghidra at image base
`0x400000`. Each fact is tagged:

- **[static]** — read directly from the decompilation, high confidence.
- **[hw ✓]** — confirmed against a real FDSStick (Winbond W25Q256, JEDEC `EF 40 19`).
- **[hw?]** — inferred, not yet confirmed on hardware.

## Hardware-confirmed summary (2026-07)

- The channel is **HID feature reports**, not Output/Input reports. Writes =
  `HidD_SetFeature`, reads = `HidD_GetFeature` (the binary's
  `DeviceIoControl(0xB0192)` is `IOCTL_HID_GET_FEATURE`). **[hw ✓]**
- **Report IDs are the command bytes.** Each ID has a fixed payload size from the HID
  report descriptor (below). **[hw ✓]**
- The test unit's flash (`EF 40 19` = Winbond W25Q256, 32 MB / 256 Mbit) powers up in
  **4-byte address mode** (SR3 = `0x03`, ADS+ADP set), so `READ 0x03` + 4-byte address
  works directly. **[hw ✓]**

### Report descriptor (vendor page 0xFF00), report_id: payload-bytes / type
`01`:255 F, `02`:255 F, `03`:63 F, `04`:8 F, `05`:261 F, `06`:3 F, `07`:63 F,
`08`:512 F, `09`:512 F, `10`:1 F, `11`:255 F, `12`:255 **O**, `20`:1 F, `21`:1 F,
`22`:256 **O**, `23`:32 F, `f0`:1 F, `f1`:1 F.  (F = Feature, O = Output.)

---

## 1. Device identity & transport

- **USB HID.** VID `0x16D0`, PID `0x0AAA`, USB product string must equal `"FDSStick"`.
  Enumerated with `hid_enumerate(0x16D0, 0x0AAA)` and opened with `hid_open_path`
  (`FUN_004012c0` @ `0x4012c0`). **[static]**
- **Report buffer** is a fixed-size byte array at `DAT_004382e8`. **`byte[0]` is the
  command selector.** The rest is command-specific payload. **[static]**
- **Writes** go out via a function pointer `DAT_0049b544` called as
  `f(handle, &report, output_report_length)` — effectively `WriteFile`/`hid_write` of
  the whole report. `output_report_length` is `hid_device` field `[4]` (offset 0x10).
  Buffer is sized 0x100; exact on-wire report length is **[hw?]** but with hidapi we
  just pass `[report_id, ...payload]` to `hid_write` and the library pads. **[static]**
- **Reads** use overlapped `DeviceIoControl(handle, 0xB0192, &report, 0x100, &report,
  0x100, &n, &ovl)` then `GetOverlappedResult` (`FUN_00401630` @ `0x401630`,
  `FUN_00401ca0` @ `0x401ca0`). Cross-platform equivalent: `hid_read`. Response data
  begins at `report[1]` (`byte[0]` is the report-id/status). **[static]/[hw?]**

### Read primitive `FUN_00401630(dst, len, more)` @ `0x401630` — **[static]**
Sets `report[0] = (more == 0) ? 2 : 1`, issues the IOCTL read, and `memcpy`s `len`
bytes from `report[1]` into `dst`. So **command 0x01 = "read, more follows"** and
**command 0x02 = "read, final"**. `len` ≤ 0x3F for the SPI-read helper.

---

## 2. Command opcodes (report[0])

All are **feature reports** (get for reads, set for writes). "payload" excludes the
leading report-id byte.

| cmd  | name                | payload                                   | ref |
|------|---------------------|-------------------------------------------|-----|
| 0x01 | READ (more)         | get-feature; data at report[1]            | `0x401630` |
| 0x02 | READ (final)        | get-feature; data at report[1]            | `0x401630` |
| 0x03 | SPI transfer        | `[nWrite, 0x01, rd?, spi_opcode, args...]`| `0x4073b0`, `0x4075b0` |
| 0x04 | SPI addr cmd        | `[nAddr, len, spi_opcode, addr(BE)]`      | `0x406f20` |
| 0x06 | SPI erase           | `[addr>>12, addr>>20, erase_op]`          | `0x404e30` |
| 0x10 | disk-read: START    | 1-byte set-feature                        | `0x402fd0` |
| 0x11 | disk-read: CHUNK    | get-feature; `[seq, data...]` from [2]    | `0x401ca0` |

- **[hw ✓]** identify: set `[03,01,01,01,9F]` then get-feature `0x02` → JEDEC id at [1].
- **[hw ✓]** bulk read: set report `0x04 = [nAddr, firstLen, 0x03(READ), addrBE]`, then
  stream via get-feature `0x01` (more) until final `0x02`.
- **[hw ✓]** erase (`FUN_00404e30`): report `0x06 = [addr>>12 & 0xff, addr>>20 & 0xff,
  op]`, op `0xD8` = 64 KB block erase, `0x20` = 4 KB sector erase. A background thread
  pre-erases free blocks.
- Reports `0x05`/`0x08`/`0x09` (261/512/512 B) and `0x22` (256 B output) are larger
  bulk transfers not yet mapped; `0xF0`/`0xF1` relate to bootloader/firmware. **[hw?]**

### Flash storage layout (decoded on hardware — [hw ✓])
Verified against a unit holding 16 disks (all export to valid, CRC-checked `.fds`).

- `0x00000`..`0x0FFFF` reserved/erased.
- `0x10000` **system block**: the FDSStick boot-menu FDS image. It embeds the
  human-readable game list as `<2-byte pointer><name>\xFF` records (before the
  `"FDSStick"` label + menu font). The **pointer is the disk's start sector**:
  `flash_addr = pointer << 12`.
- Disks are packed on 64 KB boundaries from `0x20000`; a 1-sided disk takes one 64 KB
  block, a 2-sided disk two, so slots are **not** evenly spaced and menu order ≠
  physical order.
- Each disk block starts with a 256-byte header:
  `fd 55 71 cc | ver(=03) | nSides(1|2) | sideB_sector(2, BE) | ??(2) | alloc-table
  (16-bit BE sector numbers) | ff ff …`. Side blocks carry `fd..`(first)/`42..`(cont).
- After the header (`+0x100`) the disk is in **built byte-format**: per FDS block,
  `0x80` start-mark + block + CRC-16 (LE) + zero gap. The file-amount block (type 2)
  is stored on some disks, synthesised from the file count on others.
- To export a disk: read its block at `pointer<<12`, decode side A at `+0x100`; if
  `nSides==2`, decode side B at `sideB_sector<<12 + 0x100`; concat with an fwNES
  header. Every block CRC validates via `fds_crc`.

Firmware-side bookkeeping (not needed for export): `DAT_00438530` erased-sector
bitmap, `DAT_00438930/38938` per-block cache, `DAT_00438528` (=0x20) reserved sectors;
the erase thread (`FUN_00404e30`) uses report `0x06`.

### Writing to flash — [hw ✓ for primitives + disk data]
- **Erase**: WREN (`0x06`) then `0x20` (4 KB) / `0xD8` (64 KB) via a report-0x03 SPI
  write, then poll RDSR. Round-trip validated on hardware.
- **Page-program** (`FUN_00407890`/`FUN_004016f0`): WREN, then stream
  `[0x02, addr(BE), data...]` as report `0x03` = `[len, is_first, more, bytes...]` in
  ≤0x3C-byte chunks (`is_first` asserts CS, `more` holds it), then poll RDSR. Programs
  ≤256 B without crossing a page. Validated on hardware.
- **Disk data write**: build each side (`build_side`, gap `0x70`), write the 256-byte
  header + built data to a 64 KB-aligned block. Round-trips (write Tennis → read back
  == original). Side B goes in the next block with the `42..` continuation header.

### Live disk emulation / "play from PC" — [hw ✓]
Streams a disk from the PC straight to the Famicom via the RAM adapter, no flashing.
Reverse-engineered from the play thread `FUN_00408db0` and confirmed on hardware
(Tennis booted and ran). It is **request-driven**, not a blind blast:

1. **Insert**: set-feature report `0x20` = `[0x01]` (`FUN_00408840`). This asserts
   media-set so the Famicom leaves "set disk card" and starts its motor. `[0x00]`
   ejects.
2. **Poll state**: get-feature report `0x21` → state byte (`FUN_00401900`). Bit 0 = the
   Famicom is requesting to read; bit 1 = it is writing (save).
3. **Feed**: while bit 0 is set, send the **built-format** side data (the `build_side`
   output — *not* modulated; the device does the modulation) as OUTPUT report `0x22`,
   256 bytes/chunk (`FUN_004019a0`). `hid_write` blocks/paces to the real-time read
   rate. Loop the side's bytes to mimic a continuously spinning disk; restart at the
   side's beginning each time a new read cycle starts (bit 0 rising).
4. Multi-side disks: a side change must be a real **eject (`0x20`/`00`) → pause →
   insert (`0x20`/`01`)** transition — FDS software only recognises a new side after
   seeing the media removed and re-inserted (otherwise it reports e.g. ERR.07, "wrong
   side").

**Saves (bit 1, `saveDisk` = `FUN_00408bc0`).** On a write: get-feature report `0x23`
returns a 32-byte bitmap of which 256-byte pages the Famicom wrote; those pages are read
back via report `0x04` (`FUN_00406f20`). `play` overlays them into the fed buffer (emu
page P ↔ feed offset `(P-1)*0x100`) so the FDS BIOS's read-back verify matches (fixes
ERR.26 — games create/select saves and play).

To **persist** the save it decodes the merged side and rewrites the `.fds`. The catch:
the Famicom rewrites blocks at **non-byte-aligned bit offsets** (FDS gap lengths aren't
byte multiples), so a byte-scanning parser misses them. The fix is the original's
bit-level path, ported as `fdscodec.decode_built_bitstream`: demodulate the built buffer
as an LSB-first bitstream to a run-length **sample** stream (`FUN_00403ea0`), find the
32-sample sync (`DAT_004216d4`) with its ~0x300-sample lead-in, then bit-unpack each
block and CRC-check it (`FUN_00402db0`/`FUN_00402ae0`). This round-trips the original
disk byte-exactly and recovers the rewritten save file. `play` writes the save back into
the `.fds` **in place** (atomically, via temp file + rename; saves accumulate across
sides), so it's there next session — matching the original tool. `--dump-saves` still
dumps the raw per-write buffer + dirty map for diagnostics.

CLI: `fdsstick play game.fds` (`[--side N]`; `n`/`p` flip sides via eject+insert,
`e`/`i` eject/insert, `q` quits + ejects). `fdsstick eject` clears a stuck session.

Note: the earlier `0x10`/`0x12` path (`FUN_004034e0`) is a *different* write mode and is
not what "play from PC" uses.

### Boot-menu visibility — [hw ✓] (implemented)
The boot menu is the FDS image at `0x10000`; its **game list** is one FDS file whose
data block is `0x80 | 0x04(type) | records | 0xFF(terminator) | CRC`, each record
`<2-byte pointer(BE)><name>\xFF` with pointer = the disk's start sector. The trailing
`0xFF` terminator is essential: the menu reads records until the next pointer's high
byte is `0xFF`; without it, it runs past the list into garbage entries. Adding a disk:
1. Write its data+header to the first free 64 KB block(s); record pointer = that sector.
2. Splice the list: parse existing records, add the new ones, sort by name.
3. Rewrite the list file's **data block** (`0x80|0x04|records|newCRC`) and bump the
   size in its **header block** (recompute that block's CRC); copy the remaining menu
   blocks verbatim (FDS blocks are position-independent).
4. Erase the menu block and rewrite it (256-byte header unchanged + new built data).

Validated on hardware: adding Exciting Baseball (2-sided) + Tennis (1-sided) yields a
correct 18-game menu, both read back byte-identical to their source `.fds`, existing
games intact. CLI: `fdsstick flash add file.fds ...`.

Notes:
- The `0x03` header bytes 1..3 seen as `01 01 01` for a 1-byte SPI op (e.g. RDSR),
  `02 01 00` for opcode+1 arg, `03 01 00` for opcode+2 args. Interpreting `byte[1]` as
  **number of SPI bytes to clock out** is consistent with every call site; `byte[2]`/
  `byte[3]` role is **[hw?]** (likely read-length / dummy count). **[static/partial]**
- Identify (`FUN_004012c0`) issues `report = [03,01,01,01,0x9F]` then reads 3 bytes =
  SPI JEDEC-ID; the 3rd byte's `(1<<n)` gives flash size in bytes. It also derives PCB
  rev and FW version from other id bytes. **[static]**

### Disk-read stream (`FUN_00402fd0` @ `0x402fd0`) — **[static]**
1. Send `report[0]=0x10` (START). Reset expected sequence `DAT_004382a4=1`.
2. Loop `0x11` (CHUNK): reply length `n`; data = `report[2 .. n-1]` (so `n-2` payload
   bytes), `report[1]` = sequence byte used to detect dropped packets. A full chunk is
   `0xFE` payload bytes ⇒ keep going; a short chunk ⇒ end of disk. Negative ⇒ error.
3. Raw buffer max `0x23F02` bytes.

---

## 3. SPI flash opcodes & primitives — **[static]**

Standard SPI-NOR set, issued via command `0x03`/`0x04`:
- `0x9F` RDID, `0x05` RDSR, `0x01` WRSR, `0x06` WREN, `0x03` READ, `0x02` PAGE-PROGRAM.
- Constants live near `DAT_004271a5`: `06`(WREN) `05`(RDSR) ... `01`(WRSR).
- 256 Mbit parts use 4-byte addressing (Micron: `0xB5/0xB1` read/write ext-addr;
  Winbond: `0x15`). `DAT_004382a6` flag selects 4-byte address mode; addresses are
  emitted big-endian (`addr>>16, >>8, addr` or with an extra high byte).
- Write-enable `FUN_00407420`, poll-until-ready `FUN_00407470`, page-program loop
  `FUN_004079f0`/`FUN_00407890`, write-protect clear in `FUN_004075b0`.
- Page-program (`FUN_00406f20`): `report = [04, nAddrBytes(4|5), dataLen(≤0xFF), 0x03,
  0x02, addrBE...]`, followed by the data payload streamed with the `0x01` read/ack
  primitive in ≤0xFF chunks. **[static]** (exact ack framing **[hw?]**)

---

## 4. FDS codec

### 4.1 CRC-16 (`FUN_00402450` @ `0x402450`) — **[static]**
FDS block CRC. Init accumulator `0x8000`; for each input byte (blocks are CRC'd over
`data + 2` bytes, i.e. two trailing 0x00), fold in `byte<<16` and do 8 iterations of:
`if (acc & 1) acc ^= 0x10810; acc >>= 1;`. Result (low 16 bits) is appended
little-endian after each block. This is the classic Nintendo FDS CRC.

### 4.2 Disk-info magic & sync — **[static]**
- A headerless `.fds` disk-info block begins `01 2A 4E ...` (`0x01`,'*','N' → the
  `\x01*NINTENDO-HVC*` string). Checked in `FUN_004024d0`/`FUN_00403660`.
- fwNES header (`DAT_0042716c`) = `46 44 53 1A` (`"FDS\x1a"`) + disk-count + zero pad
  (16 bytes). Present iff first byte of file is `'F'`.
- 32-sample **bit-sync pattern** the decoder scans for (2-bits/sample domain,
  `DAT_004216d4`):
  `01 00 01 00 00 00 00 00 00 01 02 02 01 00 01 00 00 01 01 02 01 01 01 01 01 01 00 00 01 01 01 00`.

### 4.3 `.fds` → raw disk encoder (`FUN_004024d0` @ `0x4024d0`) — **[static]**
For each block: write `0x80` start-mark, copy block bytes, zero-fill a `0x72`-byte gap,
compute CRC over `len+? ` bytes, append CRC (LE). Block sizes: disk-info `0x38`
(→ stored `0x3A`), file-amount `0x02`, per-file header `0x10`, file-data `size+1`.
Emits "Out of space (%d bytes short), adjust GAP size?" if the target buffer overflows.

### 4.4 raw → `.fds` decoder (`FUN_00402db0` @ `0x402db0`, block reader
`FUN_00402ae0` @ `0x402ae0`) — **[static]**
Operates on the 2-bit-expanded sample stream. Finds the sync pattern, then reads blocks
type 1(0x38)/2(2)/3(0x10)/4(data) each preceded by ≥0x300 zero samples + a `0x01`
start bit; validates each block's CRC (`FUN_00402450` must return 0). Output assembled
into `DAT_004bc804` (0x11000 buffer). For `.fds` output (param 1) the side is padded to
`0xFFDC` = 65500 bytes (standard FDS side size, no header).

### 4.5 Disk-read demodulation (in `FUN_00402fd0`) — **[static]**
Each raw byte from the device is **bit/nibble-reversed**:
`out = ((b & 0x30 | b>>4) >> 2) | ((b & 0x0C | b<<4) << 2)`, then expanded to 2 bits per
sample (4 samples/byte, values 0..3) before block decoding.

### 4.6 Disk-write modulation (`FUN_00403440` @ `0x403440`) — **[static]**
Encoded raw disk is modulated to the on-wire form using nibble LUT `DAT_004219f8`:
`AA AD B6 B5 DA DD D6 D5 6A 6D 76 75 5A 5D 56 55`. Two output bytes per input byte
(low nibble then high nibble), with an extra `|1` inserted to maintain the
run-length/clock rule. Result buffered at `DAT_004bc7d0` and streamed to the RAM
adapter. The exact **write-to-adapter command byte and streaming handshake is [hw?]**
(driven from the write dialog thread; not fully traced).

### 4.7 Game Doctor conversion (`FUN_00403b70` @ `0x403b70`) — **[static, complex]**
Reconstructs a raw bitstream and re-marks gaps/CRC regions to produce Game Doctor
`.A/.B/.C/.S` images ("mark gap", "header at", "crc found" logging). Full but intricate;
lower priority than `.fds`.

---

## 5. High-level operations (host features)

From the dialog/menu handlers:
- **Identify** — `FUN_004012c0`; prints `Opened %s (VID:PID:...:%dM:PCBv%d:FWv%d)`.
- **Read disk** — `FUN_00402fd0`; output format param: 1 `.fds`(multi, fwNES header),
  2 Game Doctor `.S/.A`, 3 raw `.bin`, 4 GD-from-decoded. Multi-disk via "Insert next
  disk" dialog.
- **Write disk to RAM adapter** — `FUN_00408520` → `FUN_00403660` @ `0x403660`
  (reads file, detects FDS/GD/bin, encodes per side with `FUN_004024d0`, modulates with
  `FUN_00403440`, streams to adapter; "Insert next disk" loop for multi-side).
- **Flash slot mgmt / dump** — `FUN_00409430` @ `0x409430` writes `flashdump.bin`
  (reads flash via SPI, plus an on-flash directory `DAT_0043a938`/count `DAT_0043a930`).
  A background thread (`FUN_00404e30`) maintains the game list. **[static, partial]** —
  the on-flash directory record format is not fully decoded and is **[hw?]**.

---

## 6. Open items to confirm against hardware ([hw?])

1. Exact output-report length / whether a leading report-ID byte is required by
   `hid_write` on this device (affects every command's framing).
2. Meaning of `report[2]`/`report[3]` in the `0x03` SPI-transfer header (read-length vs
   dummy bytes).
3. Read-chunk reply framing: confirm data really starts at `report[2]` and the
   sequence-byte semantics.
4. The write-to-RAM-adapter command byte(s) and streaming/ack handshake (§4.6).
5. On-flash slot directory record layout (§5) for flash slot management.
