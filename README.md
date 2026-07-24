# fdsstick — cross-platform FDSStick tool

A clean-room, cross-platform (Linux/macOS/Windows) command-line reimplementation of
the Windows-only `FDSStick_20160926.exe`, for the **FDSStick** — a USB Famicom Disk
System emulator / disk reader.

The USB protocol was reverse-engineered from the original binary; see
[`PROTOCOL.md`](PROTOCOL.md) for the full wire-protocol notes with source addresses.

## Status

Reverse-engineered from the binary and **validated against a real FDSStick** (Winbond
W25Q256, 16 stored disks).

| Area | Status |
|------|--------|
| Device identify (JEDEC id, size, 4-byte mode) | ✅ working on hardware |
| HID feature-report transport, SPI + bulk flash read | ✅ working on hardware |
| List stored disks (`flash list`) | ✅ working — matches the device's boot menu |
| Export stored disks → `.fds` (`flash export`) | ✅ working — all 16 disks, every block CRC validates |
| Full flash backup (`flash backup`) | ✅ working |
| FDS CRC-16 / block parse / build | ✅ unit-tested offline |
| Flash erase + page-program primitives | ✅ validated on hardware (round-trip) |
| Add a disk image to flash + boot menu (`flash add`) | ✅ validated on hardware (Baseball + Tennis; read back == originals) |
| Remove a disk from the menu, optional `--wipe` (`flash remove`) | ✅ validated offline vs. device snapshot + unit tests (uses hw-proven primitives) |
| Play a disk live from the PC (`play`) | ✅ validated on hardware (boot, run, multi-side flip, saves) |
| Persist in-game saves back to a `.fds` | ✅ validated end-to-end (Zelda saves written back into the played `.fds` in place) |
| Read a physical disk via the RAM adapter | 🚧 implemented from analysis; needs a disk in the adapter to validate |

The USB channel is **HID feature reports** (report id = command); see `PROTOCOL.md` for
the full protocol and the decoded on-flash storage/directory format.

## Install

```sh
pip install -e .          # pulls in hidapi
```

On Linux you may need the hidapi system library and a udev rule granting access to
USB VID `16d0` PID `0aaa`.

## Usage

Managing the disk images stored in internal flash — the main workflow:

```sh
fdsstick info                     # device + flash info (firmware, size, usage, ...)
fdsstick list                     # list stored disks (add -a/--advanced for addresses)
fdsstick export 4                 # export disk 4 to <name>.fds
fdsstick export 4 out.fds         # ...to a specific file
fdsstick export 4 7 9 -o ./dumps  # export several disks into a directory
fdsstick export --all ./dumps     # export every stored disk into a directory
fdsstick play game.fds            # play live from the PC (in-game saves persist to game.fds)
fdsstick eject                    # eject the emulated disk (clear a stuck play session)
fdsstick add game.fds ...         # write disk image(s) to flash + boot menu (globs work)
fdsstick remove 4                 # remove disk 4 from the menu (prompts; -y to skip)
fdsstick remove 4 7 9 --wipe      # remove several at once, erasing their blocks
fdsstick backup fds.bin           # snapshot all stored disks + menu to a file
fdsstick restore fds.bin          # restore a backup (prompts; -y to skip)
```

Low-level utilities live under `diag`:

```sh
fdsstick diag read 0x10000 0x200 out.bin   # raw flash read
fdsstick diag encode game.fds              # offline: encode .fds to its built stream(s)
```

## Layout

- `fdsstick/transport.py` — HID feature-report command channel (PROTOCOL.md §1-3).
- `fdsstick/flash.py` — SPI-NOR read / erase / page-program.
- `fdsstick/fdscodec.py` — pure CRC / block / build / decode (no I/O).
- `fdsstick/flashfs.py` — on-flash directory, disk export, add/remove, backup/restore.
- `fdsstick/device.py` — high-level device operations.
- `fdsstick/cli.py` — argparse CLI.
- `tests/` — offline tests: CRC, codec + write/remove round-trips, golden HID reports.

## Testing

```sh
pip install -e '.[test]'
pytest -q
```
