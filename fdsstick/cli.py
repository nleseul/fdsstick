"""Command-line interface for the cross-platform FDSStick tool.

Primary (flash-management) commands are top-level: ``list``, ``export``, ``add``,
``remove``, ``backup``, ``restore``. Low-level utilities live under ``diag``.
"""

from __future__ import annotations

import argparse
import os
import sys

from . import fdscodec, flashfs
from .device import FdsStick
from .transport import FdsStickError, FdsStickNotFound


# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #
def _fmt_size(n: int) -> str:
    mb = n / (1024 * 1024)
    return f"{mb:.1f} MiB" if mb >= 1 else f"{n / 1024:.0f} KiB"


def _pct(used: int, total: int) -> int:
    return round(used * 100 / total) if total else 0


def _progress(done: int, total: int) -> None:
    pct = (done * 100 // total) if total else 100
    print(f"\r  {pct:3d}% ({_fmt_size(done)}/{_fmt_size(total)})",
          end="", file=sys.stderr, flush=True)


def _confirm(prompt: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        print("error: refusing to proceed without confirmation (use -y).", file=sys.stderr)
        return False
    try:
        return input(f"{prompt} [y/N] ").strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        print()
        return False


def _print_disk_list(dev: FdsStick, advanced: bool) -> None:
    """The single source of truth for rendering the stored-disk list."""
    disks = dev.list_disks()
    used, total = dev.usage()
    print(f"{len(disks)} disk(s) stored — {_fmt_size(used)} / {_fmt_size(total)} "
          f"used ({_pct(used, total)}%), {_fmt_size(total - used)} free")
    print()
    width = max((len(d.name) for d in disks), default=0)
    for d in disks:
        sides = "2-sided" if d.sides == 2 else "1-sided"
        line = f"  {d.index:2d}  {d.name:<{width}}  [{sides}]"
        if advanced:
            code = dev.flash.read(d.addr + 0x111, 4)  # FDS disk-info game name (4 chars)
            code = "".join(chr(c) if 0x20 <= c < 0x7F else "." for c in code)
            line += f"  code={code!r:8}  @0x{d.addr:06X} (sector 0x{d.addr >> 12:03X})"
        print(line)


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def cmd_info(_args) -> int:
    with FdsStick.open() as dev:
        info = dev.identify()
        di = dev.device_info()
        disks = dev.list_disks()
        used, total = dev.usage()
        rel = di.get("release_number")
        print("FDSStick")
        print(f"  Product:      {di.get('product') or '?'}")
        if di.get("serial"):
            print(f"  Serial:       {di['serial']}")
        if rel:
            print(f"  Firmware:     v{rel >> 8}.{rel & 0xFF} (0x{rel:04X})")
        print(f"  Flash:        {info.manufacturer} (JEDEC {info.jedec_id.hex().upper()}), "
              f"{_fmt_size(info.flash_size)}, "
              f"{'4' if info.four_byte_addr else '3'}-byte addressing")
        print(f"  Stored disks: {len(disks)}")
        print(f"  Flash used:   {_fmt_size(used)} / {_fmt_size(total)} "
              f"({_pct(used, total)}%)")
    return 0


def cmd_list(args) -> int:
    with FdsStick.open() as dev:
        dev.identify()
        _print_disk_list(dev, args.advanced)
    return 0


def cmd_export(args) -> int:
    ints, others = [], []
    for t in args.targets:
        try:
            ints.append(int(t, 0))
        except ValueError:
            others.append(t)

    def _dump(dev, index, path):
        fds = dev.export_disk(index)
        with open(path, "wb") as f:
            f.write(fds)
        return path, len(fds)

    with FdsStick.open() as dev:
        dev.identify()
        disks = dev.list_disks()

        if args.all:
            outdir = args.outdir or (others[0] if others else ".")
            os.makedirs(outdir, exist_ok=True)
            for d in disks:
                path, _ = _dump(dev, d.index, os.path.join(outdir, _safe_name(d.name) + ".fds"))
                print(f"  [{d.index:2d}] {path}")
            return 0
        if not ints:
            print("error: give one or more disk indices (see 'list'), or use --all.",
                  file=sys.stderr)
            return 1
        bad = [i for i in ints if not (0 <= i < len(disks))]
        if bad:
            print(f"error: index {bad[0]} out of range (0..{len(disks)-1}).", file=sys.stderr)
            return 1
        # Single disk (default or explicitly named output): one clean "Saved" line.
        if len(ints) == 1 and len(others) <= 1 and not args.outdir:
            out = others[0] if others else _safe_name(disks[ints[0]].name) + ".fds"
            path, n = _dump(dev, ints[0], out)
            print(f"Saved {path} ({_fmt_size(n)}).")
            return 0
        if others:
            print("error: a named output file only works for a single disk; "
                  "use -o DIR for multiple.", file=sys.stderr)
            return 1
        outdir = args.outdir or "."
        os.makedirs(outdir, exist_ok=True)
        for i in sorted(set(ints)):
            path, _ = _dump(dev, i, os.path.join(outdir, _safe_name(disks[i].name) + ".fds"))
            print(f"  [{i:2d}] {path}")
    return 0


def cmd_add(args) -> int:
    items = []
    for path in args.files:
        with open(path, "rb") as f:
            items.append((f.read(), os.path.splitext(os.path.basename(path))[0]))
    with FdsStick.open() as dev:
        dev.identify()
        print(f"Adding {len(items)} disk(s)...", file=sys.stderr)
        for a in dev.add_disks(items):
            print(f"  + {a.name}  [{'2-sided' if a.sides == 2 else '1-sided'}]")
    return 0


def cmd_remove(args) -> int:
    with FdsStick.open() as dev:
        dev.identify()
        disks = dev.list_disks()
        indices = sorted(set(args.index))
        bad = [i for i in indices if not (0 <= i < len(disks))]
        if bad:
            print(f"error: index {bad[0]} out of range (0..{len(disks)-1}).", file=sys.stderr)
            return 1
        targets = [disks[i] for i in indices]
        what = "Erase and remove" if args.wipe else "Remove"
        if len(targets) == 1:
            prompt = f"{what} [{indices[0]}] \"{targets[0].name}\"?"
        else:
            names = "".join(f"\n    [{i}] {disks[i].name}" for i in indices)
            prompt = f"{what} these {len(targets)} disks?{names}\nProceed?"
        if not _confirm(prompt, args.yes):
            print("Cancelled.")
            return 0
        dev.remove_disks(indices, wipe=args.wipe)
        suffix = " (data wiped)" if args.wipe else ""
        print(f"Removed {len(targets)} disk(s){suffix}.")
    return 0


def cmd_backup(args) -> int:
    with FdsStick.open() as dev:
        dev.identify()
        print("Backing up flash...", file=sys.stderr)
        data = dev.backup(progress=_progress)
        print(file=sys.stderr)
        with open(args.output, "wb") as f:
            f.write(data)
        print(f"Saved {args.output} ({_fmt_size(len(data))}).")
    return 0


def cmd_restore(args) -> int:
    with open(args.input, "rb") as f:
        data = f.read()
    with FdsStick.open() as dev:
        dev.identify()
        if not _confirm(f"Restore {_fmt_size(len(data))} from \"{args.input}\", "
                        f"overwriting current disks?", args.yes):
            print("Cancelled.")
            return 0
        print("Restoring...", file=sys.stderr)
        dev.restore(data, progress=_progress)
        print(file=sys.stderr)
        print(f"Restored {_fmt_size(len(data))}.")
    return 0


class _KeyReader:
    """Non-blocking single-key reader (cbreak on POSIX, msvcrt on Windows)."""

    def __init__(self):
        self.mode = None
        try:
            import sys
            if not sys.stdin.isatty():
                return
            import termios, tty
            self.fd = sys.stdin.fileno()
            self._termios = termios
            self._old = termios.tcgetattr(self.fd)
            tty.setcbreak(self.fd)
            self.mode = "posix"
        except Exception:
            try:
                import msvcrt  # noqa: F401
                self.mode = "win"
            except Exception:
                self.mode = None

    def get(self):
        import sys
        if self.mode == "posix":
            import select
            if select.select([sys.stdin], [], [], 0)[0]:
                return sys.stdin.read(1)
        elif self.mode == "win":
            import msvcrt
            if msvcrt.kbhit():
                return msvcrt.getwch()
        return None

    def close(self):
        if self.mode == "posix":
            self._termios.tcsetattr(self.fd, self._termios.TCSADRAIN, self._old)


def _write_atomic(path, data):
    """Write ``data`` to ``path`` via a temp file + rename, so an interrupted write
    can't leave a truncated/corrupt file."""
    import tempfile
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=folder, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _persist_side(fds_buf, side_idx, built_side, out_path):
    """Bit-decode a written built-side into ``fds_buf`` (accumulating across sides) and
    write the updated image to ``out_path``. Returns True on success."""
    decoded = fdscodec.decode_built_bitstream(built_side)
    if decoded is None:
        return False
    body_off = 16 if bytes(fds_buf[:4]) == fdscodec.FWNES_MAGIC else 0
    lo = body_off + side_idx * fdscodec.FDS_SIDE_SIZE
    fds_buf[lo:lo + fdscodec.FDS_SIDE_SIZE] = decoded[:fdscodec.FDS_SIDE_SIZE].ljust(
        fdscodec.FDS_SIDE_SIZE, b"\x00")
    _write_atomic(out_path, bytes(fds_buf))
    return True


def cmd_play(args) -> int:
    import time
    from . import transport
    with open(args.file, "rb") as f:
        fds_data = f.read()
    try:
        # Mutable per-side feed buffers; writes are overlaid here so read-back verifies.
        feed = [bytearray(fdscodec.build_side(s)) for s in fdscodec.split_sides(fds_data)]
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    name = os.path.basename(args.file)
    fds_buf = bytearray(fds_data)   # accumulates in-game saves across sides

    with FdsStick.open() as dev:
        dev.identify()
        t = dev.t
        cur = min(args.side, len(feed) - 1)
        multi = len(feed) > 1
        controls = "[e]ject, [i]nsert, [q]uit"
        if multi:
            controls = "[n]ext side, [p]rev side, " + controls
        print(f"Playing {name} ({len(feed)} side(s)), inserting side {cur}.")
        print(f"  Controls: {controls}."
              + ("  Press [n]/[p] when the game asks you to turn the disk." if multi else ""))
        kb = _KeyReader()
        pos, reading, inserted, saved, writing = 0, False, False, False, False
        _save_seq = [0]

        def insert(side):
            nonlocal cur, pos, reading, inserted
            cur = side
            t.emu_insert(True)
            inserted, pos, reading = True, 0, False
            print(f"  inserted side {cur}", flush=True)

        def eject():
            nonlocal inserted, reading
            t.emu_insert(False)
            inserted, reading = False, False
            print("  ejected", flush=True)

        def flip(delta):
            # FDS software needs a real eject -> insert transition to see a side change.
            eject()
            time.sleep(0.4)
            insert((cur + delta) % len(feed))

        insert(cur)
        try:
            while True:
                k = kb.get()
                if k in ("q", "\x03"):
                    break
                elif k == "e":
                    eject()
                elif k == "i" and not inserted:
                    insert(cur)
                elif k == "n" and multi:
                    flip(1)
                elif k == "p" and multi:
                    flip(-1)

                if not inserted:
                    time.sleep(0.02)
                    continue
                st = t.emu_state()
                if st & transport.EMU_STATE_WRITE:
                    writing = True
                    if not saved:
                        dmap = t.emu_dirty_map()
                        pages = [p for p in range(1, 256) if dmap[p >> 3] & (1 << (p & 7))]
                        # The device positions writes at build_side offsets: emu page P
                        # -> feed offset (P-1)*0x100. Overlay them so the read-back verify
                        # matches (fixes ERR.26). Read only the dirty pages (short window).
                        for p in pages:
                            off = (p - 1) * 0x100
                            if off + 0x100 > len(feed[cur]):
                                feed[cur].extend(b"\x00" * (off + 0x100 - len(feed[cur])))
                            feed[cur][off:off + 0x100] = t.emu_read_buffer(p * 0x100, 0x100)
                        print(f"  save: {len(pages)} page(s) written back to the emulated "
                              f"disk (in-session)", flush=True)
                        saved = True
                    time.sleep(0.01)
                    continue
                if writing:
                    # Falling edge of the write: it has settled. Re-read the dirty pages,
                    # overlay them, and persist the decoded side back into the .fds.
                    writing = False
                    dmap = t.emu_dirty_map()
                    pages = [p for p in range(1, 256) if dmap[p >> 3] & (1 << (p & 7))]
                    for p in pages:
                        off = (p - 1) * 0x100
                        if off + 0x100 > len(feed[cur]):
                            feed[cur].extend(b"\x00" * (off + 0x100 - len(feed[cur])))
                        feed[cur][off:off + 0x100] = t.emu_read_buffer(p * 0x100, 0x100)
                    if args.dump_saves:
                        with open(f"{name}.settled{_save_seq[0]}.bin", "wb") as f:
                            f.write(t.emu_read_buffer(0, 0x10000))
                        with open(f"{name}.settled{_save_seq[0]}.map", "wb") as f:
                            f.write(dmap)
                        _save_seq[0] += 1
                    ok = _persist_side(fds_buf, cur, bytes(feed[cur]), args.file)
                    print(f"  save written to {name}" if ok
                          else "  save decode failed (not written)", flush=True)
                saved = False
                now = bool(st & transport.EMU_STATE_READ)
                if now and not reading:
                    pos = 0
                    print(f"  reading side {cur}...", flush=True)
                reading = now
                if now:
                    chunk = feed[cur][pos:pos + 0x100]
                    if not chunk:            # spin the disk: loop back to the start
                        pos, chunk = 0, bytes(feed[cur][:0x100])
                    if t.emu_feed(chunk):
                        pos += 0x100
                else:
                    time.sleep(0.005)
        except KeyboardInterrupt:
            pass
        finally:
            if inserted:
                t.emu_insert(False)
            kb.close()
            print("\nEjected.")
    return 0


def cmd_eject(_args) -> int:
    with FdsStick.open() as dev:
        dev.identify()
        dev.t.emu_insert(False)
        print("Ejected.")
    return 0


def cmd_diag_read(args) -> int:
    with FdsStick.open() as dev:
        dev.identify()
        data = dev.flash.read(args.addr, args.length)
        with open(args.output, "wb") as f:
            f.write(data)
        print(f"Saved {args.output} ({len(data)} bytes) from 0x{args.addr:X}.")
    return 0


def cmd_diag_encode(args) -> int:
    with open(args.input, "rb") as f:
        fds_data = f.read()
    try:
        sides = [fdscodec.build_side(s) for s in fdscodec.split_sides(fds_data)]
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    for i, s in enumerate(sides):
        out = f"{args.input}.side{i}.bin"
        with open(out, "wb") as f:
            f.write(s)
        print(f"Wrote {out} ({len(s)} bytes).")
    return 0


def _safe_name(name: str) -> str:
    return "".join(c if c.isalnum() or c in " -_()[].," else "_" for c in name).strip()


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fdsstick", description="Cross-platform FDSStick tool.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info", help="Show device and flash information.").set_defaults(func=cmd_info)

    pl = sub.add_parser("list", help="List disk images stored in flash.")
    pl.add_argument("-a", "--advanced", action="store_true",
                    help="Show flash addresses and sectors.")
    pl.set_defaults(func=cmd_list)

    pe = sub.add_parser("export", help="Export stored disk image(s) as .fds.")
    pe.add_argument("targets", nargs="*", default=[],
                    help="Disk index/indices (see 'list'); one index may be followed "
                         "by an output .fds filename.")
    pe.add_argument("-o", "--outdir", default=None,
                    help="Directory to write into (for multiple disks or --all).")
    pe.add_argument("--all", action="store_true", help="Export every stored disk.")
    pe.set_defaults(func=cmd_export)

    pa = sub.add_parser("add", help="Write .fds image(s) to flash and add to the boot menu.")
    pa.add_argument("files", nargs="+")
    pa.set_defaults(func=cmd_add)

    pp = sub.add_parser("play", help="Play a .fds live from the PC via the RAM adapter.")
    pp.add_argument("file")
    pp.add_argument("--side", type=int, default=0, help="Side to insert first (default 0).")
    pp.add_argument("--dump-saves", action="store_true",
                    help="Diagnostic: dump each write's emulation buffer + dirty map to files.")
    pp.set_defaults(func=cmd_play)

    sub.add_parser("eject", help="Eject the emulated disk (clears a stuck play session).") \
        .set_defaults(func=cmd_eject)

    pr = sub.add_parser("remove", help="Remove stored disk(s) from the boot menu.")
    pr.add_argument("index", type=int, nargs="+", help="Disk index/indices (see 'list').")
    pr.add_argument("--wipe", action="store_true", help="Also erase the disks' flash blocks.")
    pr.add_argument("-y", "--yes", action="store_true", help="Skip the confirmation prompt.")
    pr.set_defaults(func=cmd_remove)

    pb = sub.add_parser("backup", help="Back up the stored disks + menu to a file.")
    pb.add_argument("output")
    pb.set_defaults(func=cmd_backup)

    ps = sub.add_parser("restore", help="Restore a backup file to flash (overwrites).")
    ps.add_argument("input")
    ps.add_argument("-y", "--yes", action="store_true", help="Skip the confirmation prompt.")
    ps.set_defaults(func=cmd_restore)

    pd = sub.add_parser("diag", help="Low-level diagnostic utilities.")
    dsub = pd.add_subparsers(dest="diag_cmd", required=True)
    dr = dsub.add_parser("read", help="Read a raw flash range to a file.")
    dr.add_argument("addr", type=lambda x: int(x, 0))
    dr.add_argument("length", type=lambda x: int(x, 0))
    dr.add_argument("output")
    dr.set_defaults(func=cmd_diag_read)
    de = dsub.add_parser("encode", help="Offline: encode a .fds to its built byte stream(s).")
    de.add_argument("input")
    de.set_defaults(func=cmd_diag_encode)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FdsStickNotFound:
        print("error: FDSStick not found (is it connected?).", file=sys.stderr)
        return 2
    except FdsStickError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
