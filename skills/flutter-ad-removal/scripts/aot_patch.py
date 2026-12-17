#!/usr/bin/env python3
"""Apply one equal-length in-place byte patch to a libapp.so, with guards.

Dart AOT code patches must keep every instruction the same size (4 bytes) and
must not move data: the snapshot is full of PC-relative pool offsets and
function entry tables that are not relocated by Android.

This helper makes the edit auditable:

  * <expected> must equal the bytes currently at the offset (no accidental
    double-apply, no wrong ABI);
  * old and new must be the same length;
  * a dry run is the default; pass --apply to write;
  * before/after md5 and size are printed.

Example (offset and bytes are for one specific target only — replace them):

  python aot_patch.py decoded/lib/arm64-v8a/libapp.so <file_offset> \
      <old_bytes_hex> <new_bytes_hex> --apply

The offset is a FILE offset in the on-disk libapp.so (convert a virtual address
from `dae disasm` / objdump through the ELF program headers first, unless you
have confirmed segment offset == vaddr). The tool says nothing about whether the
new code is semantically right; re-disassemble the patched word to check the
mnemonic matches what you intended, then test on a device. Final judge is the
emulator.
"""
from __future__ import annotations

import argparse
import hashlib
import sys


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("libapp")
    ap.add_argument("offset", help="file offset in libapp.so, e.g. 0x1234abcd")
    ap.add_argument("expected", help="current bytes in hex, e.g. 030080d2")
    ap.add_argument("new", help="replacement bytes in hex, same length")
    ap.add_argument("--apply", action="store_true", help="write the change (default: dry run)")
    a = ap.parse_args(argv)

    offset = int(a.offset, 0)
    expected = bytes.fromhex(a.expected.replace(" ", ""))
    new = bytes.fromhex(a.new.replace(" ", ""))
    if len(expected) != len(new):
        print("error: expected and new must be the same length (equal-length patch)", file=sys.stderr)
        return 2

    data = open(a.libapp, "rb").read()
    if offset + len(expected) > len(data):
        print("error: offset past end of file", file=sys.stderr)
        return 2
    current = data[offset:offset + len(expected)]
    if current != expected:
        print(
            f"error: bytes at {offset:#x} are {current.hex()}, expected {expected.hex()}; refusing to patch",
            file=sys.stderr,
        )
        return 2

    print(f"file: {a.libapp}")
    print(f"offset {offset:#x}: {expected.hex()} -> {new.hex()}  ({len(new)} byte(s))")
    print(f"before md5: {hashlib.md5(data).hexdigest()}  size {len(data)}")
    if not a.apply:
        print("dry run - nothing written; pass --apply to write")
        return 0
    patched = data[:offset] + new + data[offset + len(new):]
    with open(a.libapp, "wb") as f:
        f.write(patched)
    print(f"after  md5: {hashlib.md5(patched).hexdigest()}  size {len(patched)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
