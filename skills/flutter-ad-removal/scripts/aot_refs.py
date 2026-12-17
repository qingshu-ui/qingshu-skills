#!/usr/bin/env python3
"""Static Dart-AOT pool-reference helper for an arm64 `libapp.so` (no deps).

A Dart AOT function loads a pool entry through the PP register (x27 on arm64):

    add xD, x27, #hi, lsl #12      ; page of the object pool
    ldr xM, [xD, #lo]              ; pool offset = (hi << 12) + lo
    ... or the single-instruction form: ldr xD, [x27, #off]

This script decodes those two patterns straight from the ELF executable
segment, so it does not need a disassembler and — unlike `dae findrefs` in
v0.1.17 — it does not rely on dae's (sometimes empty) annotation table.

Subcommands
-----------
  pool    <libapp.so> <pool_offset>     code sites that load a pool entry
  callers <libapp.so> <target_addr>     direct BL/B sites that call an address

Example (the hex values are illustrative placeholders for a 0x12000-page load):

  $ python aot_refs.py pool decoded/lib/arm64-v8a/libapp.so 0x12340
  # N load site(s) for pool offset 0x12340
  <addr>  add x2, x27, #0x12, lsl #12 ; ldr x2, [x2, #0x340]

  $ python aot_refs.py callers decoded/lib/arm64-v8a/libapp.so 0xENTRY
  # N direct caller(s) of <entry>
  <addr>  bl  <entry>

Where <pool_offset> comes from: `dae pp <bin> <pattern>` or the `[pp+0x…]` entry
that prints a String/List of interest; `dae info` prints the SDK profile, which
determines what class ids (`ImmutableArray` = 91 in Dart 3.9.x profiles) the
renderer knows.

Only AArch64 is handled. Addresses printed are ELF virtual addresses (the same
values `dae disasm` prints). For these libapp.so images the executable segment's
file offset may equal its vaddr; the ELF program headers are used to derive the
instruction address, so always take printed addresses as virtual addresses.
"""
from __future__ import annotations

import argparse
import struct
import sys


def load_segments(data: bytes) -> list[tuple[int, int, int]]:
    """Return (vaddr, file_offset, filesz) for PT_LOAD segments."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not a little-endian ELF64 file")
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = (
            struct.unpack_from("<IIQQQQQQ", data, off)
        )
        if p_type == 1 and p_filesz:
            segs.append((p_vaddr, p_offset, p_filesz))
    if not segs:
        raise ValueError("ELF has no PT_LOAD segments")
    return segs


def iter_insns(data: bytes, segs):
    """Yield (address, word) for every 4-byte aligned word in exec PT_LOADs."""
    for vaddr, off, size in segs:
        for pos in range(0, size - 3, 4):
            word = struct.unpack_from("<I", data, off + pos)[0]
            yield vaddr + pos, word


def exec_segments(data: bytes, segs) -> list[tuple[int, int, int]]:
    """Executable PT_LOADs only: re-derive them from the program headers."""
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    out = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = (
            struct.unpack_from("<IIQQQQQQ", data, off)
        )
        if p_type == 1 and (p_flags & 1) and p_filesz:
            out.append((p_vaddr, p_offset, p_filesz))
    return out or segs


def find_pool_loads(data: bytes, segs, pool_off: int) -> list[tuple[int, str]]:
    insns = list(iter_insns(data, segs))
    hits: list[tuple[int, str]] = []
    for i, (addr, word) in enumerate(insns):
        # --- single-instruction form: ldr xD, [x27, #imm] ---
        if (word & 0xFFC00000) == 0xF9400000:
            imm12 = (word >> 10) & 0xFFF
            rn = (word >> 5) & 31
            rt = word & 31
            # LDR (immediate, unsigned offset) scales imm12 by the access
            # size: 8 bytes for the 64-bit loads used for tagged pointers.
            byte_off = imm12 * 8
            if rn == 27 and byte_off == pool_off:
                hits.append((addr, f"ldr x{rt}, [x27, #{byte_off:#x}]"))
            continue
        # --- two-instruction form: add xR, x27, #hi, lsl #12 ---
        if (word & 0xFFC00000) == 0x91400000:
            imm12 = (word >> 10) & 0xFFF
            rn = (word >> 5) & 31
            rd = word & 31
            if rn != 27 or (imm12 << 12) != (pool_off & ~0xFFF):
                continue
            # look for a matching load from the same base register nearby
            for addr2, word2 in insns[i + 1:i + 6]:
                if (word2 & 0xFFC00000) != 0xF9C00000 and (word2 & 0xFFC00000) != 0xF9400000:
                    # allow non-memory instructions in between, but stop at branches
                    break
                if (word2 & 0xFFC00000) in (0xF9400000, 0xF9C00000):
                    lo = ((word2 >> 10) & 0xFFF) * 8
                    base = (word2 >> 5) & 31
                    rt = word2 & 31
                    if base == rd and ((imm12 << 12) + lo) == pool_off:
                        hits.append(
                            (
                                addr,
                                f"add x{rd}, x27, #{imm12:#x}, lsl #12 ; "
                                f"ldr x{rt}, [x{rd}, #{lo:#x}]",
                            )
                        )
                    break
    return hits


def find_callers(data: bytes, segs, target: int) -> list[tuple[int, str]]:
    hits = []
    for addr, word in iter_insns(data, segs):
        top = word & 0xFC000000
        if top not in (0x94000000, 0x14000000):  # BL / B
            continue
        imm = word & 0x03FFFFFF
        if imm & 0x02000000:
            imm -= 0x04000000
        dst = addr + imm * 4
        if dst == target:
            hits.append((addr, "bl" if top == 0x94000000 else "b"))
    return hits


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pool", help="code sites loading a pool entry")
    p.add_argument("libapp")
    p.add_argument("offset", help="pool byte offset, as printed by dae pp.txt [pp+0x...]")
    c = sub.add_parser("callers", help="direct BL/B callers of an address")
    c.add_argument("libapp")
    c.add_argument("address", help="function/stub entry virtual address, e.g. 0x1234abcd")
    a = ap.parse_args(argv)
    data = open(a.libapp, "rb").read()
    segs = load_segments(data)
    if a.cmd == "pool":
        off = int(a.offset, 0)
        hits = find_pool_loads(data, exec_segments(data, segs), off)
        print(f"# {len(hits)} load site(s) for pool offset {off:#x}")
        for addr, text in hits:
            print(f"{addr:#x}\t{text}")
        return 0 if hits else 1
    target = int(a.address, 0)
    hits = find_callers(data, exec_segments(data, segs), target)
    print(f"# {len(hits)} direct caller(s) of {target:#x}")
    for addr, op in hits:
        print(f"{addr:#x}\t{op}\t{target:#x}")
    return 0 if hits else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
