# Building a research `dae` that prints `ImmutableArray` elements (Windows)

Needed only when a const string list is hidden: dae decodes `array_elements` for
the `ImmutableArray` class id (91 in Dart 3.9.x profiles) but its text renderer
prints elements only for cid 89/90. Adding the class id makes `pp.txt` / `dae pp`
show the contents.

This is a *research build*; the upstream release binary is left untouched.

## 1. Source patch

In `src/export/ppobjs.rs` (v0.1.17), two `matches!`:

```rust
// describe_into (around line 199)
Some(89) | Some(90) => { ... }            ->  Some(89) | Some(90) | Some(91) => { ... }
// field_into (around line 354)
if matches!(cid, Some(89) | Some(90)) {   ->  if matches!(cid, Some(89) | Some(90) | Some(91)) {
```

Confirm the class id from the matched profile (`class_id_names` in
`profiles/sdk/<matched>.json`): it is version-dependent. The profile's
`cluster_layouts.<cid>` should have `"store": "array_elements"` — the data is
already parsed, only rendering was missing. `dae info` on the target prints
which profile matched.

## 2. Toolchain (the part that costs time on a fresh Windows box)

These are generic Windows workarounds, not requirements; use whatever compiler
setup you already have.

- No VS Build Tools → the MSVC Rust target cannot link. Install Rust with the
  **GNU** target: `rustup-init.exe -y --profile minimal --default-toolchain
  stable-x86_64-pc-windows-gnu --no-modify-path` with `CARGO_HOME` /
  `RUSTUP_HOME` under your tools dir. If the default `static.rust-lang.org`
  download stalls, a mirror works: set `RUSTUP_DIST_SERVER` / `RUSTUP_UPDATE_ROOT`
  to e.g. `https://rsproxy.cn` and `https://rsproxy.cn/rustup`.
- If Cargo's own HTTPS fails (Windows schannel: `SEC_E_NO_CREDENTIALS`),
  fetch the crates listed in `Cargo.lock` with Python `urllib` from
  `https://static.crates.io/crates/<name>/<name>-<version>.crate`, verify the
  SHA256 against the lock, extract to `vendor/<name>-<version>`, and write
  `.cargo-checksum.json` (`{"files":{...sha256...},"package":<lock checksum>}`).
  Point `$CARGO_HOME/config.toml` at it: `[source.crates-io]
  replace-with="vendored-sources"` and `[source.vendored-sources] directory="..."`,
  then `cargo build --offline`.
- `libmimalloc-sys` and `capstone-sys` need a C compiler (clang) for their build
  scripts. For this research use they are unnecessary: remove the
  `#[global_allocator] static ALLOC: mimalloc::MiMalloc` lines from `src/main.rs`,
  delete the `mimalloc = "0.1"` dependency and set `default = []` (no `asm`).
  Without capstone, `dae disasm` still works (its annotations come from dae's own
  decoder, not capstone); `dae findrefs` reports "this build has no
  disassembler". Alternatively install a C compiler and keep the features.
- GNU target link failures with `dlltool.exe` CreateProcess and missing MinGW
  libraries: the libraries exist inside the toolchain but not on PATH:
  `<toolchain>/lib/rustlib/x86_64-pc-windows-gnu/bin/self-contained`
  (dlltool.exe, ld.exe) and `.../lib/self-contained` (libadvapi32.a,
  libmingwex.a, ...). Put both on PATH / `LIBRARY_PATH`. The bundled `dlltool`
  still failed to spawn; replacing `bin/self-contained/dlltool.exe` with the
  Android NDK's `llvm-dlltool.exe` (same CLI: `-d … -D … -l … -m i386:x86-64
  -f --64 …`) made the build link.
- Result: `target/x86_64-pc-windows-gnu/release/dae.exe` (~6 MB, no capstone).
  `dae <libapp.so> out/` then prints the lists. Keep the upstream release binary
  for anything the research build lacks.

## 3. What the patched dump gives

A `[pp+0x…] List(N) ["…", …]` entry for the array. Feed that offset to
`scripts/aot_refs.py pool libapp.so 0x…` to get the single loader site and
continue with the stub containing it.

## 4. Reading `dae` output safely

- `functions.txt`: `<addr>\t<lib>\t<class>\t<name>` for named functions.
- `stubs.txt`: instruction-table entries not referenced by any named Function —
  many real closures live here and can still be `dae disasm`'d by address.
- `pp.txt`: `[pp+0x…] <kind>: <value>`; the `pp+` offset is what `aot_refs.py pool`
  takes (a pool **byte offset**, not a file offset — the pool base varies per
  function/thread).
- `dae disasm <addr>` prints annotations like `r2 = pp[0xc2e]` whose index is
  **not** the same numbering as the `[pp+0x…]` values in `pp.txt`. Ignore that index and
  compute the pool byte offset from the immediates: `(hi << 12) + lo*8` for the
  `add xD, x27, #hi, lsl #12; ldr xM, [xD, #lo]` form (lo is scaled by 8). That
  value is what `pp.txt` and `aot_refs.py pool` use.
- `dae info` reports the instructions base. The instruction table starts at the
  `.rodata` rodata offset; entries are `{pc_offset, stack_map_offset}`. It is
  metadata, not an object pool.
