---
name: flutter-ad-removal
description: Remove ads from a Flutter Android APK end to end — rewriting Dart AOT code, freezing bundled ad assets, and rebuilding/re-signing the APK — including collapsing the blank placeholder an ad slot leaves behind. Use this skill whenever the user wants to strip ads or sponsored slots from a Flutter app (libapp.so / libflutter.so present), asks why blocking the ad API or making the fallback image transparent still leaves an empty grey box, wants to patch Dart AOT or libapp.so code back to a real signed APK, or asks whether a native-Android trick such as "set the ad view's width and height to 0" works for Flutter. Also use for "just turn off the ad banner", "no-root ad-free rebuild", "ad placeholder won't go away", or any Flutter APK where the leftover reserved space is as annoying as the ad itself.
---

# Flutter Ad Removal (Dart AOT, Android)

Scope: only apply this to an APK you own or are explicitly authorized to modify
(your own app, an app whose licence permits modification, a research target you
are allowed to test). Patches change the app; they are not a way around a
developer's or platform's terms. Test on a disposable emulator, never on someone
else's phone or account.

## The core insight

In a Flutter release the UI is Dart compiled ahead of time into `libapp.so`.
There is no `AdView` in `res/layout/*.xml`; the whole page is one engine surface.
So "disable the ad layout's width/height" does **not** transfer: the ad slot is a
widget built by Dart code, and its height is whatever that code decides.

That has a practical consequence most guides miss:

> **Stopping the ad source is only half the job.** The ad slot keeps rendering its
> empty/fallback state at full size. Removing the ad content without touching the
> widget leaves a blank card (or transparent hole) that looks broken.

A complete ad removal therefore has three layers. Do them in order, and only if the
earlier layer cannot fully remove a visible ad:

1. **Source** — stop the ad data/asset reaching the widget (endpoint rewrite,
   bundled asset replacement). Removes the ad **content**.
2. **Asset fallback** — replace the bundled placeholder images. Often still
   leaves the reserved box; sometimes worse (missing asset → a load-error
   placeholder is shown).
3. **Dart AOT code** — edit the widget/AOT logic so the slot is not built or has
   zero height. This is what actually **collapses** the placeholder.

End with a signed APK that is verified on a device; a code patch that has only been
read statically is a hypothesis, not a result.

## First, read the target

- Framework: the APK contains `lib/<abi>/libapp.so` plus `libflutter.so` → Flutter.
  Note which ABIs are shipped; every ABI you keep needs its own patch. arm64
  (`arm64-v8a`) is the common case and the one the arm64 tooling here targets;
  x86_64 layouts differ (no `x27` PP register) — do not translate encodings.
- Snapshot: `dae info libapp.so` prints the Dart SDK profile it matched, the
  instructions base, instruction-table entry count and libraries/classes/functions/
  strings. A version-hash match is good but still marked "unverified"; trust your
  own observations when they disagree.
- Pointers are compressed in these builds (`compressed-pointers` feature), so an
  object reference is a 32-bit offset, not an address. The mapping between file
  offsets and virtual addresses comes from the ELF program headers; never assume
  they are equal (in some releases the executable segment has file offset ==
  vaddr, in others it does not). Convert through the headers every time.
- Keep an untouched copy of `libapp.so` and the original APK. Work on a decoded
  apktool tree. The paths below use `$WORK/` for whatever directory you choose;
  the scripts are pure Python 3 standard library.

## Workflow

### Step 0 — decide the target layer

- Only asked to stop the network ad? DNS/hosts blocking or an endpoint rewrite may
  be enough; it is the cheapest change and the easiest to revert. Try it first.
- Ads still visible from assets or a hard-coded endpoint? Layer 1/2.
- "The blank card/placeholder remains" or "the app still reserves the banner
  area when the API returns empty"? Layer 3 is mandatory. An empty list / 404 /
  `{"code":100}` response does not imply the widget disappears — a fallback
  branch usually fills it.

### Step 1 — Layer 1: stop the ad source

- Find ad routes by scanning the snapshot strings: `strings -el` for UTF-16
  literals, plain ASCII for `/api/...`; or `dae strings libapp.so`. Rewrite an
  equal-length path in `libapp.so` so the server returns 404 (change characters
  only, keep the byte length identical). Check the occurrence count: rewrite
  exactly the occurrences you verified.
- Replace bundled ad art (`assets/flutter_assets/...`) in place, same names.
  Asset formats can lie about the extension (WebP named `.jpg` happens); Flutter
  sniffs the content, so a valid image of any supported format works.
- Verify with traffic/logcat, not just the byte change. The placeholder will
  probably survive — that is expected, continue to Step 2/3.

### Step 2 — Layer 2: bundled fallback assets

Replace the fallback images the app uses when an ad slot has no data (find them
in the assets listing or the pool/string dump; names vary) with 1×1 transparent
PNGs. This is **defence in depth**, not the fix: a transparent image
keeps whatever layout height the widget gives it. Zero-byte or missing files
usually make the app show a load-error placeholder, which is worse. Do not stop
here.

### Step 3 — Layer 3: find and patch the Dart AOT code

The core difficulty is mapping a **pool entry** (string or list) to the code that
uses it and then to the widget that shows it. Use `dae` (https://github.com/ejfkdev/dae,
MIT; `dae <libapp.so> <out>`, `dae decompile`, `dae disasm <addr>`, `dae pp <bin> <pattern>`)
and the two scripts in this skill.

1. Run `dae <libapp.so> <outdir>` and `dae decompile ...` (or `dae functions`,
   `dae pp`, `dae strings`). Note the **instructions base** and table count.
2. Find the ad asset/route literal in the pool dump (`outdir/text/pp.txt`). If it
   is a string, `dae findrefs` or `scripts/aot_refs.py pool libapp.so 0xOFFSET`
   gives the code site loading it. If it sits inside an array or map, the strings
   may not appear in `findrefs` at all; see "Arrays hide literals" below.
3. Disassemble around that site. `dae disasm` only accepts function or stub entry
   points, not arbitrary interior addresses; for interior addresses use
   `llvm-objdump -D --start-address=... --stop-address=...` (from the Android NDK)
   on the file with the start address mapped through the ELF headers.
4. Identify the stub/closure that builds the fallback (often it copies a constant
   list into a growable list). `dae functions` names the enclosing closure;
   `scripts/aot_refs.py callers libapp.so 0xADDR` finds direct `BL` callers.
   Follow callers until you reach something that names the ad position or route
   (e.g. a pool entry that is an ad-position string) so you know the stub is on
   the ad path and not an unrelated list builder.
5. Choose the **smallest semantic patch** — usually one equal-length instruction:
   make a loop run zero times (start the index at the array length), an empty-list
   branch return an empty list, or a sized widget collapse. Keep every branch
   target, pool offset and table entry intact; never move code.
6. Apply with `scripts/aot_patch.py <libapp.so> <file_offset> <old_hex> <new_hex>`
   (it checks the old bytes, enforces equal length, dry-runs by default; pass
   `--apply` to write). Keep a record of offset, old bytes, new bytes.
   **Re-disassemble the patched site and read the mnemonic**: it must be the
   instruction you intended. Opcode recipes in notes are easy to mis-transcribe
   and a wrong register can still "work" by luck. Concretely, a real patch that
   was meant to be "`movz x3, #2`" was written down as bytes that decode to
   `movz x2, #0`; the loop only ended because the overwritten x2 was reloaded
   and the loop consumed a stale value in x3. The actual `movz x3, #2` encoding
   is `43 00 80 d2` (word `0xD2800043`), not `02 00 80 d2`. Always decode the
   word yourself (`dae disasm`/`llvm-objdump -D`) instead of trusting notes.
7. Rebuild, zipalign, sign, install, verify on device (Step 4).

**Do not guess.** If the function or the semantic effect is unknown, keep
investigating. A blind byte flip in AOT code may crash the app or silently break
an unrelated feature.

#### Reading a Dart AOT stub (practical notes)

- On arm64, `x27` (PP) is the current function's object pool. Pool loads come as
  `add xD, x27, #hi, lsl #12; ldr xM, [xD, #lo]` or `ldr xD, [x27, #off]`.
  The pool byte offset is `(hi << 12) + lo`, where `lo` is the **scaled** imm12
  (×8 for 64-bit loads). `scripts/aot_refs.py pool` decodes both forms and
  accepts the offset in bytes as `pp.txt` prints it. (Other architectures and
  other register allocations exist; disassemble before assuming.)
- `dae disasm` annotates pool values (e.g. `r2 = pp[0xc2e]`). Its bracket index
  is a different numbering from the `[pp+0x…]` values in `pp.txt` — compute the byte
  offset from the instruction immediates as above; do not copy that bracketed
  number into `pp.txt`.
- A function may be absent from `functions.txt` (an unnamed stub) yet still be
  reachable through `dae disasm <address>` and the instruction table. The
  instruction-table region in `.rodata` is **not** an object-reference table:
  each 8-byte entry is `{pc_offset, stack_map_offset}` (Dart
  `InstructionsTable::DataEntry`). Do not treat its second column as a string
  pointer: it points into the stack-map payload, and numeric agreement with a
  string's address is a coincidence.
- `instructions_base + pc_offset` is the entry address of an instruction-table
  entry. `dae info` prints `instructions base`.

#### Arrays hide literals from `findrefs`

If a const string array is an `ImmutableArray` (in the Dart 3.9.x profile cid 91;
`Array` is cid 90 — verify in `class_id_names` of the matched profile: the cid
numbering is version-dependent), dae may decode its elements into
`array_elements` but its text renderer (v0.1.17) only prints elements for cid
89/90. `arrays.txt`/`pp.txt` then show a bare `ImmutableArray` with no content —
the tell. Rebuild dae with the `ImmutableArray` cid added to the two `matches!`
in `src/export/ppobjs.rs`; `pp.txt` then shows `List(N) ["…", …]` and you get a
`pp+0x…` pool offset to search with `aot_refs.py`. Rebuilding a Rust tool is a
side quest: `references/dae-research-build.md` has the Windows/toolchain notes,
including how to build without a C compiler and how to vendor crates offline.

### Step 4 — rebuild, sign, install, verify (non-negotiable)

Use `apktool b <decoded> -o unsigned.apk` → `zipalign -p -f 4` → `apksigner sign`
with a keystore you own; verify with `apksigner verify --verbose` (v2/v3 true)
and `zipalign -c -p 4`. Install with `adb install -r` only if the patched APK
uses the **same** signing key as what is already on the device; a different key
requires uninstall (which clears app data and login). Never overwrite the user's
real phone build — target an emulator or a backup.

Then actually look:

- cold start, wait past any splash, dismiss **server announcement/notice dialogs**
  (they are not ads) with a tap, take a screenshot;
- confirm the placeholder area is gone by comparing where the page content
  starts before and after (e.g. the top of the feed / icons move up by the old
  card's height), and that content still loads;
- scroll and check the header, tabs, and navigation still look right;
- logcat: only expected API errors (e.g. the 404 from a rewritten endpoint), no
  `FATAL EXCEPTION`.

**Report any regression introduced by the patch** (see "What can go wrong").
Do not claim success only from a static patch; do not claim "ads removed" while
the placeholder is still visible.

## What can go wrong

| Mistake | Symptom | Avoid / fix |
|---|---|---|
| Assume native layout edits apply to a Flutter ad | Looking for an XML ad view that does not exist; resizing the Flutter host blanks the whole app | The ad is a Dart widget: patch the AOT logic or the source instead |
| Treat `.rodata` pointer pairs beside strings as object references | Wrong "code" targets, dead end | That region is the instructions table (`{pc_offset, stack_map_offset}`); use object pool/array decode instead |
| Trust `dae findrefs` returning 0 for a string that clearly exists | Miss the real reference | It only matches standalone pool string entries; scan pool loads with `aot_refs.py` and patch the array rendering |
| Use `llvm-objdump -d` on `.text` | Listing can contain only raw words, no mnemonics | Use `-D` (forces disassembly) or `dae disasm` at a function/stub entry |
| Reuse a `dae disasm` offset from the wrong start | Disassembly seems unrelated | Disassemble from the function/stub entry, or objdump for interior addresses |
| Transcribe an opcode from notes without decoding it | Patch "works" by luck or corrupts an unrelated register | Disassemble the patched word and check the mnemonic; verify with a control run |
| Patch the fallback image to transparent/missing and call it done | Slot still reserved, or a load-error placeholder appears | Patch the Dart code that builds the fallback list |
| Patch a list length but not the branch that uses it | Still rendered, or behaviour changes elsewhere | Trace callers; prefer a patch that makes the loader return an empty list / zero height |
| Remove a full-bleed banner and forget the header beneath it | White header text/icons become unreadable over a near-white page at scroll offset 0; sticky bar looks fine | Report the contrast regression honestly; fixing needs another UI patch |
| Rebuild a differently-signed APK and `install -r` over the original | `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | Uninstall the original first (data loss) or keep the same key as the installed patched build |
| Rebuild without checking contents | Extra or missing files; wrong binary shipped | Compare zip entry count and non-libapp entries byte-for-byte with the previous build; hash `libapp.so`; confirm installed APK md5 matches the file you verified |

Also remember:

- A server announcement/notice dialog is not an ad; do not "fix" it, just close it
  for the screenshot. Do not touch real-phone accounts; use emulator test data.
- The patch is version-specific. A new app version means redo the trace; do not
  assume offsets carry over. Write the exact app version and libapp hash in the
  report so the patch can be tied to what was verified.
- Keep the user's original files; work on copies. Report what is gone, what was
  verified by you vs. taken from notes, and what regression remains.

## Platform notes (Windows, optional)

The scripts are pure Python 3 standard library. Typical toolchain locations
(adapt to your machine):

- JDK `java.exe`, `apktool.jar` (`apktool b decoded -o out.apk
  -Duser.home=<writable cache dir>`; it needs a writable framework cache dir).
- Android build-tools: `zipalign.exe`, `apksigner.bat`; platform-tools `adb.exe`.
  adb's daemon may restart between calls; run `adb start-server` and the action
  in one command. Some emulators expose multiple transports or only appear a
  while after boot; pick the intended serial explicitly (e.g. `emulator-<port>`
  or a `127.0.0.1:<port>` transport). A typical Windows emulator's GUI/manager
  program may need to be running before its instance can be started. Always
  check `adb devices` first and never send input/install to a phone you did not
  intend to touch.
- `dae` is a standalone executable from https://github.com/ejfkdev/dae (MIT); no
  install. `llvm-objdump.exe` ships with the Android NDK.

## Files in this skill

- `scripts/aot_refs.py` — `pool <libapp.so> <offset>` and `callers <libapp.so> <addr>`:
  pure-Python arm64 ELF64 scanners (no disassembler needed).
- `scripts/aot_patch.py` — guarded equal-length in-place byte patch (old bytes
  must match, dry-run default, before/after md5).
- `references/dae-research-build.md` — building a research dae that prints
  `ImmutableArray` elements (Windows, no-MSVC toolchain, offline vendored crates,
  NDK `llvm-dlltool` workaround), plus notes on reading dae dumps safely.
- `references/checklist.md` — condensed triage / verification checklist for a new
  target.
- `evals/` — realistic eval prompts used to test this skill (anonymized example
  data, not a specific app).
