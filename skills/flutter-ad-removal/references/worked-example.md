# Reference trace: a fallback carousel that outlived its ad network

This is an anonymized record of one real Flutter app (arm64 release, Dart 3.9.4
snapshot, compressed pointers) so the steps in `SKILL.md` can be seen against
concrete evidence. Addresses belong to that snapshot only; on a new target expect
entirely different numbers. What transfers is the method and the reasoning.

## Setup

- Flutter arm64 release: `lib/arm64-v8a/libapp.so` (~14 MB) + `libflutter.so`.
- Observed on an Android 15 emulator with ARM translation, 900×1600; the emulator
  was the only device touched.
- Tools: `dae info libapp.so` reported Dart 3.9.4 profile by version hash,
  instructions base and an instruction-table count; `dae decompile --app`
  produced structured Dart pseudocode. `llvm-objdump -D` gave mnemonics.
- Kept pristine `libapp.so` and the original APK; all work on a decoded apktool
  tree and copies.

## What the ad surface was

The app had four visible ad surfaces:

1. A splash ad served from an API route.
2. A home carousel fed by another API route with a named position.
3. A bundled splash artwork (a WebP file with a `.jpg` name) substituted when the
   splash API returned nothing.
4. Two bundled fallback images used by the carousel when the ad list was empty
   or the request failed.

After the two ad routes were rewritten to equal-length non-existent paths and the
bundled images replaced, **the ads were gone but the home page still showed a
413 px grey card with two pager dots**. That leftover is what the rest of this
trace removes.

## Experiments that did not remove the slot

All tried on the emulator with screenshots:

| Experiment | Observation |
|---|---|
| Keep the real ad route, change the position string to an unknown value | Server returned success with an empty payload; log said the position had no data and was treated as an empty list; **a grey slot was still rendered** |
| Paint the fallback images solid blue at a different size | The whole slot area became blue → the slot IS the fallback carousel |
| Transparent fallback images in several sizes/aspects | Grey gradient box plus two dots remain; height did not follow the image, it is fixed by the widget |
| Zero-byte or missing fallback file | A load-error placeholder appeared (worse) |
| Opaque fallback painted in the page background colour | Brighter, still a visibly shaded card |

Conclusion: the widget's empty-list branch builds a carousel from the bundled
fallback images. Asset or API edits cannot collapse it; the code that builds the
fallback list must be changed.

## Static trace

1. `dae info libapp.so` → Dart 3.9.4 profile, compressed pointers, instructions
   base reported, instruction-table count reported, named functions and strings.
2. `dae` alone could not show the fallback strings where they are used: the pool
   dump showed only `ImmutableArray` for the array's pool offset. In that Dart
   profile `ImmutableArray` is cid **91** (`Array` is 90); `dae` v0.1.17 stores
   its elements in `array_elements` but its text renderer prints elements only
   for cid 89/90. After rebuilding dae with `Some(91)` added to the two `matches!`
   in `src/export/ppobjs.rs`, the pool dump showed:

   ```text
   [pp+<OFFSET>] List(2) ["assets/images/<fallback-dir>/1.jpg", "assets/images/<fallback-dir>/2.jpg"]
   ```

   Note the dump's bracketed index in `dae disasm` is a different numbering;
   `aot_refs.py pool` takes the byte offset `pp.txt` prints.

3. Scanning executable pool loads for that byte offset found exactly one loader:

   ```text
   $ python scripts/aot_refs.py pool libapp.so <OFFSET>
   # 1 load site(s) for pool offset ...
   <ADDR_A>  add x2, x27, #hi, lsl #12 ; ldr x2, [x2, #lo]
   ```

   A sanity check on a pool entry that is the ad-position string returned the two
   code sites already named by dae as that position's callbacks.

4. Disassembling the stub that contains `<ADDR_A>` showed a list builder:

   ```text
   <entry>    load type arguments
   <entry+..> bl <alloc>              ; new empty growable list
   <SITE>     movz x3, #0             ; loop index  <-- patch site
   <SITE+8>   load the fallback ImmutableArray
   <SITE+..>  cmp x3, #2 ; b.ge exit  ; pre-test
   ...        loop body: append a copy of each element, index++
   <exit>     return the list
   ```

   The function therefore returns a list carrying the two fallback asset paths.
   It is absent from `functions.txt` (unnamed stub) but reachable by
   `dae disasm <entry>` and the instruction table.

5. `aot_refs.py callers libapp.so <entry>` returned two direct `BL` sites, both
   inside one stub. That caller received a list and a string, inspected
   `list[0]`, and on one branch called this builder, then handed the resulting
   list to a downstream function. `callers` on that caller gave ten call sites;
   two of them were already named by dae as the ad-position callbacks in the
   pooled Dart code (they load the position string). So the builder is on the ad
   fallback path for several positions, not an unrelated list copy.

6. Decision: make the loop run zero times by starting the index at the array
   length (2). One equal-length instruction, no branch or offset changes.

## The patch and the encoding lesson

```text
at <SITE>:  movz x3, #0  (03 00 80 d2)  ->  movz x3, #2  (43 00 80 d2)
```

An earlier draft of these notes gave the replacement as `02 00 80 d2` and called
it `movz x3, #2`. Decoding the word shows `02 00 80 d2` is `movz x2, #0`; `x2` is
reloaded a few instructions later, and the loop then used a stale `x3` from the
caller — it appeared to work on the emulator by luck. The correct encoding for
`movz x3, #2` is `43 00 80 d2` (word `0xD2800043`). This was caught by a review
pass that decoded the word; the APK was rebuilt, re-signed, reinstalled and
re-verified. Lesson: **disassemble the patched site and read the mnemonic**; never
copy opcodes from notes without checking.

Apply with the guarded helper (dry-run first):

```text
python scripts/aot_patch.py decoded/lib/arm64-v8a/libapp.so <SITE> 030080d2 430080d2 --apply
```

After patching, the so file differed from pristine in only 4 bytes (two endpoint
string bytes ×2 plus this instruction). The rebuilt APK had the same zip entry
count as the previous build; all non-libapp entries matched it byte-for-byte; v2
and v3 signatures verified; zipalign check passed.

## Verification on the emulator

- `adb install -r` (same signing key as the installed patched build) → cold start
  → an in-app server notice dialog appeared; it is not an ad. Closed it with the
  dialog's X (tap coordinates on the 900×1600 screen), waited, screenshot.
- Home: the card and both dots are **gone**; content that used to start below the
  413 px card now starts right underneath the category icons; images/text load.
- Scrolling: the header switches to its solid sticky bar; feed scrolls normally.
- logcat: only the expected 404s from the rewritten ad route; no `FATAL EXCEPTION`.
- Installed package timestamp confirmed the new build was the one shown.

### Known regression that remained (reported, not hidden)

At scroll offset 0 the expanded header was designed to sit over a full-bleed
banner: its white search hint, tab labels, logo and camera icon were drawn over a
dark image. With the banner gone they sit on the near-white page and contrast is
very poor until the list scrolls and the sticky bar appears. The red theme colour
was not a plain constant in the snapshot, so fixing it would need another UI
patch; it was documented as a cosmetic regression rather than papered over.

## False leads worth remembering

- `.rodata` u32 pairs next to the fallback strings looked like `[code, string]`
  references. That region is Dart's **instructions table**: each 8-byte entry is
  `{pc_offset, stack_map_offset}`; the second field points into the stack-map
  payload. Adding the instructions base to the pc offsets landed on unrelated
  stubs. Numeric agreement with the string address was coincidence.
- `dae findrefs` v0.1.17 returned zero for this target for strings held inside an
  array; scanning pool loads and direct `BL` callers was reliable.
- `llvm-objdump -d` gave no mnemonics for this `.text`; `-D` did.
- An empty API response (`{"code":100}` / empty list) did not remove the slot —
  the fallback branch rebuilt it from the bundled list.
