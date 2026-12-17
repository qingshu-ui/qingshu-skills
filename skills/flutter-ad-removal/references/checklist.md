# Flutter ad-removal checklist

Use with `SKILL.md`. Tick what applies; stop at the right layer. This is for an
APK you own or are authorized to modify.

## Triage
- [ ] `libapp.so` + `libflutter.so` present → Flutter; `classes.dex` is only a shell.
- [ ] `dae info libapp.so`: SDK profile / instructions base / table count / functions; record app version and libapp hash.
- [ ] Device ABI can run the APK (arm64 or translation); emulator/backup is disposable test data; no other device attached is touched.

## Layer 1 — source
- [ ] Ad routes identified (snapshot strings, traffic). Equal-length rewrite if chosen.
- [ ] Bundled ad art replaced in place (format sniffed from bytes, not extension).
- [ ] Verified: traffic/logcat shows no ad content.

## Layer 2 — fallback assets
- [ ] Fallback/placeholder images replaced with 1×1 transparent PNG.
- [ ] Screenshot confirms whether the reserved slot disappeared (usually not).

## Layer 3 — AOT code (only when a visible placeholder/box remains)
- [ ] Fallback string/list found in `dae pp` output (rebuild dae for ImmutableArray if hidden).
- [ ] `aot_refs.py pool libapp.so 0xOFFSET` returns the loader site(s); each site disassembled.
- [ ] The building stub and its callers understood (`aot_refs.py callers`); at least one caller tied to the ad path; semantics of the chosen patch explained in one sentence.
- [ ] Patch is equal length, leaves branches/offsets/tables intact; `aot_patch.py` dry-run then `--apply`.
- [ ] Re-disassemble the patched site: the mnemonic is the intended one; never ship bytes transcribed from notes without decoding them.
- [ ] libapp diff vs pristine is exactly the intended bytes; non-libapp APK entries unchanged.

## Rebuild / verify
- [ ] `apktool b` → `zipalign -p -f 4` → `apksigner sign` (key you own).
- [ ] `apksigner verify --verbose` v2/v3 true; `zipalign -c -p 4` exit 0.
- [ ] Same key as installed build → `adb install -r`; different key → uninstall first (data loss).
- [ ] Cold start → dismiss any server notice dialog (not an ad) → screenshot the page.
- [ ] Placeholder area gone; content starts higher; images/text load; no crash in logcat; installed APK hash matches the verified file.
- [ ] Scroll: header/tabs/navigation still legible; note any contrast regression at scroll offset 0.
- [ ] Report honestly: what is gone, what you verified yourself vs. read from notes, what regression remains.
