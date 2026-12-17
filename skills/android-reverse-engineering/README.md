# Android Reverse Engineering

An agent skill for reverse-engineering Android apps: APK triage, toolchain setup in
hostile environments, emulator/ABI diagnosis, adb on Windows, plaintext capture, and
defeating custom request envelopes.

Distilled from a real engagement against a Flutter/Dart-AOT app whose API ran over
plaintext HTTP on a non-standard port behind a runtime-fetched RSA-1024 key and an
AES-128-CBC envelope, with signed bodies and AES-128 HLS media.

## Install

```bash
# List or install this skill from the collection
npx skills add qingshu-ui/qingshu-skills --list
npx skills add qingshu-ui/qingshu-skills --skill android-reverse-engineering
```

## What it covers

| File | Use when |
|---|---|
| `SKILL.md` | Entry point: triage, environment, adb, traffic capture, envelopes, media, hygiene |
| `references/protocol-patterns.md` | An envelope, signature, or key exchange looks unfamiliar |
| `references/flutter-aot.md` | The target is Flutter (`libapp.so` present) |
| `references/mitm-proxy.md` | You must see plaintext and passive capture is not enough |
| `references/pcap-parsing.md` | You captured a pcap and need to reassemble streams |
| `references/media-extraction.md` | Content resolves to HLS/TS, or "dead" media URLs |

## Bundled scripts

Stdlib-only (Python 3) or dependency-free (Node), deliberately — `unzip`, `strings`,
`aapt2` and even a `python` on `PATH` are frequently absent.

| Script | Purpose |
|---|---|
| `scripts/apk_recon.py` | Package, ABIs, framework, release-build signals, API-route mining |
| `scripts/pcap_extract.py` | Reassemble TCP streams; dechunk and gunzip bodies |
| `scripts/hls_download.js` | Download AES-128 HLS and concatenate to TS (optionally remux) |
| `scripts/envelope_template.js` | Skeleton client once the envelope is known |

## The parts that actually matter

Most of the value is in the failure modes, because each one cost real time:

- **A dead URL proves nothing.** Check sibling fields and dedicated play endpoints
  (`cutover`, `stream`) before concluding content is unavailable. A parked CDN
  returns ~27 KB of consent-page HTML and still "downloads successfully".
- **Do the arithmetic before you debug.** 176 bytes of ciphertext means a 161–175
  byte plaintext; double-padding and non-compact JSON both push you to 192 and a
  generic decrypt error.
- **Verify with a control.** A fail sandwiched between two passes is proof; a single
  failure is noise. Throttling returns the same generic error as a malformed request.
- **Know your checks are weak.** A wrong AES IV corrupts 2 bytes of a 3-segment file
  and passes every cheap check including a full `-xerror` decode.
- **`Expand-Archive -Force` exits 0 with 11 of 13 files.** Detect and skip case
  collisions yourself rather than trusting any extractor.
- **adb truncates non-ASCII filenames mid-codepoint and reports success.** Push ASCII,
  rename on-device.
- **`MEDIA_SCANNER_SCAN_FILE` is a no-op on Android 10+** and returns success. Use
  `content call --method scan_volume`.

## Legal

The techniques here are for interoperability with software you are entitled to
examine, security review, and your own accounts. Respect the target's terms of
service and local law; the skill flags this rather than ignoring it.
