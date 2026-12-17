---
name: android-reverse-engineering
description: Reverse-engineer an Android app's network protocol, introspect its runtime, and pull data out of it — APK triage, toolchain setup, emulator/ABI diagnosis, adb operation on Windows, plaintext capture, and defeating a custom request envelope (RSA-wrapped AES, signed bodies, HLS media). Use this skill whenever the user wants to inspect or reverse an APK, decrypt or intercept an app's API traffic, work out an unknown login or API handshake, script an unofficial API client, or extract media/data the app fetches — even if they only say "look inside this app" or "how does this app talk to its server".
---

# Android Reverse Engineering

The aim is almost always the same: **understand a protocol well enough to
reimplement the client**, or **obtain the data the app already has access to**.
Everything below is in service of that.

Two rules shape this entire approach:

1. **Don't trust a static reading of the code.** A field name, a URL, or an
   "unavailable" media source in the decompiled code or in one API response is a
   hypothesis. The app running is the ground truth. Every hard-won correction in
   this skill came from watching the real thing.
2. **Prefer the least invasive technique that answers the question.** If the
   traffic is plaintext, don't patch the APK. If you can read the response, don't
   brute-force a signature. Escalate only when the previous step genuinely fails.

And one habit that matters more than either: **falsify rather than assert, and
always with a control.** It is easy to build a theory that predicts the one
observation you already have. The way to know you are right is to construct a test
that would fail if you were wrong, run it against the live system, and bracket it
with a known-good request on both sides. A fail sandwiched between two passes is
proof; a single failure is noise. Concretely, when you think "the key header is
JSON, not raw bytes," send a request with raw bytes and confirm rejection — then
confirm the JSON form still works immediately after, so throttling and transient
errors cannot explain it.

This also implies a rule about your own drafts: **verify the claims you write
down**. Several of the corrections in this skill came from an agent re-reading its
own advice and finding the arithmetic wrong, or a snippet that could not run. An
explanation that merely sounds right is worth very little; one you executed is
worth a lot.

When the real thing is unavailable — no device attached, no APK to hand, a
truncated capture — **build a fixture instead of estimating**. A synthetic HLS
playlist behind a local HTTP server, a hand-made APK linked with `aapt2`, a mock
envelope server: each takes minutes and converts "this should work" into "this
ran". It also finds bugs that reading cannot, because your own snippet is what
gets executed.

## First: triage before tooling

Look at the APK before installing anything. Ten seconds of inspection frequently
rewrites the whole plan. Prefer the bundled script, which needs nothing but Python:

```bash
python scripts/apk_recon.py app.apk --strings
```

If you would rather do it by hand and have an Android SDK, `aapt2 dump badging` is
the richest single command. **Do not assume `unzip`, `strings`, `aapt2` or even a
`python` on `PATH` exists** — a bare Windows box or a minimal container frequently
has none of them, and the failure is a confusing "command not found" mid-task. The
stdlib route always works:

```python
import zipfile
zf = zipfile.ZipFile("app.apk")
print(sorted({n.split("/")[1] for n in zf.namelist()
              if n.startswith("lib/") and n.count("/") >= 2}))   # ABIs
```

What you are looking for:

- **`lib/` directories.** Only `lib/arm64-v8a/` means it will not install on a
  plain x86_64 emulator (see the ABI section). No `lib/` at all means pure
  Java/Kotlin and jadx will give you everything.
- **`libflutter.so` + `libapp.so`** means **Flutter**. This is a fork in the road:
  `classes.dex` becomes a thin shell and *all* business logic is a Dart AOT
  snapshot. Read `references/flutter-aot.md`. Do not waste time on jadx.
- **`libreactnative*.so` / `index.android.bundle`** means React Native — the
  bundle is plain JS and far easier than anything else here.
- **`targetSdkVersion`** tells you which storage and permission rules apply.

## Setting up in a hostile environment

Toolchain installs fail in predictable ways. Check what already exists before
downloading anything, because an editor or IDE usually already shipped it:

```bash
which jadx apktool aapt2 adb ffmpeg zipalign
ls "$LOCALAPPDATA/Android/Sdk/build-tools"     # aapt2, zipalign, apksigner live here
```

`aapt2` is the fast path to manifest facts and needs no extra install.

**If TLS is broken** — on Windows, errors like `SEC_E_NO_CREDENTIALS`,
`AcquireCredentialsHandle failed`, or `The SSL connection could not be
established` mean the platform's schannel stack cannot negotiate, not that the
network is down. Do not conclude the host is offline. Confirm with a different
TLS implementation, which almost always works:

```bash
python -c "import urllib.request;print(urllib.request.urlopen('https://github.com',timeout=20).status)"
node -e "require('https').get('https://github.com',r=>console.log(r.statusCode))"
```

If those succeed, use them as the download transport for the rest of the job
(`urllib.request`, or `curl --ssl-no-revoke` variants). This is also why the
bundled Python/Node runtimes are worth preferring over `Invoke-WebRequest`.

**Extracting an APK on a case-insensitive filesystem** (Windows, macOS) is a
minefield, because `res/` routinely contains entries differing only in case — a
real Flutter APK had **19** such groups. What each tool does, all verified on a
fixture and on that APK:

| Tool | Behaviour |
|---|---|
| `Expand-Archive` (no `-Force`) | dies partway, leaving a partial tree; error is a localized "path does not exist" that never mentions case |
| `Expand-Archive -Force` | **exits 0 with only 11 of 13 files** — silent data loss |
| `tar -xf` | exits 0, same 11 of 13 |
| `unzip` (macOS) | keeps one side, loses the other, silently |
| Python `extractall` | same silent overwrite — the second write clobbers the first |

So do not "just unzip it". **Detect and skip** the duplicates yourself, and print
what was skipped so the loss is at least visible:

```python
import zipfile
z = zipfile.ZipFile("app.apk"); seen, written, skipped = set(), 0, 0
for i in z.infolist():
    key = i.filename.lower()
    if key in seen:                       # second spelling of the same path
        skipped += 1
        print(f"  skip (case collision): {i.filename}")
        continue
    seen.add(key)
    z.extract(i, "apk/"); written += 1
print(f"extracted {written}, skipped {skipped}")
```

Losing a handful of `res/` XML variants is harmless for protocol work, but it is
not harmless if you are repackaging the APK. Use `apktool d` for that — it decodes
through the resource table and never collides.

## Running the app

### Diagnose the ABI problem instead of fighting it

`INSTALL_FAILED_NO_MATCHING_ABIS` from an arm64-only APK on an x86_64 emulator is
an image problem, not an APK problem. Check for ARM translation:

```bash
adb shell getprop ro.product.cpu.abilist        # x86_64,arm64-v8a,x86 == bridge present
adb shell getprop ro.enable.native.bridge.exec
```

With translation present, `adb install -r -d app.apk` works. Without it, you need
an ARM-capable image — do not spend time on workarounds, because a Flutter app
without its native libs cannot run at all.

### adb on Windows: treat the daemon as the suspect

The single most time-consuming failure in this domain is adb, and it presents as
a *device* fault. If you see `device offline` followed by the device vanishing
from `adb devices`, or shell commands intermittently failing while a device list
looked fine a moment earlier, suspect the daemon:

- A background job or shell that exits can take the adb server with it, so a
  command that worked one call ago fails the next.
- `adb root` restarts adbd and the device drops off briefly. This is expected;
  re-check after a few seconds.
- `adb kill-server && adb start-server` re-lists devices and is the standard fix.

Practical habits that save real time:

- **Call adb by absolute path** (`$LOCALAPPDATA/Android/Sdk/platform-tools/adb.exe`)
  rather than relying on PATH, and keep it inside one shell invocation.
- **Batch dependent commands into a single `adb shell "..."` call.** Each
  separate invocation is a chance to lose the daemon.
- **Watch the privilege level.** `adb shell id` returning `uid=2000(shell)` means
  root was lost (it often resets on device reboot). Anything requiring mount, or
  reading another app's memory, will fail confusingly until `adb root` is
  re-issued.

```bash
adb devices -l
adb -s <serial> shell 'id'          # confirm root before privileged work
adb -s <serial> root && sleep 3 && adb -s <serial> wait-for-device
```

Always address the device by `-s <serial>`: real phones and emulators are
frequently attached simultaneously, and the wrong target produces very confusing
results.

### Non-ASCII filenames over adb

`adb push` **silently truncates UTF-8 filenames**, often mid-codepoint. It reports
success and the byte count can even match, yet the file is absent or mangled
(a long Chinese filename can land as only its first few characters). Always:

1. Push under an **ASCII name** (`vid_<id>.mp4`).
2. Verify the size and hash.
3. Rename **on-device** via a pushed shell script, so the device's own
   filesystem writes the CJK bytes:

```bash
adb push vid_123.mp4 /sdcard/Movies/dest/
adb shell "cd /sdcard/Movies/dest && mv vid_123.mp4 '中文 名称.mp4'"
```

The same trap applies to `content query --where "... LIKE ..."`: nested quoting
through `adb shell` mangles it. Put any non-trivial shell into a script file, push
it, and `sh /data/local/tmp/x.sh`. This also keeps heredocs and quoting sane.

## Getting at the traffic

### Plaintext HTTP: capture it properly

If the app speaks `http://` on a port, there is **no certificate pinning to
fight** — do not reach for Frida. Two techniques, in order of increasing power:

**Passive capture with tcpdump on the device** — good for seeing the shape of
traffic (which hosts, which headers, which endpoints) without touching anything:

```bash
adb shell 'nohup tcpdump -i any -s 0 -w /data/local/tmp/cap.pcap "tcp port 8089" &'
# drive the app...
adb pull /data/local/tmp/cap.pcap
```

Parse the pcap by reassembling per-direction TCP streams, then parse chunked
bodies and gunzip. `references/pcap-parsing.md` has a working parser — note that
`any`-device captures use **linktype 276 (SLL2)**, with a 20-byte header, and a
first packet writes a 24-byte pcap global header; misreading either produces
garbage streams.

**Active key-substitution proxy** — the decisive technique when the body is
encrypted but the *key* is fetched over the same plaintext channel. See
`references/mitm-proxy.md`. The idea in one sentence: serve your own public key
from the key-bootstrap endpoint, so the client encrypts to you, and re-encrypt
toward the real server with its real key.

Redirect the device to your proxy without touching the APK:

```bash
# emulator reaches host loopback at 10.0.2.2
adb shell 'mount --bind /data/local/tmp/hosts.new /system/etc/hosts'   # needs root
```

Two things to remember about this: the bind mount lives in tmpfs and **vanishes on
reboot** (so a later session can silently capture nothing), and it requires root
(the mount fails with a bare `bad /etc/fstab` message when you are `uid=2000`).
Verify the capture is actually working with a live request before asking anyone
to reproduce a flow.

### When the app is Flutter

You cannot read Dart AOT as Java. But AOT snapshots keep their **string tables**,
and these leak an enormous amount: API paths, header names, model `toString()`
formats, and Chinese UI copy. A plain ASCII strings sweep over `libapp.so` recovers
most of a route map. `references/flutter-aot.md` covers this, plus the practice of
naming every discovered model.

Beware that **most Flutter app strings are not in the snapshot at all** — they
live in `assets/flutter_assets/` (fonts, images, `AssetManifest.json`). And a
release Flutter build contains no `kernel_blob.bin`, so there is no Dart source to
recover; plan around black-box observation instead of searching for it.

### When you need the plaintext and have no proxy

Dumping the app's heap as root and grepping it recovers short plaintexts that were
just built:

```bash
PID=$(pidof com.example.app)
for R in $(grep 'rw-p' /proc/$PID/maps | ...); do dd if=/proc/$PID/mem ...; done
```

Prefer the proxy when possible: it gives you every request and response in order,
rather than one lucky string.

## Defeating a custom envelope

Recognise these patterns and you will save days. All of them appear in
`references/protocol-patterns.md` with worked examples.

- **A `key` header plus a hex body** is nearly always key transport plus
  ciphertext. Base64-decode the header and look at the length and entropy: 128
  bytes is RSA-1024, 256 is RSA-2048, 16 is a raw AES key.
- **Check whether the decoded key material is ASCII.** A 128-byte RSA block whose
  plaintext is `{"key":"...","iv":"..."}` with 16-character ASCII strings is a
  common PHP/Laravel-style convention. If you assume raw bytes split 16/16 you
  will "successfully" decrypt nothing.

  ```
  b"\xa8\xcc..."   # looks random  -> probably raw bytes
  b'{"key":"example-key-1234","iv":"example-iv-56789"}'   # synthetic; it's JSON
  ```
- **A response `key` header with no request-side equivalent** is usually a
  *signature*, not encryption: verify with the server's public key. If
  `RSA_NO_PADDING` yields `\x00\x01\xff...\x00<payload>`, it is PKCS#1 v1.5 —
  implement signing with `privateEncrypt`/`PKCS1v15`, not a raw block.
- **A `sign`/`sig` field** is often far weaker than it looks. Test the boring
  hypothesis first: `md5` of the sorted `k=v` joined by `&`, **with no secret**.
  Once you have one captured request you can verify this in a single line.
- **Requests may be `GET` while responses are encrypted, or vice versa.** Envelope
  application is frequently per-endpoint, not global. Never assume symmetry.
- **Some responses come back as plaintext JSON with no `key` header at all.** Your
  client must handle both shapes, or it will crash on empty bodies — a rejected
  request is often an empty body *with* a key header, and feeding that to a
  decipher raises `wrong final block length`.

### The padding traps

These cost more time than any crypto:

- **Do not double-pad.** If your AES helper already applies PKCS#7, do not
  pre-pad the payload. Doing so adds a whole extra block (176 → 192 bytes) and the
  server rejects the envelope with a generic decryption error.
- **Do not rely on `json.dumps` defaults.** Python's default separator adds a
  space after `:` and `,`, which changes the byte length and therefore the block
  count. Use `separators=(",", ":")` and compare your payload byte-for-byte
  against a captured one before blaming the crypto.
- **Verify the primitive before the protocol.** Encrypt the same plaintext with
  two independent implementations (e.g. Python and Node) and diff. If they agree,
  the bug is in framing, not AES.

A signature that decrypts but a body that will not suggests the framing is wrong,
not the key.

## Media that looks dead but isn't

A URL in one API field being dead is **not** evidence that the content is
unavailable. Check for:

- **A sibling field.** Detail responses frequently carry both `mp4` and `m3u8`.
  One CDN can be parked while the other stays live.
- **A dedicated play endpoint.** Look for siblings of the detail route —
  `cutover`, `play`, `stream`, `source`, `line`. These often mint a **signed,
  time-limited** URL (`?sign=...&expires=...`) that the detail response does not
  expose. `movie/cutover` is the canonical example.
- **A parked-domain signature.** 302 to a different host that returns
  `Content-Type: text/html`, ~27 KB, containing ad/CMP/consent JavaScript
  ("Do Not Sell or Share My Personal Information") means the domain has been
  parked. Any file you "downloaded" from it is that HTML page.

### Don't let a download "succeed" with zero bytes

A downloader that trusts only `Content-Length` will report success on a chunked
server error page. Check, in this order: HTTP status, `Content-Type`, byte count,
and finally the magic bytes of the content. For HLS, verify the assembled stream
has correct TS packet sync (`0x47` every 188 bytes) and that the duration matches
what the API claimed.

### HLS + AES-128

`#EXT-X-KEY:METHOD=AES-128,URI=".../index.key",IV=0x...` means each segment is
AES-128-CBC encrypted; fetch the key once, decrypt, concatenate. Segments are
usually plain TS. When a stream has very few segments but claims a long duration,
that is normal for long segment targets — **verify with ffprobe rather than
assuming truncation**.

### Remux, never re-encode, for delivery

Raw `.ts` is poorly supported by Android galleries and players. Remux losslessly:

```bash
ffmpeg -i in.ts -c copy -bsf:a aac_adtstoasc -movflags +faststart out.mp4
```

`-c copy` is fast and lossless; `aac_adtstoasc` fixes the audio bitstream for MP4;
`+faststart` moves the moov atom up front so seeking works. Then confirm the output
actually decodes (`ffmpeg -v error -t 10 -i out.mp4 -f null -`) and register it
with MediaStore, or the gallery will not see it:

```bash
adb shell "am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file:///sdcard/Movies/x.mp4"
adb shell "content query --uri content://media/external/video/media --projection _display_name:duration"
```

## Working with a live collection / account

When a target list must be enumerated, the API's shape is usually the obstacle,
not your code:

- **Fixed page size.** Servers often ignore `limit`/`page_size` and return 10 per
  page. Do not assume you can ask for more.
- **Terminate on the response code, not on row count.** Stopping when a page has
  "fewer than N" rows undercounts badly when N is the actual page size. This
  mistake alone hid 36 of 87 items.
- **Search endpoints frequently ignore the query.** `keyword` may be accepted and
  discarded, returning the newest listings regardless. Verify by sending a
  nonsense keyword: if results look normal, search is not implemented.
- **Catalogue listings are shallow.** `index` endpoints often reach back only a
  few hundred recent items, so old content is unreachable by browsing.
- **The authoritative membership signal is a per-item flag** (`saved`, `liked`,
  `favorited`) on the detail endpoint — not the listing's presence, and above all
  not a title comparison.

**Title matching is a trap.** Users quote titles from memory, and stored titles
drift: characters get mistyped, subtitle words appear or disappear, and translations
or punctuation differ.
Any method that depends on exact or substring title equality will silently miss
real items. When you can, resolve the id from a captured request; otherwise scan
ids and filter on the membership flag.

## Getting ground truth from the user

The most efficient move is often to have the user drive the app while you watch.
This needs no credentials and no guessing:

> "Open that item in the app and leave it on the playback page — I'll read the
> request from the proxy."

Before asking, **verify your capture pipeline is actually live** (proxy listening,
hosts redirect mounted, a request visible in the log). Asking someone to reproduce
a flow into a dead collector wastes their time and burns trust. State plainly what
you want them to do, then read the id and endpoint out of the log.

Prefer this over asking for a password. If a credential is unavoidable, take it
via environment variable, never write it to a file, and redact it from logs and
reports before anything is committed.

## Hygiene

- **Never let secrets into the repo.** Captured logs accumulate bearer tokens,
  phone numbers, nicknames, and user ids. `.gitignore` the capture directory and
  run a scan over tracked files before the first commit:

  ```bash
  git diff --cached | grep -EIn 'password|passwd|token|Bearer eyJ|@[a-z]+\.com|1[3-9][0-9]{9}'
  ```

  Redaction must be deliberate: it is easy to scrub the obvious password and
  leave the nickname, uid, and phone number behind. Tell the user that any token
  seen in a capture is still live server-side and should be invalidated.
- **Report what you verified and what you assumed.** Distinguish "confirmed by
  capture" from "inferred". When a conclusion turns out wrong, say so plainly and
  explain what the false signal was — that is the most useful information in the
  whole report.
- **Note the analysis is of a third-party app.** The techniques here are for
  interoperability, security review of software you are entitled to examine, and
  your own accounts. Flag ToS/legal considerations rather than silently ignoring
  them.

## Reference files

Read these when the corresponding situation appears.

| File | Use when |
|---|---|
| `references/protocol-patterns.md` | An envelope, signature, or key exchange looks unfamiliar |
| `references/flutter-aot.md` | The target is Flutter (libapp.so present) |
| `references/mitm-proxy.md` | You must see plaintext and passive capture is not enough |
| `references/pcap-parsing.md` | You captured a pcap and need to reassemble streams |
| `references/media-extraction.md` | Content resolves to HLS/TS, or "dead" media URLs |
| `scripts/apk_recon.py` | First pass over a new APK: package, ABIs, framework, release-build signals, route mining |
| `scripts/pcap_extract.py` | Reassemble TCP streams and dechunk/gunzip bodies from a pcap |
| `scripts/hls_download.js` | Download an AES-128 HLS stream and concatenate it |
| `scripts/envelope_template.js` | Skeleton for a scripted client once the envelope is known |

All scripts are stdlib-only (Python 3) or dependency-free (Node). That is
deliberate: `unzip`, `strings`, `aapt2` and even a `python` on `PATH` are often
absent, so anything that shells out to them fails on exactly the machines where
you need it most.
