# Media extraction

Getting a playable file out of an app's media pipeline. The recurring lesson: a URL
that looks dead usually is not the only URL.

## Contents

- [Check every sibling field first](#check-every-sibling-field-first)
- [Parked domains](#parked-domains)
- [Signed and expiring URLs](#signed-and-expiring-urls)
- [HLS with AES-128](#hls-with-aes-128)
- [Validating what you downloaded](#validating-what-you-downloaded)
- [Converting for playback](#converting-for-playback)
- [Delivering to a device](#delivering-to-a-device)

## Check every sibling field first

Detail endpoints routinely return redundant sources:

```json
{"mp4": "https://down.example.com/a.mp4",
 "m3u8": "https://cms.example.com/a/a.m3u8?sign=...&expires=..."}
```

One CDN being retired while the other stays live is extremely common. **Never
conclude a title is unavailable because one field is dead.** Check:

- sibling fields in the same response (`mp4` vs `m3u8` vs `stream` vs `source`)
- a dedicated play/cutover endpoint (see below)
- the same content via a different route (e.g. `/anime/read` exposing an inline
  `stream` where `/movie/read` only gave a dead `mp4`)

### The cutover idiom

Many Chinese-market video apps expose the play URL from a separate endpoint keyed
by the content id — names to look for in the route map include `cutover`, `play`,
`stream`, `source`, `line`, `change`. The detail endpoint then carries only a
stale fallback.

```
POST /api/v3/movie/read      {"id": 9964}   -> metadata + dead mp4
POST /api/v3/movie/cutover   {"id": 9964}   -> {"m3u8": "<live, signed>", "mp4": "<dead>"}
```

If the app plays content you cannot download, **derive the cutover endpoint from
the route map** before concluding anything.

## Parked domains

Signature of a retired/parked host:

- `302` to a *different* hostname, often with a `ww17.` / `ww1.` prefix
- final response is `Content-Type: text/html`, ~25-30 KB
- body contains consent/advertising JavaScript: `gdprAppliesGlobally`,
  `cmp_id`, "Do Not Sell or Share My Personal Information"

Anything you "downloaded" from such a host is that HTML page. Detect it explicitly
rather than trusting the extension:

```python
head = open(path, "rb").read(200)
if head.lstrip().lower().startswith((b"<!doctype", b"<html")):
    raise RuntimeError("got HTML, not media")
```

## Signed and expiring URLs

`?sign=<hex>&expires=<unix>` URLs are **time-limited**. Two consequences:

- Cache the URL no longer than the flow needs, and re-request `cutover` if a
  download is resumed much later.
- If segments start 403-ing mid-download, re-fetch the playlist rather than
  retrying the same segment.

The signature usually covers the path only, so segments can be fetched in any order
within the window.

## HLS with AES-128

Playlist head:

```
#EXTM3U
#EXT-X-KEY:METHOD=AES-128,URI="https://keyhost/path/index.key",IV=0x<32 hex>
#EXTINF:4.71,
https://seg.example.com/path/seg0.ts?timestamp=...
```

Rules:

- Fetch the key **once**; it is 16 bytes.
- If `IV` is absent, the media sequence number is the IV — in practice these
  playlists usually state it explicitly.
- Each segment is AES-128-CBC with PKCS#7 padding. Decrypt, then concatenate.
- Segments are usually MPEG-TS already; no further container work needed before
  remuxing.
- A master playlist (`#EXT-X-STREAM-INF`) requires one extra hop to the variant
  playlist. Handle both by checking for the tag.
- **Pick the transport per redirect hop.** A 302 can cross `http`↔`https`; if you
  choose `http`/`https` once from the original URL, the first cross-scheme
  redirect dies with `ERR_INVALID_PROTOCOL`. Re-parse each hop's URL.

`scripts/hls_download.js` implements all of the above with bounded concurrency and
in-order assembly.

### The wrong-IV trap is silent

Using the wrong IV does **not** garble the whole file. CBC decryption with a wrong
IV corrupts only the **first block of each segment** (16 bytes), because each
segment is decrypted independently. The result still passes every naive check —
TS sync, duration, and even a full decode — because 16 damaged bytes out of a few
hundred thousand do not break the container.

So a "successful" download with a bad IV looks perfect until you watch it and hear
glitches at every segment boundary. Two defences:

- Prefer the explicit `IV=0x...` from the playlist over any assumption.
- If you had to guess, spot-check a frame at the start of each segment boundary
  rather than trusting container-level validation. See "Which checks actually catch
  which bug" below for the measured reasons a decode test does not help here.

**Don't assume truncation from segment count.** A 21-minute video delivered as
**5 segments** is normal with long target durations. Verify with `ffprobe`, not by
counting.

## Validating what you downloaded

Layer the checks; each catches a different failure.

1. **HTTP**: status 200/206 only, and honour `Content-Length` when present.
2. **Content-Type** sanity (`video/*`, `audio/*`, `application/vnd.apple.mpegurl`).
3. **Byte count** vs expectation.
4. **Magic bytes**: MP3 `FFFx`/`ID3`, MP4 `ftyp` in the first bytes, TS `0x47`
   every 188 bytes.
5. **Duration via ffprobe** vs the duration the API reported. A mismatch of more
   than a second or two means a partial download.

For MPEG-TS, a cheap integrity check is that every 188th byte is `0x47`:

```python
n = len(d) // 188
ok = sum(1 for i in range(0, min(n, 2000) * 188, 188) if d[i] == 0x47)
print(f"{ok}/2000 packets have sync byte")
```

Note that an MP3 may begin with an `ID3` tag, so a frame-sync check at offset 0
fails legitimately — skip the tag first:

```python
off = 0
if d[:3] == b"ID3":
    size = (d[6] << 21) | (d[7] << 14) | (d[8] << 7) | d[9]
    off = 10 + size
```

## Converting for playback

Raw `.ts` is badly supported by Android galleries and players. Remux losslessly:

```bash
ffmpeg -i in.ts -c copy -bsf:a aac_adtstoasc -movflags +faststart out.mp4
```

- `-c copy`: no re-encode, so quality is identical and it runs at thousands of ×
  realtime.
- `-bsf:a aac_adtstoasc`: converts ADTS AAC to the ASC form MP4 requires.
- `+faststart`: moves `moov` to the front so seeking works before full download.

Then prove it decodes:

```bash
ffmpeg -v error -t 10 -i out.mp4 -f null -     # empty output == pass
```

Only remux from a *complete* TS. If the TS itself is short, remuxing just
repackages a truncated file.

### Which checks actually catch which bug

A clean decode is a much weaker signal than it feels like. Measured against
deliberately corrupted files:

| corruption | bytes>0 | starts `0x47` | all pkts `0x47` | `len % 188==0` | duration | decodes `-xerror` |
|---|---|---|---|---|---|---|
| none (correct) | pass | pass | pass | pass | pass | pass |
| **wrong IV (zero)** | pass | pass | pass | pass | pass | **pass** |
| padding not stripped | pass | pass | pass | pass | pass | **pass** |
| truncation | pass | pass | pass | pass | **fails** | pass |

A wrong IV is invisible to *every* cheap check because it corrupts only the first
16-byte block of each segment (AES-CBC chains ciphertext, so later blocks recover),
and segment 0's sequence number is legitimately 0 — so a zero IV is *accidentally
correct* for the first segment. Measured impact: **2 bytes** total across a 3-segment
file (byte 15 of the first block of segments 1 and 2).

Structure your verification as a ladder, cheapest first, and know what each rung
buys you:

```bash
# 1. structure
python -c "d=open('out.ts','rb').read(); print(len(d)%188)"
# 2. container/stream sanity - catches truncation, NOT a wrong IV
ffmpeg -v error -xerror -i out.mp4 -f null -
# 3. frame count + duration vs what the API reported
ffprobe -v error -count_frames -select_streams v:0 \
  -show_entries stream=nb_read_frames,duration -of default=nw=1 out.mp4
# 4. golden comparison when you have a reference at all
ffmpeg -i out.mp4 -f framemd5 - | md5sum
# 5. eyes: seek to 2-3 segment seams and the last second
```

Rungs 1-3 are necessary but **not sufficient**. Only rung 4 (against a known-good
reference) or rung 5 (listening) catches an IV error. If you have no reference,
be explicit that you verified structure and not correctness.

Two related traps: comparing `sha256` of two MP4s proves nothing when they came
from different muxing paths — container metadata differs while the media is
identical (a remux and a direct ffmpeg run differed by 72 bytes, 0 differing
frames). Compare **decoded frames** (`framemd5`) or elementary streams instead.
And if the playlist is a master, `ffmpeg -i master.m3u8 -c copy ...` will often do
the whole job for you — try it before writing a downloader.

## Delivering to a device

Push under an ASCII name, verify, then rename on-device — adb truncates
non-ASCII filenames mid-codepoint and still reports success:

```bash
adb push vid_123.mp4 "/sdcard/Movies/Dest/"
adb shell "cd /sdcard/Movies/Dest && mv vid_123.mp4 '中文 标题.mp4'"
adb shell "md5sum '/sdcard/Movies/Dest/中文 标题.mp4'"
```

Register with MediaStore so galleries see it immediately.

**The obvious command is a trap on modern Android.** `ACTION_MEDIA_SCANNER_SCAN_FILE`
has been deprecated since Android 10 (API 29) and is ignored for non-system senders
— it **returns success and does nothing**. Since the failure is silent, you can
believe a file is indexed when it is not, and then debug the wrong thing.
([SO discussion](https://stackoverflow.com/questions/17928576/refresh-android-mediastore-using-adb),
[scrcpy #6852](https://github.com/Genymobile/scrcpy/pull/6852).)

Use the MediaProvider `scan_volume` method instead. It takes a **volume name**, not
a path, which conveniently avoids passing a CJK path on the command line at all:

```bash
adb shell content call --uri content://media --method scan_volume --arg external_primary
```

`cmd media_scanner scan-file <path>` exists from Android 8 and is more targeted,
but is **absent on some stock builds and OEM ROMs** (returns
`cmd: Can't find service: media_scanner`). Try it, fall back to `scan_volume`:

```bash
adb shell cmd media_scanner scan-file "/sdcard/Movies/Dest/x.mp4"   # may not exist
adb shell content call --uri content://media --method scan_volume --arg external_primary
```

Then **verify the index, not just the file** — this is the only way to know the
scan landed:

```bash
adb shell "content query --uri content://media/external/video/media \
  --projection _display_name:duration --where \"_data LIKE '%Dest%'\""
```

Quote that `--where` inside a pushed script; nested quoting through `adb shell`
fails with `Unsupported argument: LIKE`.
