# Flutter AOT targets

If the APK contains `lib/arm64-v8a/libapp.so` plus `libflutter.so`, you are looking
at a Flutter release build. The stopping rules change:

- **`classes.dex` is a shell.** There is no business logic in it. jadx on a
  Flutter app yields Android boilerplate and third-party SDKs only. Do not spend
  an hour there expecting to find the API client.
- **There is no Dart source to recover.** A release build has no
  `kernel_blob.bin` (that only ships in debug builds). If you were hoping to walk
  `assets/flutter_assets/` for a snapshot, verify first:

  ```bash
  ls assets/flutter_assets/kernel_blob.bin    # almost always absent in release
  ```

  Absent means: plan for black-box observation, string mining, and traffic
  analysis rather than code reading.

## What the AOT snapshot still gives you

`libapp.so` embeds a **string table**. It is not structure-preserving, but it is
extremely informative. A plain ASCII sweep recovers:

- **API routes.** In one target, ~150 distinct `/api/v3/...` paths came straight
  out of the snapshot, which effectively handed over the entire endpoint map.
- **Header and parameter names** (`x-device-id`, `x-platform`, `model`, `page`).
- **Dart model `toString()` templates.** These appear as literal fragments like
  `LoginRequestModel(channel: ` and enumerate the model's field names.
- **Chinese UI strings** (as UTF-16LE) naming features you cannot otherwise see.

No `strings` binary? A six-line Python sweep is equivalent and always available:

```python
import re
d = open("libapp.so", "rb").read()   # e.g. lib/arm64-v8a/libapp.so
for m in re.finditer(rb"[\x20-\x7e]{6,}", d):
    print(hex(m.start()), m.group().decode("latin1"))
```

Or let the bundled script do it and group the output for you:

```bash
python scripts/apk_recon.py app.apk --strings
```

**Mine the model names deliberately.** A fragment `XxxModel(field1: ` tells you
both the class and the field order. When you find one, grep for the class name to
collect its siblings — schemas often surface this way before you ever see a
request.

**Caveat:** strings are scattered and unrelated strings sit adjacent, so you
cannot infer relationships from proximity. Treat every hit as a name to test, not
as a fact.

## Reading a Dart-ish error from logcat

`adb logcat | grep flutter` is the fastest diagnostic for response-shape problems.
A line like:

```
❌ 获取帖子列表失败: type 'String' is not a subtype of type 'int' of 'index'
```

means the app parsed a *decrypted* body and the JSON did not match its model —
i.e. your crypto is fine but the payload is wrong (wrong field types, or you
returned a wrapper the app does not expect). That is a very different fix from a
decryption error, and much more actionable than a blank screen.

## Device/emulator constraints

`libapp.so` ships only for the ABIs present in `lib/`. An arm64-only APK cannot run
on a bare x86_64 emulator; you need an image with ARM translation
(`ro.product.cpu.abilist` containing `arm64-v8a`, or
`ro.enable.native.bridge.exec` set). Check before installing; there is no
workaround that avoids the native libs.

## Media and assets

Flutter apps often keep non-code resources in `assets/flutter_assets/` — fonts,
images, `AssetManifest.json`, sometimes JSON configs. These are plain files you can
read directly after extraction. Real API data will not be there; it comes over the
network.

Media playback frequently goes through a plugin (`media_kit`, `video_player`), so
stream URLs are fetched via the app's own HTTP client and are visible to your
proxy like any other request — look for `.m3u8` / `.mp4` / `.mp3` strings in
replies rather than in the binary.
