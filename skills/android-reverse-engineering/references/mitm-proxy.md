# MITM: key substitution on a plaintext bootstrap

Use when the request/response bodies are encrypted, passive capture only gives you
ciphertext, and the **public key that protects them is fetched over plaintext
HTTP**. This is the highest-leverage technique in this domain: it turns an opaque
protocol into a readable one in a single pass.

If TLS is in play and you would have to defeat certificate pinning, this technique
is not applicable as written — see the note at the end.

## The idea

```
                      ┌──────────────────────────┐
  app ──GET /keys────> │  proxy (your code)       │ ──GET /keys──> real server
      <── your pubkey─┤                          │ <── real pubkey
                      │                          │
  app ──req(enc to    │  1. decrypt with your priv│ ──req(enc to real pub)–> server
         your key)────┤  2. log plaintext        │
      <── res, re-enc─┤  3. re-encrypt for app   │ <── res (signed by server)
         + forged sig │  4. forge response sig   │
                      └──────────────────────────┘
```

The app trusts whatever key it downloaded, so serving your own lets you read
everything. Toward the real server you behave as a normal client using the real
key, so responses remain valid and get re-encrypted for the app.

## Implementation

Two details decide whether this works, and both are easy to get wrong.

### 1. Serve the key locally — do not merely rewrite it in flight

If you only rewrite the response body, the app may already have cached the real
key from an earlier launch, and your requests will carry material your private key
cannot unwrap. Serve the bootstrap endpoint yourself, with no upstream call:

```js
if (path.includes("/support/keys")) {
  const payload = JSON.stringify({ code: 200,
    data: { public_key: MY_PUB, timezone: "Asia/Shanghai" }, msg: "success" });
  res.writeHead(200, { "content-type": "application/json; charset=utf-8",
                       "content-length": Buffer.byteLength(payload) });
  return res.end(payload);
}
```

**Persist the keypair across restarts.** The app caches the key; if you regenerate
on every start, later requests carry material only the *previous* process could
unwrap. Load from disk if present.

```js
let MY_PUB, MY_PRIV;
if (fs.existsSync(PRIV) && fs.existsSync(PUB)) { /* reuse */ }
else { /* generate and write both */ }
```

### 2. Forge the response signature with your own private key

The server signs its response AES material. After re-encrypting the reply for the
app, you must produce a matching signature — and since the app trusts *your* key,
you sign with *your* private key:

```js
const fresh = { key: randAscii(16), iv: randAscii(16) };
const body  = aesEnc(plaintext, fresh);
const h = { ...upstreamHeaders };
delete h["content-encoding"]; delete h["transfer-encoding"];
h["key"] = rsaSign(fresh, MY_PRIV);      // PKCS#1 v1.5, privateEncrypt
h["content-length"] = body.length;
```

Getting the padding wrong here is silent: the app just fails to decrypt and shows
a generic network error. If the app worked before you added rewriting and breaks
after, check the padding mode of your forge first.

## Redirecting the device

Two approaches; the first is far more reliable.

### Hosts override (needs root)

```bash
# 10.0.2.2 is the host loopback as seen from an emulator
cat > /data/local/tmp/hosts.new <<EOF
127.0.0.1 localhost
10.0.2.2 api.example.com
10.0.2.2 cdn.example.com
EOF
adb root && sleep 3
adb shell 'mount --bind /data/local/tmp/hosts.new /system/etc/hosts'
adb shell cat /system/etc/hosts      # verify
```

**Pitfalls, all observed:**

- Needs root. As `uid=2000(shell)` the mount fails with a misleading
  `mount: bad /etc/fstab: No such file or directory`, not a permission error.
  Check `adb shell id` first.
- The bind mount is **tmpfs: it disappears on reboot**, and a later session will
  silently capture nothing. Re-verify before trusting a capture.
- To undo: `adb shell umount /system/etc/hosts`.

### IPtables redirect

Works without DNS control but is more fragile and easier to leave behind. Prefer
hosts.

## Answering the app's health checks

A surprising number of apps fail to start (blank screen, or all requests erroring)
because they probe CDN reachability first and abort on failure. Watch the proxy log
for `GET /` against several hosts and answer them:

```js
if (req.method === "GET" && (path === "/" || path === "")) {
  return res.end("ACCESS DEFINE");   // whatever the real probe returns
}
```

If the app still renders blank, check whether your re-encrypted replies are being
rejected: the Dart-side log (`adb logcat | grep flutter`) often reveals a type
error inside response parsing, which points at a malformed reply rather than a
wrong key.

## Verifying the capture is real

Before asking a human to reproduce a flow, confirm the pipeline end-to-end:

1. Proxy is listening (`ss -ltn | grep 8089`, or a raw `nc` from the device).
2. Hosts redirect is mounted (cat it, do not assume).
3. Restart the app and see a request land in the log.
4. Confirm the plaintext of at least one request you can sanity-check (e.g. a
   `page:1` listing call).

Only then ask for user action. Asking someone to drive the app into a dead
collector wastes their time and undermines trust in the rest of the analysis.

## Logging: what to keep and what to strip

Log the decrypted request params and response body — that is the entire point —
but be aware this captures credentials, bearer tokens, phone numbers and user ids
in clear. Write logs to a directory that is git-ignored, and strip them before
sharing or committing. See the hygiene section of SKILL.md.

## When TLS and pinning are in play

This technique does not defeat TLS. If the bootstrap is `https://` with pinning,
options in rough order of effort are: a Frida hook against the pinning check, a
pinned-cert bypass via an LSPosed module, or patching the APK's network security
config. All of these are more invasive than key substitution, and all of them can
break app integrity checks. Confirm pinning actually exists before investing —
many apps talk HTTPS with no pinning, in which case a user-installed CA plus a
proxy is enough.
