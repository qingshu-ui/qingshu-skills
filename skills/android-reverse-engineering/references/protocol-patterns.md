# Protocol patterns

Catalogue of request/response schemes seen in real Android apps, with the
recognition cues and the exact code that defeats each. Work through them in order
of how cheap they are to test.

## Contents

- [Recognition checklist](#recognition-checklist)
- [Pattern A: RSA-wrapped AES envelope](#pattern-a-rsa-wrapped-aes-envelope)
- [Pattern B: response signature header](#pattern-b-response-signature-header)
- [Pattern C: unsalted MD5 request signature](#pattern-c-unsalted-md5-request-signature)
- [Pattern D: JWT bearer](#pattern-d-jwt-bearer)
- [Pattern E: per-endpoint asymmetry](#pattern-e-per-endpoint-asymmetry)
- [Debugging order of operations](#debugging-order-of-operations)

## Recognition checklist

Dump one request and one response, then answer:

1. Are there headers carrying base64 or hex? (`key`, `value`, `sign`, `sig`,
   `nonce`, `timestamp`, `X-Sign`, `Authorization`)
2. Is the body hex? Uppercase hex of a multiple of 32 chars strongly implies
   AES-CBC ciphertext (each byte = 2 hex chars; a block = 32 chars).
3. Does the response body look like `"<HEX>"` — hex wrapped in JSON quotes? That
   is a ciphertext quoted as a JSON string.
4. Does the response carry a header the *request* did not? That is usually a
   signature or a server-chosen key.
5. Is the key-bootstrap endpoint itself plaintext HTTP? Then the scheme is
   breakable by substitution regardless of the cipher.

## Pattern A: RSA-wrapped AES envelope

**Cue:** `key` header (base64, 172 chars → 128 bytes) + `value` header (uppercase
hex) + body `{"params":"<hex>"}`.

**Scheme:**

```
key header   = RSA_PKCS1_v1_5_encrypt( {"key":"<16 ascii>","iv":"<16 ascii>"} )
value header = AES_128_CBC(json envelope, key, iv) -> UPPERCASE hex
body         = {"params": AES_128_CBC(json args, key, iv) -> UPPERCASE hex}
```

The same AES material encrypts both the header envelope and the body params.
The RSA public key is fetched at runtime from a bootstrap endpoint.

**Confirm the decoded key material is ASCII, not raw bytes:**

```python
raw = base64.b64decode(key_header)
print(len(raw), raw[:40])
# 128 b'{"key":"example-key-1234","iv":"example-iv-56789"}'   <- JSON (synthetic)
# 128 b'#?G0\xd3\xa7{\x0e...'                                 <- raw 16+16
```

**Node encryption:**

```js
const key = randAscii(16), iv = randAscii(16);
const blob = JSON.stringify({ key, iv });            // NO whitespace
const keyHdr = crypto.publicEncrypt(
  { key: pub, padding: crypto.constants.RSA_PKCS1_PADDING },
  Buffer.from(blob, "utf8")).toString("base64");

const c = crypto.createCipheriv("aes-128-cbc", Buffer.from(key), Buffer.from(iv));
const value = Buffer.concat([c.update(Buffer.from(json, "utf8")), c.final()])
  .toString("hex").toUpperCase();
```

**Common failure: the payload is one block too long.** If a captured `value` is
352 hex chars (176 bytes) and yours is 384 (192 bytes), you are padding twice or
using a non-compact JSON serializer. Python's `json.dumps` adds a space after
`:` — use `separators=(",", ":")`.

## Pattern B: response signature header

**Cue:** response has a `key` header but the request had no equivalent; the body
is hex; the app never sends a private key.

**Scheme:** the server performs a raw private-key operation over the AES material
it chose for this response. You verify it with the *public* key you already have.

```js
const mat = crypto.publicDecrypt(
  { key: pub, padding: crypto.constants.RSA_PKCS1_PADDING },
  Buffer.from(resp.headers.key, "base64")).toString("utf8");
const { key, iv } = JSON.parse(mat);
const d = crypto.createDecipheriv("aes-128-cbc", Buffer.from(key), Buffer.from(iv));
const plaintext = Buffer.concat([d.update(Buffer.from(hex, "hex")), d.final()]);
```

**Distinguish raw vs PKCS#1 padding by looking at the decrypted block:**

```
raw:   00 01 ff ff ... ff 00 <payload>
raw-nopad: 00 00 ... 00 <payload>
```

If `RSA_NO_PADDING` gives you `00 01 ff...` then the scheme used PKCS#1 v1.5, and
when *forging* one you must use `privateEncrypt(..., RSA_PKCS1_PADDING)`. A raw
`RSA_NO_PADDING` forge produces a block the client rejects with no useful error.

**Forging for a MITM** (so the app accepts your re-encrypted reply):

```js
function rsaSign(mat, priv) {
  const json = Buffer.from(JSON.stringify({ key: mat.key, iv: mat.iv }), "utf8");
  return crypto.privateEncrypt({ key: priv, padding: crypto.constants.RSA_PKCS1_PADDING },
    json).toString("base64");
}
```

## Pattern C: unsalted MD5 request signature

**Cue:** a `sign` / `sig` param alongside business fields, often accompanied by
`noncestr` and `timestamp`.

**Test the boring hypothesis first.** It is shockingly often:

```python
sign = md5("&".join(f"{k}={v}" for k, v in sorted(params.items())))
```

Verify against one capture immediately:

```python
p = {"page": 1, "type": "hot"}
s = "&".join(f"{k}={p[k]}" for k in sorted(p))
assert hashlib.md5(s.encode()).hexdigest() == captured
# "page=1&type=hot" -> 29c23ab1b3a2775e5450db006f820ea1
```

Variants to try if the plain form fails, in order:

1. values only, sorted keys
2. `k=v` with a `&`, plus a constant suffix/prefix found in the binary
3. the same string uppercased, or MD5 hex → uppercase
4. JSON with `sort_keys=True` and compact separators

Do **not** start with salt brute-forcing. If the plain form fails, first check
whether the *value set* is wrong — an extra field present in the client's dict
(prepended, or a constant your probe omits) changes the digest entirely. Recover
the exact field set from a capture.

**Error messages are a fingerprint.** A missing signature typically yields a
distinct code (`签名错误`, 401) from a **wrong** signature, and a missing required
field yields a third (`参数错误`). Use these to bisect which fields the server
actually reads.

## Pattern D: JWT bearer

**Cue:** a `token` field in the envelope, or `Authorization: Bearer eyJ...`.

```
eyJhbGciOiJIUzI1NiJ9 . eyJpYXQiOi... . <sig>
```

Decode the payload (it is unauthenticated base64) to learn scopes and expiry:

```bash
echo '<payload>' | base64 -d 2>/dev/null
```

Send it exactly as the app does — if the app puts it inside an encrypted envelope
field rather than a header, matching that matters. Tokens in captures are **live**;
treat them as secrets and advise the user to invalidate.

## Pattern E: per-endpoint asymmetry

Not every route is enveloped. Frequently observed mixed behaviour in one app:

| Route | Request | Response |
|---|---|---|
| `/support/keys` | plaintext | plaintext JSON |
| `/tools/domain` | encrypted | encrypted (has `key` header) |
| `/system/smsCountryCodes` | encrypted | **plaintext JSON** |
| `/tools/version_check` | encrypted | encrypted |

Consequences for your client:

- Handle a response with **no** `key` header (plaintext) and **with** one (hex).
- Handle an **empty body plus a `key` header** — that is a rejected request, not
  something to decrypt. Guard the decipher or you get
  `wrong final block length` and lose the response entirely.
- Distinguish "server said no" (`{"code":8,"message":"...页面错误..."}`) from
  "my envelope was malformed" (`aes 解密失败`). They lead to different fixes.

## Debugging order of operations

When you cannot get a request accepted, work strictly in this order. Each step
eliminates a whole class of bug:

1. **Does the key header decode to ASCII JSON?** If not, your framing is wrong.
2. **Is `value` length an exact multiple of 32 hex chars, and does it match a
   capture's length for similar payloads?** If longer, you have a padding or
   serialization bug. This is the most common cause.
3. **Do two independent AES implementations agree on the same input?** Diff
   Python vs Node on a fixed key/iv/plaintext. If they differ, one is truncating
   or not padding.
4. **Does the server reject with a decrypt error or a business error?** Decrypt
   error → still framing. Business error → framing is fine, now fix the params.
5. **Are all required business fields present?** Compare the full field set with
   a capture, including constants like `platform`, `version`, `channel`.
6. **Only now** suspect the signature.

### Do the arithmetic before you debug

A surprisingly large share of envelope bugs are settled by counting bytes, with no
network calls at all. Work the ciphertext length backwards:

```
176 bytes ciphertext  ->  <=175 bytes plaintext   (11 blocks)
192 bytes ciphertext  ->  161..175 bytes?         NO: see below
```

PKCS#7 **always** adds at least one byte, and pads up to the next multiple of 16.
So the plaintext window for `N` ciphertext blocks is `16*(N-1)+1 .. 16*N`. For 176
bytes that is **161–175**, and a 175-byte envelope lands exactly on the top edge,
padding by a single block.

Two classic mistakes both push you one block too far and give `192`/`384`:

| mistake | cause |
|---|---|
| double padding | you pre-padded *and* the cipher padded |
| non-compact JSON | `": "` and `", "` turn 175 bytes into 188 |

Getting this arithmetic right first tells you the target length to hit, so you can
recognise success before you ever get a 200.

### Falsify, don't assert — and use controls

The most reliable way to settle a hypothesis about the envelope is to **send a
deliberately wrong variant and confirm the server rejects it**, with a
known-good control immediately before and after. A single failing request proves
nothing (it could be throttling or a transient error); a fail *sandwiched between
two passes* is conclusive.

```
A) JSON blob key/iv (expected OK)    -> 200
B) raw 32-byte key||iv (hypothesis)  -> rejected
A) JSON blob key/iv (control again)  -> 200     <- B had no excuse
```

This converts "I believe the key is JSON" into "the server parses it as JSON, and
here is the evidence."

### Throttling is indistinguishable from failure

Bursty probing on these APIs commonly returns a generic controller error
(`页面错误！请稍后再试～` / code 8) with **no** key header. That is exactly what a
malformed envelope looks like, so you will "fix" working code in circles.

When you see a generic failure after a burst:

1. Send a **known-good request as a control**.
2. If the control also fails → you are throttled. Back off 60–90 s and retry
   unchanged. Do not change your code.
3. If the control passes → the problem is genuinely your request.

Rate-limit headers (`X-Rate-Limit-Remaining`, `429`) are a bonus signal, but the
control request is what actually settles it.
