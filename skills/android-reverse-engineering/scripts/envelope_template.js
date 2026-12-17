#!/usr/bin/env node
/**
 * Skeleton client for an app using the RSA-wrapped AES envelope
 * (see references/protocol-patterns.md, Pattern A + B).
 *
 * Fill in the four marked values from your captures, then `node envelope_template.js`
 * to prove the handshake before building anything on top of it.
 *
 * Why a template rather than a library: the exact shapes vary (raw byte keys vs
 * ASCII JSON keys, PKCS#1 vs raw padding, which endpoints are enveloped). Getting
 * one working request end-to-end against a captured reference is the milestone
 * that matters; after that the rest is repetition.
 */
const crypto = require("crypto");
const http = require("http");
const https = require("https");

// ---------------------------------------------------------------------------
// 1. CONFIGURE from your captures
// ---------------------------------------------------------------------------
const HOST = "api.example.com";          // host header value exactly as the app sends it
const PORT = 8089;
const SCHEME = "http";                    // "http" | "https"
const KEY_PATH = "/api/v3/support/keys"; // bootstrap endpoint returning public_key
const UA = "Dart/3.9 (dart:io)";

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const randAscii = (n = 16) =>
  Array.from(crypto.randomBytes(n), (b) => ALPHABET[b % ALPHABET.length]).join("");

function request(path, headers, body) {
  return new Promise((resolve, reject) => {
    const mod = SCHEME === "https" ? https : http;
    const req = mod.request(
      { host: HOST, port: PORT, path, method: "POST", headers },
      (res) => {
        const bufs = [];
        res.on("data", (c) => bufs.push(c));
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers,
                                      body: Buffer.concat(bufs) }));
      }
    );
    req.on("error", reject);
    req.setTimeout(30000, () => req.destroy(new Error("timeout")));
    if (body && body.length) req.write(body);
    req.end();
  });
}

function dechunk(buf) {
  const out = [];
  let o = 0;
  while (o < buf.length) {
    const i = buf.indexOf("\r\n", o);
    if (i < 0) { out.push(buf.slice(o)); break; }
    const n = parseInt(buf.slice(o, i).toString(), 16);
    if (!Number.isFinite(n) || n === 0) break;
    out.push(buf.slice(i + 2, i + 2 + n));
    o = i + 2 + n + 2;
  }
  return Buffer.concat(out);
}

function bodyText(res) {
  let b = res.body;
  if (res.headers["transfer-encoding"] === "chunked") b = dechunk(b);
  if ((res.headers["content-encoding"] || "").includes("gzip")) {
    try { b = require("zlib").gunzipSync(b); } catch (_) {}
  }
  return b;
}

// business signature: md5 of sorted k=v joined by & (no secret) - verify first!
const sign = (o) =>
  crypto.createHash("md5")
    .update(Object.keys(o).sort().map((k) => `${k}=${o[k]}`).join("&"), "utf8")
    .digest("hex");

// ---------------------------------------------------------------------------
// 2. bootstrap the server public key
// ---------------------------------------------------------------------------
async function fetchPublicKey() {
  const res = await request(KEY_PATH, {
    host: `${HOST}:${PORT}`, "content-type": "application/json", "content-length": 2,
  }, Buffer.from("{}"));
  const j = JSON.parse(bodyText(res).toString());
  if (j.code !== 200) throw new Error(`key fetch failed: ${JSON.stringify(j).slice(0, 200)}`);
  return j.data.public_key;
}

// ---------------------------------------------------------------------------
// 3. one enveloped call
// ---------------------------------------------------------------------------
async function call(publicKey, path, params, envelopeExtras = {}) {
  const key = randAscii(16);
  const iv = randAscii(16);

  // NOTE: compact JSON, and do not pre-pad - the cipher pads exactly once.
  const envelope = {
    platform: "android", version: "1.0.0",
    noncestr: randAscii(16), timestamp: Math.floor(Date.now() / 1000),
    identifier: "dv_" + crypto.randomBytes(16).toString("hex"),
    channel: "upgrade", token: "",
    ...envelopeExtras,
  };

  const enc = (buf) => {
    const c = crypto.createCipheriv("aes-128-cbc", Buffer.from(key), Buffer.from(iv));
    return Buffer.concat([c.update(buf), c.final()]).toString("hex").toUpperCase();
  };

  const value = enc(Buffer.from(JSON.stringify(envelope), "utf8"));
  const keyHdr = crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
    Buffer.from(JSON.stringify({ key, iv }), "utf8")
  ).toString("base64");

  const headers = {
    Host: `${HOST}:${PORT}`, "user-agent": UA, accept: "application/json",
    "content-type": "application/json", value, key: keyHdr, debug: "false",
    "content-length": 0,
  };
  let body = Buffer.alloc(0);
  if (params) {
    const p = { ...params, sign: sign(params) };
    body = Buffer.from(JSON.stringify({ params: enc(Buffer.from(JSON.stringify(p), "utf8")) }));
    headers["content-length"] = body.length;
  }

  const res = await request(path, headers, body);
  const text = bodyText(res).toString("utf8").trim();
  const hex = text.replace(/^"|"$/g, "");

  // response may carry a signed key header, or be plaintext, or be empty on error
  if (res.headers.key) {
    const mat = JSON.parse(
      crypto.publicDecrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
        Buffer.from(res.headers.key, "base64")).toString("utf8"));
    const isHex = /^[0-9A-Fa-f]+$/.test(hex) && hex.length % 2 === 0 && hex.length >= 16;
    if (!isHex) return { status: res.status, raw: text, json: safeJson(text) };
    const d = crypto.createDecipheriv("aes-128-cbc", Buffer.from(mat.key), Buffer.from(mat.iv));
    let pt;
    try {
      pt = Buffer.concat([d.update(Buffer.from(hex, "hex")), d.final()]).toString("utf8");
    } catch (e) {
      return { status: res.status, error: "decrypt failed: " + e.message, raw: text.slice(0, 200) };
    }
    pt = pt.replace(/^"|"$/g, "");
    return { status: res.status, plaintext: pt, json: safeJson(pt) };
  }
  return { status: res.status, plaintext: hex, json: safeJson(hex) };
}

function safeJson(s) {
  try { return JSON.parse(s); } catch (_) { return null; }
}

// ---------------------------------------------------------------------------
// 4. self-test: prove one request against a captured reference
// ---------------------------------------------------------------------------
(async () => {
  const pub = await fetchPublicKey();
  console.log("public_key loaded,", pub.split("\n").length, "lines");

  // Replace with a boring read endpoint that needs no credentials.
  const r = await call(pub, "/api/v3/tools/domain", null);
  console.log("status:", r.status);
  console.log("json  :", JSON.stringify(r.json).slice(0, 300));

  if (r.error) {
    console.log("\nDecrypt failed. Check, in order:");
    console.log("  1. is the decoded key header ASCII JSON, or raw bytes?");
    console.log("  2. is your `value` length the same as a capture's for a similar payload?");
    console.log("  3. did you double-pad?");
    console.log("  4. is the response signature PKCS#1 (00 01 ff...) rather than raw?");
  }
})();
