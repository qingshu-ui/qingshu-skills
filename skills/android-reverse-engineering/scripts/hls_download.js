#!/usr/bin/env node
/**
 * Download an HLS stream and concatenate it into one file.
 *
 * Handles the AES-128 variant that these apps commonly use:
 *   #EXT-X-KEY:METHOD=AES-128,URI=".../index.key",IV=0x...
 *
 * Usage:
 *   node hls_download.js <m3u8-url> <output.ts> [--ffmpeg]
 *
 *   --ffmpeg   remux the result to .mp4 with -c copy after downloading
 *
 * Design notes:
 *  - fetches with bounded concurrency, but writes strictly in playlist order
 *    (order matters; parallel writes would interleave the stream)
 *  - retries each segment a few times, since signed URLs occasionally hiccup
 *  - refuses to write a partial file: throws if any segment fails permanently
 */
const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const https = require("https");
const { execFileSync } = require("child_process");

const UA = "Dart/3.9 (dart:io)";
const CONCURRENCY = 4;
const RETRIES = 3;

function get(url) {
  return new Promise((resolve, reject) => {
    let hops = 0;
    const go = (u) => {
      // Pick the transport per hop: a redirect may cross http<->https, so
      // choosing once from the original URL breaks on the very first redirect.
      let parsed;
      try {
        parsed = new URL(u);
      } catch (e) {
        return reject(new Error(`bad URL: ${u.slice(0, 100)}`));
      }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return reject(new Error(`unsupported protocol ${parsed.protocol}`));
      }
      const mod = parsed.protocol === "https:" ? https : http;
      const req = mod.get(u, { headers: { "User-Agent": UA, accept: "*/*" } }, (res) => {
        if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && hops++ < 6) {
          res.resume();
          return go(new URL(res.headers.location, u).toString());
        }
        if (res.statusCode !== 200 && res.statusCode !== 206) {
          res.resume();
          return reject(new Error(`HTTP ${res.statusCode} ${u.slice(0, 100)}`));
        }
        const bufs = [];
        res.on("data", (c) => bufs.push(c));
        res.on("end", () => resolve(Buffer.concat(bufs)));
        res.on("error", reject);
      });
      req.on("error", reject);
      req.setTimeout(60000, () => req.destroy(new Error("timeout")));
    };
    go(url);
  });
}

async function resolveMediaPlaylist(url) {
  const text = (await get(url)).toString();
  if (!text.startsWith("#EXTM3U")) throw new Error("not an HLS playlist");
  // master playlist: descend into the last (usually highest) variant
  if (text.includes("#EXT-X-STREAM-INF")) {
    const variants = text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
    if (!variants.length) throw new Error("master playlist with no variants");
    const sub = new URL(variants[variants.length - 1], url).toString();
    return resolveMediaPlaylist(sub);
  }
  return { text, base: url };
}

function parsePlaylist(text, base) {
  let key = null;
  let iv = null;
  const segments = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("#EXT-X-KEY:")) {
      if (/METHOD=NONE/.test(line)) { key = null; iv = null; continue; }
      if (!/METHOD=AES-128/.test(line)) continue;      // SAMPLE-AES unsupported
      const uri = (line.match(/URI="([^"]+)"/) || [])[1];
      const ivHex = (line.match(/IV=0x([0-9a-fA-F]+)/) || [])[1];
      if (!uri) throw new Error("AES-128 key without URI");
      key = new URL(uri, base).toString();
      iv = ivHex ? Buffer.from(ivHex.padStart(32, "0"), "hex") : null;
    } else if (!line.startsWith("#")) {
      segments.push(new URL(line, base).toString());
    }
  }
  return { key, iv, segments };
}

async function downloadHls(m3u8Url, dest) {
  const { text, base } = await resolveMediaPlaylist(m3u8Url);
  const { key: keyUrl, iv, segments } = parsePlaylist(text, base);
  if (!segments.length) throw new Error("playlist has no segments");

  let keyBuf = null;
  if (keyUrl) {
    keyBuf = await get(keyUrl);
    if (keyBuf.length !== 16) throw new Error(`key is ${keyBuf.length} bytes, expected 16`);
  }
  console.log(`  segments=${segments.length} key=${keyBuf ? "AES-128" : "none"}`);

  const results = new Array(segments.length);
  let next = 0;
  const worker = async () => {
    for (;;) {
      const i = next++;
      if (i >= segments.length) return;
      let lastErr;
      for (let attempt = 0; attempt < RETRIES; attempt++) {
        try {
          let buf = await get(segments[i]);
          if (keyBuf) {
            const d = crypto.createDecipheriv("aes-128-cbc", keyBuf, iv || Buffer.alloc(16, 0));
            d.setAutoPadding(true);
            buf = Buffer.concat([d.update(buf), d.final()]);
          }
          results[i] = buf;
          lastErr = null;
          break;
        } catch (e) {
          lastErr = e;
          await new Promise((r) => setTimeout(r, 600 * (attempt + 1)));
        }
      }
      if (lastErr) throw new Error(`segment ${i}: ${lastErr.message}`);
    }
  };
  await Promise.all(Array.from({ length: CONCURRENCY }, worker));

  const out = fs.createWriteStream(dest);
  let total = 0;
  for (const b of results) {
    out.write(b);
    total += b.length;
  }
  await new Promise((r) => out.end(r));
  return total;
}

async function main() {
  const args = process.argv.slice(2);
  const remux = args.includes("--ffmpeg");
  const [url, dest] = args.filter((a) => !a.startsWith("--"));
  if (!url || !dest) {
    console.error("usage: node hls_download.js <m3u8-url> <output.ts> [--ffmpeg]");
    process.exit(2);
  }
  const n = await downloadHls(url, dest);
  console.log(`wrote ${n} bytes -> ${dest}`);

  // Verify TS sync so a silently-truncated download is caught immediately.
  const head = fs.readFileSync(dest).subarray(0, 188 * 20);
  let ok = 0;
  for (let i = 0; i + 188 <= head.length; i += 188) if (head[i] === 0x47) ok++;
  console.log(`  TS sync: ${ok}/${Math.floor(head.length / 188)} packets`);
  if (ok < Math.floor(head.length / 188) * 0.9) {
    console.warn("  warning: TS sync failures - the stream may not be MPEG-TS");
  }

  if (remux) {
    const mp4 = dest.replace(/\.[^.]+$/, "") + ".mp4";
    execFileSync("ffmpeg", ["-y", "-v", "error", "-i", dest, "-c", "copy",
      "-bsf:a", "aac_adtstoasc", "-movflags", "+faststart", mp4], { stdio: "inherit" });
    console.log(`remuxed -> ${mp4}`);
  }
}

if (require.main === module) {
  main().catch((e) => { console.error("error:", e.message); process.exit(1); });
}
module.exports = { downloadHls };
