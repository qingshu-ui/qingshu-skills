# Parsing a pcap from an Android device

`tcpdump -i any` on Android produces a pcap whose link layer is **not** Ethernet.
Getting this wrong yields either zero streams or garbage, so check the globals
first.

## Global header

```
offset 0..3   magic          a1 b2 c3 d4 (big-endian) or d4 c3 b2 a1 (little)
offset 4..23  ...
linktype at the END of the 24-byte global header (bytes 20..23)
```

`tcpdump -i any` on Linux/Android typically uses **linktype 276 = LINUX_SLL2**.

| linktype | name | IP header starts at |
|---|---|---|
| 1 | Ethernet | 14 |
| 113 | LINUX_SLL | 16 |
| 276 | LINUX_SLL2 | **20** |

A mis-parse that treats SLL2 as Ethernet will read garbage IPv4 headers and find
no TCP streams at all. Verify by printing the linktype before anything else.

## Reassembling streams

Group packets by `(src_ip, src_port, dst_ip, dst_port)`, and normalise direction by
the server port so a conversation forms two clean streams. Concatenating payloads
in capture order is good enough for these short-lived HTTP exchanges.

Beware: the first packet of a capture can contain a leading run of zero bytes
(TCP keepalive / partial header), which is why naive `startswith(b"HTTP/1.1")`
checks fail. Search for the header rather than anchoring at offset 0.

```python
import struct

def streams(path):
    d = open(path, "rb").read()
    magic = d[:4]
    assert magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"), magic
    snap, net = struct.unpack("<I", d[16:20])[0], struct.unpack("<I", d[20:24])[0]
    off, out = 24, {}
    while off + 16 <= len(d):
        ts, tus, incl, orig = struct.unpack("<IIII", d[off:off+16]); off += 16
        pkt = d[off:off+incl]; off += incl
        ip = pkt[{1: 14, 113: 16, 276: 20}.get(net, 0):]
        if len(ip) < 20 or ip[9] != 6:      # not TCP
            continue
        ihl = (ip[0] & 0xF) * 4
        src = ".".join(map(str, ip[12:16])); dst = ".".join(map(str, ip[16:20]))
        sport, dport = struct.unpack(">HH", ip[ihl:ihl+4])
        doff = (ip[ihl+12] >> 4) * 4
        payload = ip[ihl+doff:]
        if not payload:
            continue
        key = (src, sport, dst, dport)
        out.setdefault(key, bytearray()).extend(payload)
    return out
```

## Dechunk and gunzip

HTTP/1.1 responses with `Transfer-Encoding: chunked` must be de-chunked before
gzip, in that order:

```python
def dechunk(buf):
    out, o = b"", 0
    while o < len(buf):
        i = buf.find(b"\r\n", o)
        if i < 0:
            out += buf[o:]; break
        try:
            n = int(buf[o:i], 16)
        except ValueError:
            out += buf[o:]; break
        if n == 0:
            break
        out += buf[i+2:i+2+n]
        o = i + 2 + n + 2
    return out
```

Then: find the `\r\n\r\n` boundary, parse headers case-insensitively, and if
`content-encoding: gzip`, `gzip.decompress`. Doing gzip before dechunk fails with
`Not a gzipped file` — a confusing error that looks like corruption.

## What to look for

Print, for each stream, the request line and the header set. From that you learn:

- **which hosts** the app talks to (and therefore which to add to your hosts file)
- **header names** that suggest an envelope (`key`, `value`, `sign`, `debug`)
- **payload lengths** — comparing the hex length across similar requests reveals
  whether your own client is over-padding

Real example of the payoff: a captured `value` header of 352 hex chars (176 bytes)
versus a reimplementation's 384 (192 bytes) pinpointed a double-padding bug
immediately, purely from a length comparison.

## If the ports are unusual

Non-standard ports (8089, 8888, 9000) are common in this kind of app. Filter on
the port you observe rather than assuming 80/443, and scan the target IP for open
ports if the app's configured host refuses to answer:

```python
for port in (80, 443, 8080, 8089, 8443):
    s = socket.socket(); s.settimeout(4)
    try: s.connect((ip, port)); print(port, "OPEN")
    except Exception: pass
    finally: s.close()
```

A service returning `502 Bad Gateway` on every path usually means it is a reverse
proxy needing an exact `Host: <domain>:<port>` header — not that it is down. Raw
socket requests with the right `Host` succeed where a client library that rewrites
`Host` fails. In Python this means using `http.client` with
`putrequest(..., skip_host=True)` and setting `host` yourself; `urllib` overrides
it and will return 502 for seemingly no reason.
