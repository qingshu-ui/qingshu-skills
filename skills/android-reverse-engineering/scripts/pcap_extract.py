#!/usr/bin/env python3
"""Reassemble HTTP conversations from an Android tcpdump pcap.

Handles the parts that bite:
  * SLL2 linktype (276) from `tcpdump -i any` on Linux/Android
  * keeping only TCP payloads
  * chunked transfer decoding, then gzip/deflate
  * keep-alive connections that carry several request/response pairs

Usage:
    python pcap_extract.py capture.pcap
    python pcap_extract.py capture.pcap --port 8089
    python pcap_extract.py capture.pcap --dump out.txt

Stdlib only.
"""
import argparse
import gzip
import re
import struct
import sys
import zlib

# Link-layer header length before the IP header, by pcap linktype.
# 276 = LINUX_SLL2 is what `tcpdump -i any` uses on Linux/Android.
IP_OFFSET = {1: 14, 113: 16, 276: 20, 101: 0}

REQUEST_RE = re.compile(rb"(?:GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS) \S+ HTTP/1\.[01]")
RESPONSE_RE = re.compile(rb"HTTP/1\.[01] \d{3}")


def read_packets(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise SystemExit("file too short to be a pcap")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise SystemExit(f"unknown pcap magic {magic!r}")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off, packets = 24, []
    while off + 16 <= len(data):
        _ts, _tus, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        packets.append(data[off:off + incl])
        off += incl
    return linktype, packets


def half_streams(linktype, packets, only_port=None):
    """Split into unidirectional byte streams keyed by (src,sport,dst,dport).

    Keeping directions separate matters: a keep-alive connection carries both
    the request and the response, and merging them produces a stream where the
    body is glued to the next status line.
    """
    base = IP_OFFSET.get(linktype, 0)
    streams, order = {}, []
    for pkt in packets:
        ip = pkt[base:]
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0x0F) * 4
        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        sport, dport = struct.unpack(">HH", tcp[0:4])
        doff = (tcp[12] >> 4) * 4
        payload = tcp[doff:]
        if not payload:
            continue
        if only_port and only_port not in (sport, dport):
            continue
        src = ".".join(map(str, ip[12:16]))
        dst = ".".join(map(str, ip[16:20]))
        key = (src, sport, dst, dport)
        if key not in streams:
            streams[key] = bytearray()
            order.append(key)
        streams[key].extend(payload)
    return [(k, bytes(streams[k])) for k in order]


def dechunk(buf):
    out, o = b"", 0
    while o < len(buf):
        i = buf.find(b"\r\n", o)
        if i < 0:
            out += buf[o:]
            break
        try:
            n = int(buf[o:i].strip(), 16)
        except ValueError:
            out += buf[o:]
            break
        if n == 0:
            break
        out += buf[i + 2:i + 2 + n]
        o = i + 2 + n + 2
    return out


def decode_body(body, headers):
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = dechunk(body)
    enc = headers.get("content-encoding", "").lower()
    if "gzip" in enc:
        try:
            body = gzip.decompress(body)
        except (OSError, EOFError):
            try:
                body = zlib.decompress(body, -zlib.MAX_WBITS)
            except zlib.error:
                pass
    elif "deflate" in enc:
        try:
            body = zlib.decompress(body)
        except zlib.error:
            pass
    return body


def parse_messages(raw, kind):
    """Split a unidirectional stream into individual HTTP messages."""
    pattern = REQUEST_RE if kind == "request" else RESPONSE_RE
    starts = [m.start() for m in pattern.finditer(raw)]
    if not starts:
        return []
    # tolerate leading keepalive NULs / partial data by starting at each match
    out = []
    for idx, start in enumerate(starts):
        end = starts[idx + 1] if idx + 1 < len(starts) else len(raw)
        chunk = raw[start:end]
        head, _, rest = chunk.partition(b"\r\n\r\n")
        lines = head.decode("latin1").split("\r\n")
        if not lines or not lines[0]:
            continue
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        out.append((lines[0], headers, decode_body(rest, headers)))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--dump", help="write full conversations here")
    ap.add_argument("--port", type=int, help="only this server port")
    ap.add_argument("--max-body", type=int, default=400,
                    help="bytes of body to show in the summary (default 400)")
    args = ap.parse_args()

    linktype, packets = read_packets(args.pcap)
    if linktype not in IP_OFFSET:
        print(f"warning: unknown linktype {linktype}; assuming offset 0", file=sys.stderr)
    print(f"linktype={linktype} packets={len(packets)}")

    halves = half_streams(linktype, packets, args.port)

    # Attach each response to the request on the reverse connection, in order.
    requests_by_conn = {}
    dumped = []
    for key, raw in halves:
        src, sport, dst, dport = key
        msgs = parse_messages(raw, "request")
        if msgs:
            # Key by the request direction itself. A response arrives on the
            # reverse half-stream, so the lookup below swaps src/dst back.
            requests_by_conn.setdefault((src, sport, dst, dport), []).extend(msgs)

    n_req = n_resp = 0
    for key, raw in halves:
        msgs = parse_messages(raw, "response")
        if not msgs:
            continue
        src, sport, dst, dport = key
        # This half is the response direction, so the matching request went
        # from (dst,dport) toward (src,sport).
        peer = requests_by_conn.get((dst, dport, src, sport), [])
        for i, (start_line, headers, body) in enumerate(msgs):
            req = peer[i] if i < len(peer) else None
            n_resp += 1
            print("=" * 72)
            if req:
                n_req += 1
                print(f"REQ  {req[0]}")
                shown = {k: v for k, v in req[1].items()
                         if k in ("key", "value", "sign", "content-type", "debug")
                         or k.startswith("x-")}
                for k, v in shown.items():
                    s = v if len(v) <= 60 else f"{v[:60]}...({len(v)} chars)"
                    print(f"     {k}: {s}")
                if req[2]:
                    try:
                        print(f"     body: {req[2].decode('utf-8')[:args.max_body]}")
                    except UnicodeDecodeError:
                        print(f"     body(hex): {req[2][:64].hex()}")
            else:
                print("REQ  (not paired)")
            print(f"RESP {start_line}  [{len(body)}B]")
            try:
                print(f"     {body.decode('utf-8')[:args.max_body]}")
            except UnicodeDecodeError:
                print(f"     (binary) {body[:64].hex()}")
            print()
            dumped.append((req, start_line, headers, body))

    print(f"messages: requests={n_req} responses={n_resp}")

    if args.dump:
        with open(args.dump, "w", encoding="utf-8", errors="replace") as f:
            for req, status, headers, body in dumped:
                f.write("=" * 72 + "\n")
                if req:
                    f.write("REQ  " + req[0] + "\n")
                    for k, v in req[1].items():
                        f.write(f"  {k}: {v}\n")
                    try:
                        f.write("  body: " + req[2].decode("utf-8") + "\n")
                    except UnicodeDecodeError:
                        f.write("  body(hex): " + req[2].hex() + "\n")
                f.write("RESP " + status + "\n")
                for k, v in headers.items():
                    f.write(f"  {k}: {v}\n")
                try:
                    f.write(body.decode("utf-8") + "\n")
                except UnicodeDecodeError:
                    f.write(body.hex() + "\n")
                f.write("\n")
        print(f"wrote {args.dump}")


if __name__ == "__main__":
    main()
