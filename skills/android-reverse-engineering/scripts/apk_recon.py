#!/usr/bin/env python3
"""First pass over an unknown APK using only the Python stdlib.

Why Python and not shell utilities: `unzip`, `strings` and `aapt2` are frequently
absent (no SDK on PATH, minimal Windows/POSIX boxes), and `unzip`/`Expand-Archive`
also fail outright on Android APKs because res/ contains names that collide when
case-folded. zipfile lets us read the central directory without extracting, and
read individual entries byte-wise, which is all this needs.

Usage:
    python apk_recon.py app.apk
    python apk_recon.py app.apk --strings      # also mine libapp.so for routes
    python apk_recon.py app.apk --extract out   # extract, skipping case collisions
"""
import argparse
import collections
import os
import re
import sys
import zipfile

FRAMEWORK_MARKERS = [
    ("libflutter.so", "FLUTTER", "Dart AOT - business logic is in libapp.so, NOT in dex"),
    ("libapp.so", None, None),
    ("libreactnativejni.so", "REACT NATIVE", "check assets/index.android.bundle (often plain JS)"),
    ("libhermes.so", "REACT NATIVE (Hermes)", "bytecode, not readable as JS"),
    ("libil2cpp.so", "UNITY (IL2CPP)", "target global-metadata.dat"),
    ("libmonobdwgc-2.0.so", "XAMARIN", "managed assemblies under assemblies/"),
    ("libkivy.so", "PYTHON (kivy)", "look for .pyc in assets"),
    ("libgodot_android.so", "GODOT", "look for .pck asset"),
]

ATTENTION = re.compile(
    r"kernel_blob\.bin|index\.android\.bundle|network_security_config|global-metadata\.dat"
)


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


def read_manifest_facts(zf):
    """Best-effort facts from AndroidManifest.xml without aapt2.

    The manifest is binary XML. Rather than parse the chunk format, decode as
    UTF-16LE and pick the most frequent string that looks like a package id.
    Frequencies disambiguate the app's own package (repeated in several chunks)
    from the many android.*/androidx.* permission and intent constants.
    """
    try:
        raw = zf.read("AndroidManifest.xml")
    except KeyError:
        return {}
    txt = raw.decode("utf-16-le", "ignore")
    cands = re.findall(r"[a-z][a-z0-9_]+(?:\.[a-z0-9_]+){2,}", txt)
    bad = re.compile(r"^(android|androidx|com\.google|com\.android|dalvik|java|kotlin)\.")
    scored = collections.Counter(c for c in cands if not bad.match(c))
    facts = {}
    if scored:
        # prefer the most repeated; tie-break on longer, more specific names
        pkg = max(scored.items(), key=lambda kv: (kv[1], len(kv[0])))[0]
        facts["package"] = pkg
    return facts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("apk")
    ap.add_argument("--strings", action="store_true", help="mine libapp.so for API routes/models")
    ap.add_argument("--extract", metavar="DIR", help="extract, skipping case collisions")
    args = ap.parse_args()

    if not os.path.isfile(args.apk):
        sys.exit(f"no such file: {args.apk}")

    zf = zipfile.ZipFile(args.apk)
    infos = zf.infolist()

    print("=" * 60)
    print(f"APK        : {args.apk}")
    print(f"size       : {human(os.path.getsize(args.apk))}")
    print(f"entries    : {len(infos)}")

    facts = read_manifest_facts(zf)
    for k, v in facts.items():
        print(f"{k:<11}: {v}")
    print()

    # ---- ABIs -------------------------------------------------------------
    print("=" * 60, "\nNATIVE ABIs")
    abis = sorted({i.filename.split("/")[1] for i in infos
                   if i.filename.startswith("lib/") and i.filename.count("/") >= 2})
    if abis:
        for a in abis:
            print(f"  {a}")
        print()
        if abis == ["arm64-v8a"]:
            print("  ! arm64 only -> INSTALL_FAILED_NO_MATCHING_ABIS on a bare x86_64")
            print("    emulator. Needs an image with ARM translation, or a real device.")
            print("    Check: adb shell getprop ro.product.cpu.abilist")
    else:
        print("  none (pure Java/Kotlin - jadx will show real logic)")
    print()

    # ---- framework --------------------------------------------------------
    print("=" * 60, "\nFRAMEWORK")
    names = {os.path.basename(i.filename) for i in infos}
    found = False
    for marker, label, hint in FRAMEWORK_MARKERS:
        if marker in names:
            if label:
                print(f"  {label}: {hint}")
                found = True
    if not found:
        print("  no known native framework marker -> likely plain Java/Kotlin or RN without JNI")
    print()

    # ---- packaging signals ------------------------------------------------
    print("=" * 60, "\nPACKAGING SIGNALS")
    name_list = zf.namelist()
    signals = {
        "assets/flutter_assets/kernel_blob.bin":
            "DEBUG FLUTTER BUILD - Dart snapshot IS recoverable",
        "assets/index.android.bundle":
            "JS bundle present - often readable as plain JS",
        "res/xml/network_security_config.xml":
            "may indicate pinning / user-CA trust settings",
        "assets/bin/Data/Managed/Metadata/global-metadata.dat":
            "IL2CPP metadata - the string table you want",
    }
    hits = 0
    for path, msg in signals.items():
        if path in name_list:
            print(f"  {path}\n    -> {msg}")
            hits += 1
        elif any(path.split("/")[-1] in n and path.startswith(n.split("/")[0]) for n in name_list):
            print(f"  (variant of {path} present)")
            hits += 1
    if "lib/arm64-v8a/libapp.so" in name_list and not hits:
        print("  release Flutter build: no kernel_blob.bin, so NO Dart source is recoverable.")
        print("  Plan for black-box observation + string mining instead of code reading.")
        hits += 1
    if not hits:
        print("  (none)")
    print()

    # ---- size profile -----------------------------------------------------
    print("=" * 60, "\nLARGEST ENTRIES")
    for i in sorted(infos, key=lambda x: x.file_size, reverse=True)[:12]:
        print(f"  {human(i.file_size):>12}  {i.filename}")
    print()

    # ---- optional string mining ------------------------------------------
    if args.strings:
        target = "lib/arm64-v8a/libapp.so"
        if target not in zf.namelist():
            target = next((n for n in zf.namelist()
                           if n.startswith("lib/") and n.endswith("libapp.so")), None)
        if not target:
            print("no libapp.so to mine")
        else:
            print("=" * 60, f"\nSTRING MINING {target}")
            data = zf.read(target)
            strs = [m.group().decode("latin1")
                    for m in re.finditer(rb"[\x20-\x7e]{6,}", data)]
            routes = sorted({s for s in strs if re.fullmatch(r"/?api/v\d+/[\w/]+", s)})
            models = sorted({s for s in strs if re.search(r"[A-Z]\w*(?:Model|Request|Response)\(", s)})
            print(f"  strings: {len(strs):,}")
            print(f"  distinct API routes: {len(routes)}")
            for r in routes[:40]:
                print(f"    {r}")
            if len(routes) > 40:
                print(f"    ... and {len(routes) - 40} more")
            if models:
                print(f"  model toString fragments: {len(models)}")
                for mo in models[:20]:
                    print(f"    {mo}")
            print()
            print("  caveat: AOT strings are scattered and unrelated entries sit adjacent,")
            print("  so proximity implies nothing. Treat each hit as a name to test.")
    print()

    # ---- optional extraction ---------------------------------------------
    if args.extract:
        out = args.extract
        os.makedirs(out, exist_ok=True)
        seen, written, skipped = set(), 0, 0
        for i in infos:
            key = i.filename.lower()
            if key in seen:
                # second spelling of the same path: on a case-insensitive
                # filesystem the second write would clobber the first
                skipped += 1
                print(f"  skip (case collision): {i.filename}")
                continue
            seen.add(key)
            try:
                zf.extract(i, out)
                written += 1
            except (OSError, ValueError):
                skipped += 1
        print("=" * 60, f"\nEXTRACTED {written} entries to {out} (skipped {skipped} case collisions)")


if __name__ == "__main__":
    main()
