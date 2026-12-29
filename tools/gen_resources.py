#!/usr/bin/env python3
"""Build the Windows resources for osb-bridge (icon + version metadata).

Reads osb-bridge.ico and writes:
  rsrc_windows_amd64.syso  - COFF object with .rsrc (RT_ICON, RT_GROUP_ICON, RT_VERSION)
  rsrc_windows_arm64.syso  - same resources for Windows on ARM64

The Go toolchain links *_windows_<arch>.syso automatically, so no external
resource compiler is needed and the build works the same on Linux, macOS and
Windows CI runners. Only the Python standard library is used.

Usage:
  python3 tools/gen_resources.py [--version X.Y.Z] [--check]

--version defaults to the "const version" value in main.go.
--check verifies that the committed .syso files match freshly generated ones.
"""
import argparse
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ICO_PATH = os.path.join(ROOT, "osb-bridge.ico")
LANG = 0x0409  # en-US

RT_ICON = 3
RT_GROUP_ICON = 14
RT_VERSION = 16


def read_version():
    with open(os.path.join(ROOT, "main.go"), encoding="utf-8") as f:
        m = re.search(r'^const version = "([^"]+)"', f.read(), re.M)
    if not m:
        raise SystemExit("could not find const version in main.go")
    return m.group(1)


def read_ico(path):
    with open(path, "rb") as f:
        data = f.read()
    reserved, typ, count = struct.unpack_from("<HHH", data, 0)
    if reserved != 0 or typ != 1 or count == 0:
        raise SystemExit("not an .ico file: " + path)
    entries = []
    for i in range(count):
        w, h, colors, res, planes, bits, size, off = struct.unpack_from("<BBBBHHII", data, 6 + 16 * i)
        entries.append({"w": w, "h": h, "colors": colors, "planes": planes or 1,
                        "bits": bits or 32, "data": data[off:off + size]})
    return entries


def align4(x):
    return (x + 3) & ~3


def utf16z(s):
    return s.encode("utf-16-le") + b"\x00\x00"


def version_block(key, value_bytes=b"", value_len=0, vtype=1, children=()):
    """One VERSIONINFO node: header, UTF-16 key, value, children; 32-bit aligned."""
    out = bytearray(struct.pack("<HHH", 0, value_len, vtype) + utf16z(key))
    while len(out) % 4:
        out.append(0)
    out += value_bytes
    for i, child in enumerate(children):
        if i:
            while len(out) % 4:
                out.append(0)
        out += child
    struct.pack_into("<H", out, 0, len(out))
    return bytes(out)


def build_version_info(version):
    parts = [int(p) for p in re.findall(r"\d+", version)][:4]
    while len(parts) < 4:
        parts.append(0)
    ms = (parts[0] << 16) | parts[1]
    ls = (parts[2] << 16) | parts[3]
    fixed = struct.pack(
        "<13I",
        0xFEEF04BD,  # dwSignature
        0x00010000,  # dwStrucVersion
        ms, ls,      # dwFileVersion
        ms, ls,      # dwProductVersion
        0x3F,        # dwFileFlagsMask
        0,           # dwFileFlags
        0x00040004,  # dwFileOS = VOS_NT_WINDOWS32
        0x00000001,  # dwFileType = VFT_APP
        0, 0, 0,     # subtype, date
    )
    strings = [
        ("CompanyName", "Open Source Box"),
        ("FileDescription", "osb-bridge: local LAN bridge for Open Source Box simulated circuits"),
        ("FileVersion", version),
        ("InternalName", "osb-bridge"),
        ("LegalCopyright", "Copyright (c) 2026 Open Source Box (osblab). MIT License."),
        ("OriginalFilename", "osb-bridge.exe"),
        ("ProductName", "osb-bridge"),
        ("ProductVersion", version),
    ]
    str_nodes = []
    for k, v in strings:
        vb = utf16z(v)
        str_nodes.append(version_block(k, vb, len(v) + 1, 1))
    table = version_block("040904B0", b"", 0, 1, str_nodes)
    sfi = version_block("StringFileInfo", b"", 0, 1, [table])
    var = version_block("Translation", struct.pack("<HH", LANG, 0x04B0), 4, 0)
    vfi = version_block("VarFileInfo", b"", 0, 1, [var])
    return version_block("VS_VERSION_INFO", fixed, len(fixed), 0, [sfi, vfi])


def build_group_icon(entries):
    grp = bytearray(struct.pack("<HHH", 0, 1, len(entries)))
    for idx, e in enumerate(entries, start=1):
        grp += struct.pack("<BBBBHHIH", e["w"], e["h"], e["colors"], 0, e["planes"], e["bits"], len(e["data"]), idx)
    return bytes(grp)


def build_rsrc(tree):
    """tree: {type_id: {res_id: bytes}}. Returns (.rsrc bytes, relocation offsets)."""
    types = sorted(tree)
    # Level 1: root dir -> type dirs
    off = 16 + 8 * len(types)
    type_dir_off = {}
    for t in types:
        type_dir_off[t] = off
        off += 16 + 8 * len(tree[t])
    lang_dir_off = {}
    for t in types:
        for rid in sorted(tree[t]):
            lang_dir_off[(t, rid)] = off
            off += 16 + 8  # one language
    data_entry_off = {}
    for t in types:
        for rid in sorted(tree[t]):
            data_entry_off[(t, rid)] = off
            off += 16
    data_off = {}
    for t in types:
        for rid in sorted(tree[t]):
            off = align4(off)
            data_off[(t, rid)] = off
            off += len(tree[t][rid])
    buf = bytearray(align4(off))
    relocs = []

    def write_dir(at, items):
        struct.pack_into("<IIHHHH", buf, at, 0, 0, 0, 0, 0, len(items))
        for i, (ident, target, is_dir) in enumerate(items):
            struct.pack_into("<II", buf, at + 16 + i * 8, ident, target | (0x80000000 if is_dir else 0))

    write_dir(0, [(t, type_dir_off[t], True) for t in types])
    for t in types:
        write_dir(type_dir_off[t], [(rid, lang_dir_off[(t, rid)], True) for rid in sorted(tree[t])])
        for rid in sorted(tree[t]):
            write_dir(lang_dir_off[(t, rid)], [(LANG, data_entry_off[(t, rid)], False)])
            blob = tree[t][rid]
            de = data_entry_off[(t, rid)]
            struct.pack_into("<IIII", buf, de, data_off[(t, rid)], len(blob), 0, 0)
            relocs.append(de)
            buf[data_off[(t, rid)]:data_off[(t, rid)] + len(blob)] = blob
    return bytes(buf), relocs


MACHINES = {"amd64": 0x8664, "arm64": 0xAA64}


def build_coff(machine, rsrc, relocs):
    raw_ptr = 60
    reloc_ptr = raw_ptr + len(rsrc)
    sym_ptr = reloc_ptr + len(relocs) * 10
    coff = struct.pack("<HHIIIHH", machine, 1, 0, sym_ptr, 1, 0, 0)
    sec = struct.pack("<8sIIIIIIHHI", b".rsrc\x00\x00\x00", 0, 0, len(rsrc), raw_ptr, reloc_ptr, 0,
                      len(relocs), 0, 0x40000040)
    # IMAGE_REL_AMD64_ADDR32NB = 3, IMAGE_REL_ARM64_ADDR32NB = 2
    rtype = 3 if machine == 0x8664 else 2
    rt = b"".join(struct.pack("<IIH", o, 0, rtype) for o in relocs)
    sym = struct.pack("<8sIHHBB", b".rsrc\x00\x00\x00", 0, 1, 0, 3, 0)
    return coff + sec + rsrc + rt + sym + struct.pack("<I", 4)


def generate(version):
    icons = read_ico(ICO_PATH)
    tree = {
        RT_ICON: {i + 1: e["data"] for i, e in enumerate(icons)},
        RT_GROUP_ICON: {1: build_group_icon(icons)},
        RT_VERSION: {1: build_version_info(version)},
    }
    rsrc, relocs = build_rsrc(tree)
    return {arch: build_coff(m, rsrc, relocs) for arch, m in MACHINES.items()}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", default=None)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    version = args.version or read_version()
    out = generate(version)
    bad = False
    for arch, blob in out.items():
        path = os.path.join(ROOT, f"rsrc_windows_{arch}.syso")
        if args.check:
            old = open(path, "rb").read() if os.path.exists(path) else b""
            status = "OK" if old == blob else "MISMATCH"
            bad |= old != blob
            print(f"{status}: {os.path.basename(path)} (version {version})")
        else:
            with open(path, "wb") as f:
                f.write(blob)
            print(f"wrote {os.path.basename(path)} ({len(blob)} bytes, version {version})")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
