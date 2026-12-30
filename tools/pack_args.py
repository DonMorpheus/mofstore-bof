#!/usr/bin/env python3
r"""Argument packer for mofstore BOF (Maelstrom / Cobalt Strike inline-execute / coff_runner).

Wire format (identical to Maelstrom's Packer.getbuffer()):
  <L total_inner_bytes>  followed by packed fields:
    int -> '<i'
    str -> '<L len+1' + utf8 bytes + b'\\x00'

mofstore.c go() consumes fields in this exact order (8 fields):
  1. cmd        (int: 1=store, 2=read, 3=list, 4=clean,
                     5=mofcompile (base64 raw .mof text in data_b64 -> mofcomp into ns),
                     6=delete-wql (base64 WQL SELECT in data_b64 -> DeleteInstance each row),
                     7=sub_status (checks filter/consumer named key in root\subscription))
  2. flags      (int: bit0 F_CLEAN_ALL=1 -> clean removes instances AND the CIM class)
  3. ns         (str: e.g. root\\cimv2 or root\\subscription)
  4. cls        (str: CIM class name [A-Za-z_][A-Za-z0-9_]* for cmd 1..4; may be empty/default for 5..7)
  5. key        (str: instance Id key (cmd 1/2/4) or subscription name (cmd 7))
  6. data_b64   (str: base64 payload for store (1), base64 raw .mof for mofcompile (5),
                     base64 WQL SELECT string for delete-wql (6), else "")
  7. sha        (str: sha256 hex of raw bytes for store, else "")
  8. size_bytes (int: raw byte length for store, else 0)
"""
import argparse
import base64
import hashlib
import struct

CMD_MAP = {"store": 1, "read": 2, "list": 3, "clean": 4, "mofcompile": 5, "delete-wql": 6}


def pack_mof_args(cmd, ns=r"root\cimv2", cls="CIM_VaultRecord", key="", data_b64="", sha="", size_bytes=0, clean_all=False):
    if isinstance(cmd, str):
        cmd = CMD_MAP[cmd]
    flags = 1 if clean_all else 0
    inner = bytearray()
    inner += struct.pack("<i", int(cmd))
    inner += struct.pack("<i", flags)
    for s in (ns, cls, key, data_b64, sha):
        b = (s or "").encode("utf-8")
        inner += struct.pack("<L", len(b) + 1) + b + b"\x00"
    inner += struct.pack("<i", int(size_bytes))
    return struct.pack("<L", len(inner)) + bytes(inner)


def main():
    ap = argparse.ArgumentParser(description="Pack arguments for mofstore.x64.o")
    ap.add_argument("--cmd", required=True, choices=["store", "read", "list", "clean", "mofcompile", "delete-wql"])
    ap.add_argument("--ns", default=r"root\cimv2")
    ap.add_argument("--cls", default="CIM_VaultRecord")
    ap.add_argument("--key", default="")
    ap.add_argument("--file", help="local raw file to store (base64+sha256 computed automatically)")
    ap.add_argument("--b64", default="")
    ap.add_argument("--sha", default="")
    ap.add_argument("--size", type=int, default=0)
    ap.add_argument("--clean-all", action="store_true")
    ap.add_argument("-o", "--out", required=True, help="output .bin path")
    a = ap.parse_args()
    b64, sha, size = a.b64, a.sha, a.size
    if a.file:
        raw = open(a.file, "rb").read()
        b64 = base64.b64encode(raw).decode("ascii")
        sha = hashlib.sha256(raw).hexdigest()
        size = len(raw)
    buf = pack_mof_args(a.cmd, a.ns, a.cls, a.key, b64, sha, size, a.clean_all)
    open(a.out, "wb").write(buf)
    print(f"wrote {len(buf)} bytes to {a.out}")


if __name__ == "__main__":
    main()
