#!/usr/bin/env python3
"""Record address-independent facts from an extracted Mach-O kernelcache.

This intentionally stops at static format/architecture/fileset inspection. It
does not infer kernel process/task offsets, emit exploit primitives, or modify
the Cyanide runtime admission path.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from pathlib import Path
from typing import Any


MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 0xC
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 2 | 0x80000000
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_BUILD_VERSION = 0x32
LC_FILESET_ENTRY = 0x80000035


def fail(message: str) -> None:
    raise SystemExit(f"error: {message}")


def read_c_string(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\0", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("utf-8", errors="replace")


def parse_macho(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) < 32:
        fail("kernelcache is shorter than a Mach-O 64-bit header")

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from(
        "<IiiIIIII", data, 0
    )
    if magic != MH_MAGIC_64:
        fail(f"expected MH_MAGIC_64, got 0x{magic:08x}")
    if cputype != CPU_TYPE_ARM64:
        fail(f"expected ARM64 cputype, got 0x{cputype:08x}")
    if filetype != MH_FILESET:
        fail(f"expected MH_FILESET kernelcache, got filetype 0x{filetype:x}")
    if 32 + sizeofcmds > len(data):
        fail("Mach-O load-command region is outside the file")

    segments: list[dict[str, Any]] = []
    fileset_entries: list[dict[str, Any]] = []
    uuid = None
    platforms: list[dict[str, Any]] = []
    offset = 32

    for index in range(ncmds):
        if offset + 8 > len(data):
            fail(f"load command {index} is truncated")
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmdsize < 8 or offset + cmdsize > len(data):
            fail(f"load command {index} has invalid size {cmdsize}")

        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                fail("LC_SEGMENT_64 is truncated")
            (
                _cmd,
                _cmdsize,
                raw_name,
                vmaddr,
                vmsize,
                fileoff,
                filesize,
                maxprot,
                initprot,
                nsects,
                seg_flags,
            ) = struct.unpack_from("<II16sQQQQIIII", data, offset)
            segments.append(
                {
                    "name": raw_name.split(b"\0", 1)[0].decode("ascii", errors="replace"),
                    "vmaddr": f"0x{vmaddr:x}",
                    "vmsize": f"0x{vmsize:x}",
                    "fileoff": f"0x{fileoff:x}",
                    "filesize": f"0x{filesize:x}",
                    "maxprot": maxprot,
                    "initprot": initprot,
                    "nsects": nsects,
                    "flags": f"0x{seg_flags:x}",
                }
            )
        elif cmd == LC_UUID:
            if cmdsize >= 24:
                uuid = data[offset + 8 : offset + 24].hex()
        elif cmd == LC_FILESET_ENTRY:
            if cmdsize < 32:
                fail("LC_FILESET_ENTRY is truncated")
            vmaddr, fileoff, entry_id_offset, _reserved = struct.unpack_from(
                "<QQII", data, offset + 8
            )
            entry_id = read_c_string(data, offset + entry_id_offset)
            fileset_entries.append(
                {
                    "id": entry_id,
                    "vmaddr": f"0x{vmaddr:x}",
                    "fileoff": f"0x{fileoff:x}",
                }
            )
        elif cmd == LC_BUILD_VERSION and cmdsize >= 24:
            platform, minos, sdk, ntools = struct.unpack_from("<IIII", data, offset + 8)
            platforms.append(
                {
                    "platform": platform,
                    "minos": f"0x{minos:x}",
                    "sdk": f"0x{sdk:x}",
                    "ntools": ntools,
                }
            )

        offset += cmdsize

    kernel_entry = next((entry for entry in fileset_entries if entry["id"] == "com.apple.kernel"), None)
    if kernel_entry is None:
        fail("kernelcache has no com.apple.kernel fileset entry")

    segment_by_name = {segment["name"]: segment for segment in segments}
    report: dict[str, Any] = {
        "schema": 1,
        "status": "static-only",
        "target": {},
        "input": {
            "kernelcache_name": path.name,
            "kernelcache_size": path.stat().st_size,
            "kernelcache_sha256": hashlib.sha256(data).hexdigest(),
        },
        "macho": {
            "magic": f"0x{magic:08x}",
            "filetype": "MH_FILESET",
            "cputype": f"0x{cputype & 0xffffffff:08x}",
            "cpusubtype": f"0x{cpusubtype & 0xffffffff:08x}",
            "is_arm64e": (cpusubtype & 0x00FFFFFF) == (CPU_SUBTYPE_ARM64E & 0x00FFFFFF),
            "ncmds": ncmds,
            "sizeofcmds": sizeofcmds,
            "flags": f"0x{flags:08x}",
            "reserved": f"0x{reserved:08x}",
            "uuid": uuid,
            "segments": segments,
            "fileset_entry_count": len(fileset_entries),
            "kernel_entry": kernel_entry,
            "build_versions": platforms,
        },
        "static_layout_facts": {
            "text": segment_by_name.get("__TEXT"),
            "text_exec": segment_by_name.get("__TEXT_EXEC"),
            "data": segment_by_name.get("__DATA"),
            "data_const": segment_by_name.get("__DATA_CONST"),
        },
        "process_layout": {
            "status": "not-derived",
            "runtime_validation_required": True,
            "reason": "Static Mach-O facts are recorded without turning them into kernel process/task offsets.",
        },
        "fileset_entries": fileset_entries,
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernelcache", type=Path)
    parser.add_argument("--device", required=True)
    parser.add_argument("--build", required=True)
    parser.add_argument("--os-version", required=True)
    parser.add_argument("--ipsw-name", required=True)
    parser.add_argument("--ipsw-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    if args.device != "iPhone17,3" or args.build != "24A446" or args.os_version != "27.0.1":
        fail("this analyzer is pinned to iPhone17,3 / iOS 27.0.1 / 24A446")
    if not args.kernelcache.is_file():
        fail(f"kernelcache does not exist: {args.kernelcache}")

    report = parse_macho(args.kernelcache)
    report["target"] = {
        "machine": args.device,
        "marketing_name": "iPhone 16",
        "os_version": args.os_version,
        "build": args.build,
        "ipsw_name": args.ipsw_name,
        "ipsw_sha256": args.ipsw_sha256,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "kernelcache_sha256": report["input"]["kernelcache_sha256"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
