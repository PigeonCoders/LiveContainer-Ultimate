#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Patch the embedded SideStore fallback provisioning serial for Apple GSA -20970.

Since 2027-01-01 Apple rejects GrandSlam sign-in requests that carry the all-zero
provisioning serial C02000000000 with -20970.  isideload 1.0.4 / iLoader 2.4.9
switched to C02000010000 (nab138/isideload be83b0a).  The embedded SideStore
used by LiveContainer-Ultimate still contains the old fallback constant in two
forms: a 16-byte Swift small string and an inline getter.  Rewrite both, leaving
the rest of the binary byte-for-byte intact.

The existing Xcode client identity headers required by Apple since 2026-12-25
are already present in the embedded binary and are intentionally kept as-is.
(Unlike PR #35 on the older 3.8.18.3 companion, this patch targets the pinned
3.8.19.1 SideStore component ee63b312... and does not touch clientAppName,
clientBundleID, or DeveloperServices.userAgent.)

Usage:
    python3 patch_sidestore_20970.py --self-test <SideStore binary>
    python3 patch_sidestore_20970.py <input IPA> <output IPA>
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys
import zipfile

TARGET_MEMBER = "Payload/LiveContainer.app/Frameworks/SideStoreApp.framework/SideStore"
IMAGE_BASE = 0x100000000
OLD_SERIAL = b"C02000000000"
NEW_SERIAL = b"C02000010000"
# The getter in the pinned 3.8.19.1 binary, before patching.
OLD_SERIAL_GETTER = (
    0xB204C7E0,  # mov x0, #0x3030303030303030
    0xF2860860,  # movk x0, #0x3043
    0xF2A60640,  # movk x0, #0x3032, lsl #16
    0xD2860601,  # mov x1, #0x3030
    0xF2A60601,  # movk x1, #0x3030, lsl #16
    0xF2FD8001,  # movk x1, #0xec00, lsl #48
    0xD65F03C0,  # ret
)
NOP = 0xD503201F
RET = 0xD65F03C0


def swift_small_string(text: bytes) -> bytes:
    assert len(text) <= 15
    return text.ljust(15, b"\x00") + bytes([0xE0 | len(text)])


def adrp(rd: int, pc: int, target: int) -> int:
    imm = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    if not -(1 << 20) <= imm < (1 << 20):
        raise ValueError("adrp out of range")
    immlo = imm & 3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | rd


def add_imm(rd: int, rn: int, imm: int) -> int:
    if not 0 <= imm <= 0xFFF:
        raise ValueError("add immediate out of range")
    return 0x91000000 | (imm << 10) | (rn << 5) | rd


def ldp(rt: int, rt2: int, rn: int, imm: int = 0) -> int:
    if imm % 8 or not -64 <= imm // 8 <= 63:
        raise ValueError("ldp offset out of range")
    return 0xA9400000 | (((imm >> 3) & 0x7F) << 15) | (rt2 << 10) | (rn << 5) | rt


def _find_unique(blob: bytes, needle: bytes) -> int:
    first = blob.find(needle)
    if first < 0:
        raise ValueError("expected byte pattern not found")
    if blob.find(needle, first + 1) >= 0:
        raise ValueError("byte pattern occurs more than once")
    return first


def apply_patch(blob: bytes) -> bytes:
    data = bytearray(blob)
    serial_off = _find_unique(blob, swift_small_string(OLD_SERIAL))
    getter_off = _find_unique(blob, struct.pack("<7I", *OLD_SERIAL_GETTER))
    serial_vaddr = IMAGE_BASE + serial_off
    getter_pc = IMAGE_BASE + getter_off
    new_words = (
        adrp(2, getter_pc, serial_vaddr),
        add_imm(2, 2, serial_vaddr & 0xFFF),
        ldp(0, 1, 2, 0),
        RET,
        NOP,
        NOP,
        NOP,
    )
    data[serial_off:serial_off + 16] = swift_small_string(NEW_SERIAL)
    struct.pack_into("<7I", data, getter_off, *new_words)
    return bytes(data)


def verify_patched_binary(blob: bytes) -> None:
    if swift_small_string(NEW_SERIAL) not in blob:
        raise AssertionError("new serial small string missing")
    if OLD_SERIAL in blob:
        raise AssertionError("old serial C02000000000 still present")
    if struct.pack("<7I", *OLD_SERIAL_GETTER) in blob:
        raise AssertionError("old inline serial getter still present")
    # Ensure the surrounding login integration is still in place.
    for marker in (
        b"X-Apple-I-SRL-NO",
        b"X-Apple-Client-App-Name",
        b"X-Apple-I-Client-Bundle-Id",
        b"Xcode",
        b"com.apple.dt.Xcode",
    ):
        if marker not in blob:
            raise AssertionError(f"missing unrelated login marker: {marker!r}")


def patch_ipa(in_ipa: str, out_ipa: str) -> None:
    with zipfile.ZipFile(in_ipa, "r") as zin:
        infos = zin.infolist()
        target_info = next((i for i in infos if i.filename == TARGET_MEMBER), None)
        if target_info is None:
            raise SystemExit(f"Embedded SideStore binary not found: {TARGET_MEMBER}")
        patched = apply_patch(zin.read(TARGET_MEMBER))
        verify_patched_binary(patched)
        tmp = out_ipa + ".tmp"
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for info in infos:
                zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                zi.compress_type = info.compress_type
                zi.external_attr = info.external_attr
                zi.internal_attr = info.internal_attr
                zi.create_system = info.create_system
                zi.flag_bits = info.flag_bits
                zout.writestr(zi, patched if info.filename == TARGET_MEMBER else zin.read(info.filename))
        os.replace(tmp, out_ipa)
    with zipfile.ZipFile(out_ipa, "r") as z:
        if z.testzip() is not None:
            raise AssertionError("output IPA is corrupt")
        verify_patched_binary(z.read(TARGET_MEMBER))
    print(f"[OK] wrote patched IPA: {out_ipa}")
    print(f"     SideStore SHA-256: {hashlib.sha256(patched).hexdigest()}")


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--self-test":
        path = sys.argv[2]
        if path.endswith(".ipa"):
            with zipfile.ZipFile(path) as z:
                src = z.read(TARGET_MEMBER)
        else:
            src = open(path, "rb").read()
        out = apply_patch(src)
        verify_patched_binary(out)
        print(f"[OK] self-test passed; SideStore SHA-256: {hashlib.sha256(out).hexdigest()}")
        return 0
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    patch_ipa(sys.argv[1], sys.argv[2])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
