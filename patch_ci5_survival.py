#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_ci5_survival.py  (V1 - Chicken Invaders 5 v1.30 iOS)

Patch uveIOSframework IPA (CI5 1.30) - SURVIVAL patch set.

Phan tich static (capstone + trace-tag harvest + assert .cpp mapping) da xac
dinh chuoi chet cua player trong binary CI5:

  [moi nguy] dan/trung/ga/thien thach/boss va cham
      -> GameObject::checkCrashCollisions (0x1003B76B8)   (dispatch va cham the chat,
         duyet container [this+0x220], guard isServer flag [g+0x38]+0x10+0x2E0)
      -> PlayerObject::takeDamage         (0x1004F38FC, virtual - vtable slot
         chua ptr tai file 0x94C770)
           - chi chay khi state == 3 ([this+0x40])
           - gate hasShield (0x1004F2FD8): duyet satellite list [this+0x2280],
             check byte flag [elem+0x365] -> co shield => return 0, KHONG chet
           - setState(4) qua 0x1003B762C = chuyen state chet DUY NHAT trong binary
           - spawn 4 hieu ung no + them vao scene [g+0x38]+0x10+0x468->+0x1F8
           - notify GameController -> mat mang / respawn / game over

Patch mac dinh (SURVIVAL):
  E1 0x4F2FD8  hasShield            -> mov w0,#1; ret  (luon "co shield":
                    takeDamage luon return 0; tick bo qua crash-check)
  E2 0x4F38FC  takeDamage           -> mov w0,#0; ret  (vo hieu hoa toan bo
                    chuoi chet: khong no, khong tru mang, khong game over)
  E3 0x3B76B8  checkCrashCollisions -> mov w0,#0; ret  (khong dispatch va cham
                    the chat - gà/thien thach/boss - god-mode cua ban trong CI4)

Ket qua: player khong no khi trung dan/trung/ga/thien thach/boss, mang va
power khong bi tru, khong bao gio game over.

Cach dung:
  python3 patch_ci5_survival.py --ipa ci5.ipa
  python3 patch_ci5_survival.py --ipa ci5.ipa --out ci5_patched.ipa
  python3 patch_ci5_survival.py --ipa ci5.ipa --dry-run
  python3 patch_ci5_survival.py --ipa ci5.ipa --no-scan

Install:
  Jailbroken: copy .tipa vao /Applications hoac mo bang Filza
  Sideload:  re-sign bang ldid -S hoac codesign, roi AltStore/Sideloadly
"""
import argparse
import struct
import sys
import zipfile
from pathlib import Path

# ================= SURVIVAL patch registry (verified by byte signature) =====
SURVIVAL_PATCHES = [
    dict(
        label="E1",
        file_off=0x4F2FD8,
        expect=bytes.fromhex("FF0301D1"),          # sub sp, sp, #0x40
        patch=bytes.fromhex("20008052" "C0035FD6"),  # mov w0,#1 ; ret
        desc="hasShield -> always true (takeDamage never kills; tick skips crash-check)",
    ),
    dict(
        label="E2",
        file_off=0x4F38FC,
        expect=bytes.fromhex("FFC303D1"),          # sub sp, sp, #0xF0
        patch=bytes.fromhex("00008052" "C0035FD6"),  # mov w0,#0 ; ret
        desc="PlayerObject::takeDamage -> return 0 (ONLY death transition, disabled)",
    ),
    dict(
        label="E3",
        file_off=0x3B76B8,
        expect=bytes.fromhex("FFC305D1"),          # sub sp, sp, #0x170
        patch=bytes.fromhex("00008052" "C0035FD6"),  # mov w0,#0 ; ret
        desc="checkCrashCollisions -> return 0 (no solid-body crash dispatch)",
    ),
]

# ================= scan fallback (context window around each site) ==========
# window = 16 bytes dau function (prologue + stp dau tien), patch_off = 0
for p in SURVIVAL_PATCHES:
    p.setdefault("scan", None)
SURVIVAL_PATCHES[0]["scan"] = bytes.fromhex("FF0301D1" + "FD7BBDA9")   # + stp x29,x30,[sp,#0x30]
SURVIVAL_PATCHES[1]["scan"] = bytes.fromhex("FFC303D1" + "EB2B076D")   # + stp d11,d10,[sp,#0x70]
SURVIVAL_PATCHES[2]["scan"] = bytes.fromhex("FFC305D1" + "FC6F11A9")   # + stp x28,x27,[sp,#0x110]

# ================= helpers =================

def u32_at(data, off):
    return struct.unpack_from("<I", data, off)[0]


def scan_pattern(data, window, lo=0x671C, hi=0x671C + 0x64759C):
    """Find 4-aligned occurrences of `window` bytes in __text file range."""
    hay = bytes(data[lo:hi])
    hits = []
    start = 0
    while True:
        i = hay.find(window, start)
        if i == -1:
            break
        if (lo + i) % 4 == 0:
            hits.append(lo + i)
        start = i + 1
    return hits


# ================= Mach-O / IPA =================

def find_executable_name(zf):
    candidates = []
    for name in zf.namelist():
        parts = name.split("/")
        if len(parts) == 3 and parts[0] == "Payload" and parts[1].endswith(".app"):
            if "." not in parts[2] and parts[2] != "PkgInfo":
                candidates.append(name)
    if not candidates:
        for name in zf.namelist():
            if name.endswith("uveIOSframework.app/uveIOSframework"):
                return name
        raise SystemExit("Khong thay executable.")
    candidates.sort(key=lambda n: zf.getinfo(n).file_size, reverse=True)
    return candidates[0]


def find_code_signature(data):
    if data[:4] != b"\xcf\xfa\xed\xfe":
        return None
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x1D:  # LC_CODE_SIGNATURE
            dataoff = struct.unpack_from("<I", data, off + 8)[0]
            datasize = struct.unpack_from("<I", data, off + 12)[0]
            return (dataoff, datasize)
        off += cmdsize
    return None


def invalidate_code_signature(data):
    sig = find_code_signature(data)
    if not sig:
        return False, "No LC_CODE_SIGNATURE found"
    dataoff, datasize = sig
    if dataoff + datasize > len(data):
        return False, f"Signature OOB: {dataoff}+{datasize}"
    for i in range(datasize):
        data[dataoff + i] = 0
    return True, f"Zeroed {datasize} bytes at 0x{dataoff:X}"


# ================= main =================

def parse_list(s):
    if not s:
        return []
    return [x.strip().upper() for x in s.split(",") if x.strip()]


def main():
    ap = argparse.ArgumentParser(description="Patch CI5 IPA (SURVIVAL E1-E3)")
    ap.add_argument("--ipa", required=True)
    ap.add_argument("--out", default="ci5_patched.ipa")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-sign", action="store_true", help="Skip signature invalidation")
    ap.add_argument("--patches", default="E1,E2,E3")
    ap.add_argument("--no-scan", action="store_true")
    args = ap.parse_args()

    ipa_path = Path(args.ipa)
    if not ipa_path.exists():
        print(f"Khong thay file: {ipa_path}")
        return 1

    with zipfile.ZipFile(ipa_path, "r") as zf:
        names = zf.namelist()
        exe_name = find_executable_name(zf)
        print(f"Executable: {exe_name}")
        data = bytearray(zf.read(exe_name))
        all_data = {n: zf.read(n) for n in names}

    print(f"Binary size: {len(data)} bytes")

    selected = parse_list(args.patches)
    patches_applied = []
    n_ok = 0
    print(f"\n[SURVIVAL] patches: {','.join(selected)}, scan={'OFF' if args.no_scan else 'ON'}")

    for p in SURVIVAL_PATCHES:
        if p["label"] not in selected:
            continue
        off = p["file_off"]
        resolved = None
        status = ""
        if off + 4 <= len(data) and bytes(data[off:off + 4]) == p["expect"]:
            resolved = off
            status = "hardcoded"
        elif not args.no_scan and p.get("scan"):
            hits = scan_pattern(data, p["scan"])
            good = [h for h in hits if h + 4 <= len(data) and bytes(data[h:h + 4]) == p["expect"]]
            if len(good) == 1:
                resolved = good[0]
                status = f"scan (0x{resolved:X})"
            elif len(good) > 1:
                print(f"  [{p['label']}] AMBIGUOUS scan hits {[hex(h) for h in good]} -- SKIP")
                continue
            else:
                print(f"  [{p['label']}] NOT FOUND (hardcoded mismatch + scan 0 hits) -- SKIP")
                continue
        else:
            cur = bytes(data[off:off + 4]).hex() if off + 4 <= len(data) else "OOB"
            print(f"  [{p['label']}] MISMATCH @0x{off:X}: expect {p['expect'].hex()}, got {cur} -- SKIP")
            continue

        old = bytes(data[resolved:resolved + 4]).hex()
        if not args.dry_run:
            data[resolved:resolved + 8] = p["patch"]
        patches_applied.append((resolved, old, p["patch"].hex(), p["desc"]))
        print(f"  [{p['label']}] OK 0x{resolved:06X}  {old} -> {p['patch'].hex()}  ({status})  {p['desc']}")
        n_ok += 1

    print(f"\n{'='*65}")
    print(f"  TOTAL PATCHES: {n_ok}")
    print(f"{'='*65}")

    if args.dry_run:
        print("\n[dry-run] Khong ghi file.")
        return 0

    if not args.no_sign:
        print("\n[SIGN] Invalidating code signature...")
        ok, msg = invalidate_code_signature(data)
        print(f"  {msg}")
        if not ok:
            print("  (Re-sign bang ldid -S / codesign neu can)")

    print(f"\n[OUT] Writing IPA: {args.out}")
    all_data[exe_name] = bytes(data)
    out_path = Path(args.out)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for n in names:
            zout.writestr(n, all_data[n])
    print(f"\nDone: {out_path} ({out_path.stat().st_size} bytes)")

    print("\nInstall:")
    print("  Jailbroken: copy vao /Applications hoac mo bang Filza (.tipa)")
    print("  Sideload: re-sign bang ldid -S, roi AltStore/Sideloadly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
