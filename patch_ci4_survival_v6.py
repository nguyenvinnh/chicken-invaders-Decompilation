# -*- coding: utf-8 -*-
"""
patch_ci4_survival_v6.py

Patch uveIOSframework IPA (Chicken Invaders 4 v1.20) - SURVIVAL patch set.

Phan tich static (LIEF/capstone/FunctionStarts/RTTI-assert-tags) da xac dinh
chuoi chet cua player trong binary:

  [moi nguy] va cham / dan dich
      -> GameObject::checkCrashCollisions (0x10037356C)  (dispatch loop)
      -> PlayerObject::takeDamage        (0x1004ACCC4)   (virtual, vtable slot 0x160)
           - chi chay khi state == 3
           - check hasShield (0x1004AC6C4): neu co shield -> return 0 (khong chet)
           - setState(4) == CHUYEN STATE CHET DUY NHAT trong ca binary
           - spawn 4 hieu ung no + am thanh + camera
           - notify GameController (0x1003717A8) -> mat mang / respawn / game over

Patch mac dinh (SURVIVAL):
  E1 0x4AC6C4  hasShield           -> mov w0,#1; ret   (player luon "co shield":
                    takeDamage luon return 0, tick bo qua crash-check)
  E2 0x4ACCC4  takeDamage          -> mov w0,#0; ret   (vo hieu hoa toan bo
                    chuoi chet: khong no, khong tru mang, khong game over)
  E3 0x37356C  checkCrashCollisions-> mov w0,#0; ret   (god-mode cu: khong
                    dispatch va cham the chat - gà/thien thach/boss)
  E4 0x3735A8  cbnz -> B 0x37369C                      (bo qua block death #1)
  E5 0x373700  cbnz -> B 0x3737D8                      (bo qua block death #2)

Ket qua: player khong no khi trung dan/trung/ga/thien thach/boss,
mang va power khong bi tru, khong bao gio game over.

Extras (khong bat mac dinh):
  v3           cap power 9->99, force power 99, isUpgradeAllowed->true
  death-bonus  18 SUB#1->ADD#1 (V4) - lam tang mang/power/ammo thay vi giam
  abcd         A/B/C/D cua V5 - chu y: A/C/D nam trong UfoSaucerChicken.cpp
               (accumulator HP cua class dich), B nam trong Egg.cpp. Khong
               phuc vu muc tieu "player khong chet", de OFF de tranh lam
               UFO/egg khong the bi pha huy.
  god          alias cua E3+E4+E5 (bay gio la default nen khong co tac dung them)

Cach dung:
  python3 patch_ci4_survival_v6.py --ipa ci4.ipa
  python3 patch_ci4_survival_v6.py --ipa ci4.ipa --out out.ipa
  python3 patch_ci4_survival_v6.py --ipa ci4.ipa --dry-run
  python3 patch_ci4_survival_v6.py --ipa ci4.ipa --extras v3
  python3 patch_ci4_survival_v6.py --ipa ci4.ipa --no-survival   (chi extras)
"""

import argparse
import struct
import sys
import zipfile
from pathlib import Path

# ================= SURVIVAL patch registry (verified by byte signature) =====
# Moi entry: label -> dict(file_off, expect_bytes, patch_bytes, desc)
SURVIVAL_PATCHES = [
    dict(
        label="E1",
        file_off=0x4AC6C4,
        expect=bytes.fromhex("FF0301D1"),          # sub sp, sp, #0x40  (hasShield prologue)
        patch=bytes.fromhex("20008052" + "C0035FD6"),  # mov w0,#1 ; ret
        desc="hasShield -> always true (takeDamage never kills; tick skips crash-check)",
    ),
    dict(
        label="E2",
        file_off=0x4ACCC4,
        expect=bytes.fromhex("FF0304D1"),          # sub sp, sp, #0x100 (takeDamage prologue)
        patch=bytes.fromhex("00008052" + "C0035FD6"),  # mov w0,#0 ; ret
        desc="PlayerObject::takeDamage -> return 0 (ONLY death transition in binary, disabled)",
    ),
    dict(
        label="E3",
        file_off=0x37356C,
        expect=bytes.fromhex("FFC305D1"),          # sub sp, sp, #0x170 (checkCrash prologue)
        patch=bytes.fromhex("00008052" + "C0035FD6"),  # mov w0,#0 ; ret
        desc="checkCrashCollisions -> return 0 (no solid-body crash dispatch)",
    ),
    dict(
        label="E4",
        file_off=0x3735A8,
        expect=bytes.fromhex("A9070035"),          # cbnz w9, +0x94
        patch=bytes.fromhex("3D000014"),           # b 0x37369C
        desc="cbnz -> B (skip death block #1 in checkCrashCollisions)",
    ),
    dict(
        label="E5",
        file_off=0x373700,
        expect=bytes.fromhex("C9060035"),          # cbnz w9, +0xD8
        patch=bytes.fromhex("36000014"),           # b 0x3737D8
        desc="cbnz -> B (skip death block #2 in checkCrashCollisions)",
    ),
]

# ================= Legacy V3 targets (extras) ==============================
CHECK_CRASH = 0x37356C
CBNZ_DEATH_CHECKS = [(0x3735A8, 0x37369C), (0x373700, 0x3737D8)]
SET_POWER_FUNCS = [0x5A4A54, 0x5C513C, 0x5CC7DC, 0x5E3478]
CMP_9_OFFSETS = [
    0x5A3A9C, 0x5A4A94, 0x5A7880, 0x5B1DDC, 0x5BAFD4,
    0x5C5180, 0x5CC824, 0x5DB260, 0x5E34B8,
]
IS_UPGRADE_OFFSETS = [0x4B2AFC, 0x34AA78]

# ================= Legacy V4 death-bonus targets (extras) ==================
DEATH_BONUS_PATCHES = [
    (0x070350, 0xD1000508, 0x91000508, "SUB X8,X8,#1->ADD [X19+0x70]", "LIVES"),
    (0x1A17C8, 0x51000508, 0x11000508, "SUB W8,W8,#1->ADD [X19+0x70]", "LIVES"),
    (0x5F45F0, 0x51000508, 0x11000508, "SUB W8,W8,#1->ADD [X24+0x44]", "POWER"),
    (0x5F4814, 0x51000508, 0x11000508, "SUB W8,W8,#1->ADD [X24+0x44]", "POWER"),
    (0x5F4A34, 0x51000508, 0x11000508, "SUB W8,W8,#1->ADD [X21+0x44]", "POWER"),
    (0x5F4AEC, 0x51000508, 0x11000508, "SUB W8,W8,#1->ADD [X22+0x44]", "POWER"),
    (0x5F4CCC, 0x51000508, 0x11000508, "SUB W8,W8,#1->ADD [X25+0x44]", "POWER"),
    (0x1A87E8, 0x51000529, 0x11000529, "SUB W9,W9,#1->ADD [X8+0x60]", "AMMO"),
    (0x5EA2B8, 0x51000508, 0x11000508, "SUB W8,W8,#1->ADD [X22+0x60]", "AMMO"),
    (0x5EA4E8, 0x51000508, 0x11000508, "SUB W8,W8,#1->ADD [X21+0x60]", "AMMO"),
    (0x5EA77C, 0x51000508, 0x11000508, "SUB W8,W8,#1->ADD [X21+0x60]", "AMMO"),
    (0x5EA83C, 0x51000508, 0x11000508, "SUB W8,W8,#1->ADD [X21+0x60]", "AMMO"),
    (0x5ED668, 0x51000528, 0x11000528, "SUB W8,W9,#1->ADD [X19+0x38]", "COUNTER"),
    (0x5EDB5C, 0x51000528, 0x11000528, "SUB W8,W9,#1->ADD [X19+0x38]", "COUNTER"),
    (0x5EDCF8, 0x51000528, 0x11000528, "SUB W8,W9,#1->ADD [X19+0x38]", "COUNTER"),
    (0x5EDE20, 0x51000528, 0x11000528, "SUB W8,W9,#1->ADD [X19+0x38]", "COUNTER"),
    (0x06E770, 0xD1000529, 0x91000529, "SUB X9,X9,#1->ADD [X8+0x790]", "GLOBAL"),
    (0x070758, 0xD1000508, 0x91000508, "SUB X8,X8,#1->ADD [X22+0x790]", "GLOBAL"),
]

# ================= V5 A/B/C/D (extras) =====================================
ABCD_PATCHES = [
    dict(label="A", file_off=0x4ED284, expect=0x1E682800, patch=0x1E683800,
         desc="fadd d0,d0,d8 -> fsub (UfoSaucerChicken damage accumulator sign flip)"),
    dict(label="B", file_off=0x326AA8, expect=0x51000529, patch=0x11000529,
         desc="sub w9,w9,#1 -> add (Egg.cpp onHit hp counter)"),
    dict(label="C", file_off=0x4ED298, expect=0xF902FA7F, patch=0xD503201F,
         desc="str xzr,[x19,#0x5f0] -> nop (UfoSaucerChicken HP reset)"),
    dict(label="D", file_off=0x4ED294, expect=0x540003CB, patch=0x540003CE,
         desc="b.lt -> b.al (UfoSaucerChicken HP-zero block always skipped)"),
]
ABCD_ORDER = ["A", "B", "C", "D"]

# ================= legacy V3 opcodes =================
OP_MOV_W0_0_RET = bytes([0x00, 0x00, 0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6])
OP_MOV_W0_1_RET = bytes([0x20, 0x00, 0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6])
OP_CMP_W0_9 = 0x7100241F
OP_CMP_W0_99 = 0x71018C1F
OP_MOV_W1_9 = 0x52800121
OP_MOV_W1_99 = 0x52800C61
OP_AND_X1_MASK = 0x92407C21
OP_RET = 0xD65F03C0

# ================= helpers =================

def u32_at(data, off):
    return struct.unpack_from("<I", data, off)[0]


def put_u32(data, off, val):
    struct.pack_into("<I", data, off, val & 0xFFFFFFFF)


def find_func_end(data, start, max_scan=0x2000):
    end = min(start + max_scan, len(data) - 4)
    for off in range(start, end, 4):
        if u32_at(data, off) == OP_RET:
            return off + 4
    return end


# ================= Mach-O / IPA =================

def parse_text_segment_range(data):
    if data[:4] != b"\xcf\xfa\xed\xfe":
        return None
    sizeofcmds = struct.unpack_from("<I", data, 20)[0]
    off = 32
    end = min(off + sizeofcmds, len(data))
    while off + 72 <= end:
        cmd = struct.unpack_from("<I", data, off)[0]
        cmdsize = struct.unpack_from("<I", data, off + 4)[0]
        if cmdsize == 0 or off + cmdsize > len(data):
            break
        if cmd == 0x19:
            segname = data[off + 8:off + 24].rstrip(b"\x00").decode("ascii", "replace")
            fileoff = struct.unpack_from("<Q", data, off + 40)[0]
            filesize = struct.unpack_from("<Q", data, off + 48)[0]
            if segname == "__TEXT":
                return (fileoff, filesize)
        off += cmdsize
    return None


def find_code_signature(data):
    if data[:4] != b"\xcf\xfa\xed\xfe":
        return None
    sizeofcmds = struct.unpack_from("<I", data, 20)[0]
    off = 32
    end = min(off + sizeofcmds, len(data))
    while off + 8 <= end:
        cmd = struct.unpack_from("<I", data, off)[0]
        cmdsize = struct.unpack_from("<I", data, off + 4)[0]
        if cmdsize == 0 or off + cmdsize > len(data):
            break
        if cmd == 0x1D:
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
        return False, "Signature OOB: %d+%d" % (dataoff, datasize)
    for i in range(datasize):
        data[dataoff + i] = 0
    return True, "Zeroed %d bytes at 0x%X" % (datasize, dataoff)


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
        raise SystemExit("Khong thay executable trong IPA.")
    candidates.sort(key=lambda n: zf.getinfo(n).file_size, reverse=True)
    return candidates[0]


# ================= apply =================

def apply_survival(data, patches_out, dry_run=False):
    n = 0
    for p in SURVIVAL_PATCHES:
        off = p["file_off"]
        exp = p["expect"]
        new = p["patch"]
        if off + len(exp) > len(data):
            print("  X [E%s] 0x%06X OUT OF BOUNDS" % (p["label"], off))
            continue
        cur = bytes(data[off:off + len(exp)])
        if cur != exp:
            # da patch truoc do?
            if cur == new:
                print("  = [E%s] 0x%06X da duoc patch truoc do (bo qua)" % (p["label"], off))
                n += 1
                continue
            print("  X [E%s] 0x%06X MISMATCH (expect %s, got %s) -- SKIP"
                  % (p["label"], off, exp.hex(), cur.hex()))
            continue
        if not dry_run:
            data[off:off + len(new)] = new
        print("  V [E%s] 0x%06X  %s -> %s   %s"
              % (p["label"], off, exp.hex(), new.hex(), p["desc"]))
        patches_out.append((off, exp.hex(), new.hex(), "[E%s] %s" % (p["label"], p["desc"])))
        n += 1
    return n


def apply_abcd(data, selected, patches_out, dry_run=False):
    n = 0
    for label in ABCD_ORDER:
        if label not in selected:
            continue
        p = next(x for x in ABCD_PATCHES if x["label"] == label)
        off, exp, new = p["file_off"], p["expect"], p["patch"]
        cur = u32_at(data, off)
        if cur == new:
            print("  = [%s] 0x%06X da patch truoc do" % (label, off))
            n += 1
            continue
        if cur != exp:
            print("  X [%s] 0x%06X MISMATCH (expect 0x%08X, got 0x%08X) -- SKIP"
                  % (label, off, exp, cur))
            continue
        if not dry_run:
            put_u32(data, off, new)
        print("  V [%s] 0x%06X  0x%08X -> 0x%08X   %s" % (label, off, cur, new, p["desc"]))
        patches_out.append((off, "0x%08X" % cur, "0x%08X" % new, "[%s] %s" % (label, p["desc"])))
        n += 1
    return n


def patch_cap(data, patches):
    n = 0
    for off in CMP_9_OFFSETS:
        if off + 4 > len(data):
            continue
        cur = u32_at(data, off)
        if cur == OP_CMP_W0_9:
            put_u32(data, off, OP_CMP_W0_99)
            patches.append((off, "0x%08X" % cur, "0x%08X" % OP_CMP_W0_99, "cap: CMP w0,#9->#99"))
            n += 1
    return n


def patch_upgrade(data, patches, dry_run=False):
    n = 0
    for off in IS_UPGRADE_OFFSETS:
        if off + 8 > len(data):
            continue
        cur = bytes(data[off:off + 8])
        if cur != OP_MOV_W0_1_RET:
            if not dry_run:
                data[off:off + 8] = OP_MOV_W0_1_RET
            patches.append((off, cur.hex(), OP_MOV_W0_1_RET.hex(),
                            "isUpgradeAllowed -> mov w0,#1; ret"))
            n += 1
    return n


def patch_force_power_all(data, patches):
    n = 0
    for func_off in SET_POWER_FUNCS:
        func_end = find_func_end(data, func_off, max_scan=0x600)
        for off in range(func_off, func_end, 4):
            if off + 4 > len(data):
                break
            cur = u32_at(data, off)
            if cur == OP_AND_X1_MASK:
                put_u32(data, off, OP_MOV_W1_99)
                patches.append((off, "0x%08X" % cur, "0x%08X" % OP_MOV_W1_99,
                                "force99: AND -> mov w1,#99 @0x%06X" % func_off))
                n += 1
            elif cur == OP_MOV_W1_9:
                put_u32(data, off, OP_MOV_W1_99)
                patches.append((off, "0x%08X" % cur, "0x%08X" % OP_MOV_W1_99,
                                "force99: mov w1,#9->#99"))
                n += 1
    return n


def patch_death_bonus(data, patches, dry_run=False):
    n = 0
    skipped = 0
    for offset, expected, new_op, desc, group in DEATH_BONUS_PATCHES:
        if offset + 4 > len(data):
            print("  X 0x%06X %s: OUT OF BOUNDS" % (offset, group))
            skipped += 1
            continue
        orig = u32_at(data, offset)
        if orig != expected:
            print("  X 0x%06X %s: MISMATCH (expect 0x%08X, got 0x%08X)"
                  % (offset, group, expected, orig))
            skipped += 1
            continue
        if not dry_run:
            put_u32(data, offset, new_op)
        sf = "X" if (orig >> 31) & 1 else "W"
        rd = orig & 0x1F
        rn = (orig >> 5) & 0x1F
        print("  V 0x%06X %s: SUB %s%d,%s%d,#1 -> ADD (0x%08X -> 0x%08X)"
              % (offset, group, sf, rd, sf, rn, orig, new_op))
        patches.append((offset, "0x%08X" % orig, "0x%08X" % new_op, desc))
        n += 1
    return n, skipped


# ================= main =================

def parse_list(s):
    if not s:
        return []
    return [x.strip().lower() for x in s.split(",") if x.strip()]


def main():
    ap = argparse.ArgumentParser(
        description="Patch CI4 uveIOSframework IPA - SURVIVAL set v6 (khong no / khong tru mang / khong game over)")
    ap.add_argument("--ipa", required=True)
    ap.add_argument("--out", default="ci4_survival_patched.ipa")
    ap.add_argument("--dry-run", action="store_true", help="Chi hien thi patch, khong ghi file")
    ap.add_argument("--no-sign", action="store_true", help="Khong xoa code signature")
    ap.add_argument("--no-survival", action="store_true", help="Bo qua patch SURVIVAL mac dinh")
    ap.add_argument("--extras", default="",
                    help="Extras: v3, death-bonus, abcd, god (phan cach bang dau phay)")
    args = ap.parse_args()

    ipa_path = Path(args.ipa)
    if not ipa_path.exists():
        print("Khong thay file: %s" % ipa_path)
        return 1

    with zipfile.ZipFile(ipa_path, "r") as zf:
        names = zf.namelist()
        exe_name = find_executable_name(zf)
        print("Executable: %s" % exe_name)
        data = bytearray(zf.read(exe_name))
        all_data = {n: zf.read(n) for n in names}

    print("Binary size: %d bytes" % len(data))
    text_seg = parse_text_segment_range(data)
    if text_seg:
        print("__TEXT: 0x%X - 0x%X" % (text_seg[0], text_seg[0] + text_seg[1]))

    patches = []
    extras = parse_list(args.extras)
    total = 0

    # ---- SURVIVAL (default) ----
    if not args.no_survival:
        print("\n[1] SURVIVAL patches (khong no / khong tru mang / khong game over)...")
        n = apply_survival(data, patches, dry_run=args.dry_run)
        print("  Applied: %d/%d" % (n, len(SURVIVAL_PATCHES)))
        total += n
    else:
        print("\n[1] SURVIVAL: skipped (--no-survival)")

    step = 2
    # ---- extras: v3 ----
    if "v3" in extras:
        print("\n[%d] V3: cap power 9 -> 99..." % step); step += 1
        n_cap = patch_cap(data, patches)
        print("  Cap patches: %d" % n_cap)
        print("\n[%d] V3: force power 99 (setPowerLevel)..." % step); step += 1
        n_pow = patch_force_power_all(data, patches)
        print("  Force power patches: %d" % n_pow)
        print("\n[%d] V3: isUpgradeAllowed -> return 1..." % step); step += 1
        n_up = patch_upgrade(data, patches, args.dry_run)
        print("  Upgrade patches: %d" % n_up)
        total += n_cap + n_pow + n_up

    # ---- extras: death-bonus ----
    if "death-bonus" in extras:
        print("\n[%d] V4 death-bonus: SUB#1 -> ADD#1 (18 patches)..." % step); step += 1
        n_bonus, n_skip = patch_death_bonus(data, patches, args.dry_run)
        print("  Death bonus: %d/18 (skipped %d)" % (n_bonus, n_skip))
        total += n_bonus

    # ---- extras: abcd ----
    if "abcd" in extras:
        print("\n[%d] V5 A/B/C/D (UfoSaucerChicken/Egg accumulator)..." % step); step += 1
        sel = set(ABCD_ORDER)
        n_abcd = apply_abcd(data, sel, patches, dry_run=args.dry_run)
        print("  A/B/C/D applied: %d" % n_abcd)
        total += n_abcd

    # ---- extras: god (alias, da la default) ----
    if "god" in extras:
        print("\n[%d] god: E3/E4/E5 da duoc apply o buoc SURVIVAL -- khong co tac dung them" % step)
        step += 1

    print("\n" + "=" * 65)
    print("  TOTAL PATCHES: %d" % len(patches))
    print("  SURVIVAL: %s   extras: %s" % ("ON" if not args.no_survival else "OFF",
                                            ",".join(extras) or "none"))
    print("=" * 65)
    for off, old, new, desc in patches:
        print("  0x%06X: %s -> %s | %s" % (off, old, new, desc))

    if args.dry_run:
        print("\n[dry-run] Khong ghi file.")
        return 0

    if not args.no_sign:
        print("\n[%d] Invalidating code signature..." % step); step += 1
        ok, msg = invalidate_code_signature(data)
        print("  %s" % msg)
        if not ok:
            print("  (Neu can, re-sign bang ldid -S / codesign)")

    print("\n[%d] Writing IPA: %s" % (step, args.out))
    all_data[exe_name] = bytes(data)
    out_path = Path(args.out)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for n in names:
            zout.writestr(n, all_data[n])
    print("\nDone: %s (%d bytes)" % (out_path, out_path.stat().st_size))
    print("\nInstall:")
    print("  TrollStore: copy file .ipa/.tipa vao TrollStore va install")
    print("  Jailbroken: copy vao /Applications/ hoac mo bang Filza")
    print("  Sideload: re-sign bang ldid -S roi AltStore/Sideloadly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
