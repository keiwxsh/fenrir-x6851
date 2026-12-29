#!/usr/bin/env python3
"""
Fenrir Bootloader Builder - Infinix Note 40 Pro 5G (X6851)
Platform: MediaTek Dimensity 7020 (MT6855) | Android 16 (XOS 16.3.0.130SP08 / 16.3.0.160SP02)

Credits:
- Sheikh Mehraan (https://github.com/sheikhmehraann/Fenrir-X6871-A16)
- R0rt1z2 (https://github.com/R0rt1z2/fenrir, https://github.com/R0rt1z2/liblk)
- MBuTT3178 for the X6851B A16 port used as reference
- Ported to X6851 A16 (stock lk 16.3.0.130SP08 / 16.3.0.160SP02)
"""

import hashlib
import struct
import sys
from enum import Enum
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
REPO_DIR = TOOLS_DIR.parent
sys.path.insert(0, str(TOOLS_DIR))

from cert_bypass import CertBypass, apply_cert_bypass
from liblk.image import LkImage

STOCK_PATH = REPO_DIR / "A16" / "lk-stock-backup.img"
OUTPUT_PATH = REPO_DIR / "A16" / "lk-patched.img"

# Stock X6851 A16 vbmeta public key SHA-256 (verified from stock vbmeta.img)
OEM_PUBKEY_SHA256 = "6fdb7dd22bf87c9deeb627b7ea71d39aebf69854779b795344cc9358bd25af2b"

# Stage 1 fastboot entry payload at lk+0x002800 (728 bytes, load base 0xFFFF000050F00000):
# Alamat khusus X6851 (stock lk 16.3.0.130SP08):
# - BOOT_MODE_ADDR        = 0xFFFF000050FE8978 (sama dengan X6851B)
# - FASTBOOT_TARGET_BUF   = 0xFFFF000050FD9FA0 (sama dengan X6851B)
# - FASTBOOT_INIT_ADDR    = 0xFFFF000050F2563C (X6851; X6851B 0x50F257F8)
# - FASTBOOT_HANDLER_ADDR = 0xFFFF000050F8784C (X6851; X6851B 0x50F8788C)
# - PTR_EMPTY_STR (0x2878)= 0xFFFF000050F02AD8 (sama dengan X6851B)
STAGE1_OFF = 0x2800
STAGE1_SIZE = 728
STAGE1_CODE = bytes.fromhex(
    "002f91d2c01faaf2e0fffff200004039001c00121f8c0171a1020054fd7bbfa9"
    "fd03009101f493d2a11faaf2e1fffff2200000b980c78ad2401eaaf2e0fffff2"
    "00003fd600000090003c44f981098fd2011faaf2e1fffff220003fd6fd7bc1a8"
    "ff5303f800008052c0035fd6ff5303f800008052c0035fd6d82af0500000ffff"
)
PIVOT_OFF = 0x0119C0
PIVOT_ORIG = bytes.fromhex("ff5303f8")  # stur xzr, [sp, #0x35]
PIVOT_BL = bytes.fromhex("90c3ff97")    # bl 0xFFFF000050F02800


class MatchMode(Enum):
    FIRST = "first"
    ALL = "all"


def h2b(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", ""))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


PATCHES = [
    # Volume Down (detect_key index 1) inside boot_mode_check() -> force boot mode 0x63 (fastboot),
    # mirroring A15 patch #4 (same branch encoding at lk+0x00EB14).
    ("vol_down_fastboot",
     "f5 e1 01 94 40 04 00 36",
     "fb ff ff 17 1f 20 03 d5",
     MatchMode.FIRST),
    ("spoof_sboot_state",
     "fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 aa 20 00 80 52",
     "48 04 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6 1f 20 03 d5",
     MatchMode.FIRST),
    ("bypass_security_control",
     "e8 0b 40 b9 1f 0d 00 71 21 01 00 54",
     "e8 0b 40 b9 1f 0d 00 71 1f 20 03 d5",
     MatchMode.ALL),
    ("spoof_lock_state",
     "20 02 00 b4 fd 7b be a9 f3 0b 00 f9 fd 03 00 91",
     "88 00 80 52 08 00 00 b9 00 00 80 52 c0 03 5f d6",
     MatchMode.ALL),
    ("force_avb_device_locked",
     "68 02 00 d0 08 b9 3f 91 02 01 89 9a",
     "68 02 00 d0 08 b9 3f 91 e2 03 08 aa",
     MatchMode.FIRST),
    ("force_avb_green_cmdline",
     "c8 03 00 f0 08 a1 4f b9 1f 0d 00 71",
     "08 00 80 52 1f 20 03 d5 1f 0d 00 71",
     MatchMode.FIRST),
    ("force_get_avb_boot_state",
     "c8 03 00 f0 00 a1 4f b9 c0 03 5f d6",
     "00 00 80 52 c0 03 5f d6 1f 20 03 d5",
     MatchMode.FIRST),
    ("force_avb_load_slot_data",
     "76 00 00 37 f7 03 00 2a a0 f8 ff 35",
     "03 00 00 14 1f 20 03 d5 1f 20 03 d5",
     MatchMode.FIRST),
    ("force_avb_skip_cert_vfy",
     "2d 00 00 94 20 f7 ff 34",
     "1f 20 03 d5 b9 ff ff 17",
     MatchMode.FIRST),
    ("force_avb_img_auth_0",
     "00 09 43 7a f5 07 9f 1a e1 03 15 2a",
     "1f 20 03 d5 15 00 80 52 e1 03 15 2a",
     MatchMode.FIRST),
    ("force_img_auth_check_0",
     "00 09 43 7a f3 07 9f 1a e1 03 13 2a",
     "1f 20 03 d5 13 00 80 52 e1 03 13 2a",
     MatchMode.FIRST),
    ("force_avb_verity_mode_ignore_corruption",
     "68 02 00 37 a8 63 40 b9 1f 0d 00 71 00 03 00 54 1f 09 00 71 20 02 00 54",
     "82 02 00 d0 42 54 24 91 95 02 00 b0 b5 76 13 91 1b 00 00 14 1f 20 03 d5",
     MatchMode.FIRST),
    ("dont_relock_seccfg",
     "fd 7b be a9 f3 0b 00 f9 fd 03 00 91 f3 03 00 2a 28 00 80 52",
     "00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5",
     MatchMode.ALL),
    ("disable_ap_watchdog",
     "4a 11 8b 1a 29 01 0c 0a 29 01 0a 2a 09 01 00 b9 60 00 00 36",
     "ea 03 0b 2a 29 01 0c 0a 29 01 0a 2a 09 01 00 b9 c0 03 5f d6",
     MatchMode.FIRST),
    ("disable_ap_watchdog_doe",
     "ff c3 00 d1 fd 7b 01 a9 f4 4f 02 a9 fd 43 00 91 81 03 00 f0 21 ac 20 91",
     "ff c3 00 d1 fd 7b 01 a9 f4 4f 02 a9 fd 43 00 91 2c 00 00 14 1f 20 03 d5",
     MatchMode.FIRST),
    ("neutralize_avb_warning_screen",
     "c8 03 00 f0 08 a1 4f b9 1f 05 00 71 04 19 43 7a",
     "00 00 80 52 c0 03 5f d6 1f 20 03 d5 1f 20 03 d5",
     MatchMode.FIRST),
    ("avb_allow_verification_error",
     "f8 03 03 2a f9 03 02 aa bf 03 15 f8",
     "38 00 80 52 f9 03 02 aa bf 03 15 f8",
     MatchMode.FIRST),
    ("enable_kernel_uart_log",
     "6d 74 6b 5f 70 72 69 6e 74 6b 5f 63 74 72 6c 2e 64 69 73 61 62 6c 65 5f 75 61 72 74 3d 31 00",
     "6d 74 6b 5f 70 72 69 6e 74 6b 5f 63 74 72 6c 2e 64 69 73 61 62 6c 65 5f 75 61 72 74 3d 30 00",
     MatchMode.FIRST),
    ("force_avb_public_key_trusted",
     "c1 06 00 b4 fd 7b bc a9 f7 0b 00 f9 f6 57 02 a9 f4 4f 03 a9",
     "45 00 00 b4 28 00 80 52 a8 00 00 39 00 00 80 52 c0 03 5f d6",
     MatchMode.FIRST),
    ("force_avb_cmdline_always",
     "e8 73 43 39 e8 01 08 37",
     "e8 73 43 39 1f 20 03 d5",
     MatchMode.FIRST),
    ("force_avb_tee_root_of_trust",
     "e0 43 01 91 e2 c3 00 91 01 20 80 52 10 59 00 94 80 00 00 34 40 05 00 b0 00 88 3f 91 09 7f 01 94 e0 b3 00 91 08 59 00 94 80 00 00 34 80 04 00 d0 00 44 18 91 03 7f 01 94",
     "09 00 00 14 " + " ".join(OEM_PUBKEY_SHA256[i:i+2] for i in range(0, 64, 2)) + " 00 ff ff 10 01 08 40 a9 03 10 41 a9 e1 0b 03 a9 e3 13 04 a9",
     MatchMode.FIRST),
    ("force_avb_cmdline_pubkey_digest",
     "f9 02 00 b4 d8 02 00 b4 e0 03 00 91 a1 fa 00 94 e0 03 00 91 e1 03 19 aa e2 03 18 aa a8 fa 00 94 e0 03 00 91 b4 fa 00 94 01 04 80 52 98 14 00 94",
     "09 00 00 14 " + " ".join(OEM_PUBKEY_SHA256[i:i+2] for i in range(0, 64, 2)) + " 00 ff ff 10 01 04 80 52 98 14 00 94",
     MatchMode.FIRST),
    ("force_set_verified_boot_state_green",
     "68 07 00 f0 00 91 0f b9 c0 03 5f d6",
     "68 07 00 f0 1f 91 0f b9 c0 03 5f d6",
     MatchMode.FIRST),
    ("force_set_avb_boot_state_green",
     "c8 03 00 f0 00 a1 0f b9 c0 03 5f d6",
     "c8 03 00 f0 1f a1 0f b9 c0 03 5f d6",
     MatchMode.FIRST),
    ("force_get_lock_state_locked",
     "28 05 00 f0 08 91 64 39 48 00 00 34 f5 b1 01 14",
     "28 05 00 f0 08 91 64 39 02 00 00 14 f5 b1 01 14",
     MatchMode.FIRST),
]


def main():
    print("=" * 72)
    print("  FENRIR BOOTLOADER BUILDER - INFINIX NOTE 40 PRO 5G (X6851)")
    print("  Platform: MediaTek Dimensity 7020 (MT6855) | Android 16")
    print("=" * 72)

    if not STOCK_PATH.exists():
        print(f"[-] Error: Stock file not found at {STOCK_PATH}")
        sys.exit(1)

    img = LkImage(str(STOCK_PATH))
    lk = img.partitions["lk"]
    base = lk.lk_address or lk.header.memory_address
    assert base == 0xFFFF000050F00000, f"Unexpected lk base: 0x{base:X}"
    data = bytearray(lk.data)

    # 1. Stage 1 fastboot payload & pivot hook
    assert all(b == 0 for b in data[STAGE1_OFF:STAGE1_OFF + STAGE1_SIZE]), "Non-zero padding at Stage 1"
    stage1 = bytearray(STAGE1_SIZE)
    stage1[:len(STAGE1_CODE)] = STAGE1_CODE
    data[STAGE1_OFF:STAGE1_OFF + STAGE1_SIZE] = stage1

    assert data[PIVOT_OFF:PIVOT_OFF + 4] == PIVOT_ORIG, "Unexpected pivot instruction"
    data[PIVOT_OFF:PIVOT_OFF + 4] = PIVOT_BL
    print(f"[+] Stage 1 payload installed at lk+0x{STAGE1_OFF:06X}, hooked at lk+0x{PIVOT_OFF:06X}")

    # 2. Apply all 25 lk patches
    for idx_p, (name, pat_hex, repl_hex, mode) in enumerate(PATCHES, 1):
        pat = h2b(pat_hex)
        repl = h2b(repl_hex)
        assert len(pat) == len(repl), f"Length mismatch on {name}"
        matches = []
        pos = 0
        while True:
            hit = data.find(pat, pos)
            if hit == -1:
                break
            matches.append(hit)
            pos = hit + 1
        assert matches, f"Pattern not found: {name}"
        selected = matches if mode == MatchMode.ALL else matches[:1]
        for off in selected:
            data[off:off + len(repl)] = repl
        print(f"[+] [{idx_p:02d}] {name:40s}: {[hex(o) for o in selected]}")

    lk.data = bytes(data)

    # 3. Re-sign lk partition via CertBypass.OVERRIDE (leaving bl2_ext & aee untouched)
    region_end = 0
    for part in img.partitions.values():
        region_end = max(region_end, part.end_offset)
        for cert in part.certs:
            region_end = max(region_end, cert.end_offset)
    trailing = bytes(img.contents[region_end:])

    signed = apply_cert_bypass(img, trailing, mode=CertBypass.OVERRIDE)
    assert signed == ["lk"], f"Unexpected signed partitions: {signed}"

    OUTPUT_PATH.write_bytes(bytes(img.contents))
    print(f"\n[+] Wrote {OUTPUT_PATH} ({OUTPUT_PATH.stat().st_size} bytes)")
    print(f"[+] SHA-256: {sha256_file(OUTPUT_PATH)}")


if __name__ == "__main__":
    main()
