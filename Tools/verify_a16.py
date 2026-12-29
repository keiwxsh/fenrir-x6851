#!/usr/bin/env python3
"""
Structural and Patch Verification Script for Infinix Note 40 Pro 5G (X6851) - Android 16
Stock base: XOS 16.3.0.130SP08 (build 301300006) / 16.3.0.160SP02 (build 301600018)
"""

import hashlib
import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
REPO_DIR = TOOLS_DIR.parent
sys.path.insert(0, str(TOOLS_DIR))

from build_a16 import (
    PATCHES,
    MatchMode,
    h2b,
    STAGE1_CODE,
    STAGE1_OFF,
    STAGE1_SIZE,
    PIVOT_OFF,
    PIVOT_ORIG,
    PIVOT_BL,
    OEM_PUBKEY_SHA256,
)
from liblk.image import LkImage

STOCK_PATH = REPO_DIR / "A16" / "lk-stock-backup.img"
PATCHED_PATH = REPO_DIR / "A16" / "lk-patched.img"
EXPECTED_STOCK_SHA256 = "f1d0f9be54b8d61b4d327d58e49f8c1b56d89f8077f6497a6b97d586443de8e8"
EXPECTED_SHA256 = "7792cf1a6f5e6e6adb787e4d36b9895f9fb89c9e0a4a262764d053b599e4640e"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def find_all(data: bytes, pat: bytes) -> list[int]:
    hits = []
    pos = 0
    while True:
        hit = data.find(pat, pos)
        if hit == -1:
            return hits
        hits.append(hit)
        pos = hit + 1


def main():
    print("=" * 72)
    print("  A16 VERIFICATION SUITE - INFINIX NOTE 40 PRO 5G (X6851)")
    print("=" * 72)

    if not STOCK_PATH.exists() or not PATCHED_PATH.exists():
        print("[-] Error: stock or patched image is missing under A16/")
        sys.exit(1)

    stock_hash = sha256_file(STOCK_PATH)
    actual_hash = sha256_file(PATCHED_PATH)
    print(f"[*] Stock SHA-256:   {stock_hash}")
    print(f"[*] Expected SHA-256:{EXPECTED_SHA256}")
    print(f"[*] Actual SHA-256:  {actual_hash}")
    assert stock_hash == EXPECTED_STOCK_SHA256, "Stock image mismatch!"
    assert actual_hash == EXPECTED_SHA256, "SHA-256 mismatch!"
    print("[+] Checksums: PASS")

    img = LkImage(str(PATCHED_PATH))
    stock = LkImage(str(STOCK_PATH))
    for pname in ("lk", "bl2_ext", "aee", "lk_main_dtb", "lk_dtbo"):
        assert pname in img.partitions, f"Missing partition: {pname}"

    lk = stock.partitions["lk"].data
    lk_patched = img.partitions["lk"].data

    # Stage 1 fastboot payload & pivot hook
    assert all(b == 0 for b in lk[STAGE1_OFF:STAGE1_OFF + STAGE1_SIZE]), "Stock Stage 1 area not zero"
    assert lk_patched[STAGE1_OFF:STAGE1_OFF + len(STAGE1_CODE)] == STAGE1_CODE, "Stage 1 payload mismatch"
    assert all(b == 0 for b in lk_patched[STAGE1_OFF + len(STAGE1_CODE):STAGE1_OFF + STAGE1_SIZE]), "Stage 1 padding not zero"
    assert lk[PIVOT_OFF:PIVOT_OFF + 4] == PIVOT_ORIG, "Unexpected stock pivot instruction"
    assert lk_patched[PIVOT_OFF:PIVOT_OFF + 4] == PIVOT_BL, "Stage 1 pivot BL missing"
    print("[+] Stage 1 Hook & Payload (X6851 addresses): PASS")

    # All 25 patches at exact X6851 sites
    expected_ranges = [(STAGE1_OFF, STAGE1_OFF + STAGE1_SIZE, "stage1"),
                       (PIVOT_OFF, PIVOT_OFF + 4, "pivot")]
    for idx, (name, pat_hex, repl_hex, mode) in enumerate(PATCHES, 1):
        pat = h2b(pat_hex)
        repl = h2b(repl_hex)
        assert len(pat) == len(repl), f"Pattern/replacement length mismatch: {name}"
        hits = find_all(lk, pat)
        assert hits, f"Stock pattern missing: {name}"
        selected = hits if mode == MatchMode.ALL else hits[:1]
        for off in selected:
            assert lk_patched[off:off + len(repl)] == repl, f"Patch missing/wrong: {name} @0x{off:x}"
            expected_ranges.append((off, off + len(repl), name))
        print(f"    [{idx:02d}] {name:40s} {[hex(o) for o in selected]}")
    print("[+] All 25 LK Patches: PASS")

    # No unexpected bytes modified in the lk partition
    unexpected = []
    for off, (a, b) in enumerate(zip(lk, lk_patched)):
        if a != b and not any(s <= off < e for s, e, _ in expected_ranges):
            unexpected.append(off)
    assert not unexpected, f"Unexpected bytes modified at: {[hex(o) for o in unexpected[:10]]}"
    print("[+] Diff Scope (only intended patches): PASS")

    # Verity strings resolved to X6851 addresses
    assert lk.find(b"ignore_corruption\x00") == 0xB5915, "ignore_corruption string offset changed"
    assert lk.find(b"enforcing\x00") == 0xB44DD, "enforcing string offset changed"
    assert bytes.fromhex("42542491") in lk_patched[0x63468:0x63480], "verity string add #0x915 missing"
    assert bytes.fromhex("b5761391") in lk_patched[0x63468:0x63480], "verity string add #0x4dd missing"
    print("[+] Verity String References (ignore_corruption/enforcing): PASS")

    # OEM key digest & UART
    assert bytes.fromhex(OEM_PUBKEY_SHA256) in lk_patched, "OEM pubkey digest missing"
    assert b"mtk_printk_ctrl.disable_uart=0\x00" in lk_patched, "UART patch missing"
    assert b"mtk_printk_ctrl.disable_uart=1\x00" not in lk_patched, "UART disable string still present"
    print("[+] OEM Pubkey SHA-256 & UART Patch: PASS")

    # Cert2 override on lk only
    orig_cert2 = stock.partitions["lk"].cert2.data
    new_cert2 = img.partitions["lk"].cert2.data
    assert new_cert2[0] == 0xA0, "lk cert2 override block missing"
    assert len(new_cert2) == len(orig_cert2) + 90, "Unexpected cert2 override size"
    assert new_cert2.endswith(orig_cert2), "Original cert2 not preserved after override"
    print("[+] Cert2 Override (lk only): PASS")

    for pname in img.partitions:
        if pname == "lk":
            continue
        assert img.partitions[pname].data == stock.partitions[pname].data, f"{pname} data modified!"
        assert img.partitions[pname].cert2.data == stock.partitions[pname].cert2.data, f"{pname} cert2 modified!"
    print("[+] Untouched Partitions (bl2_ext, aee, lk_main_dtb, lk_dtbo): PASS")

    print("\n[+] ALL X6851 A16 TESTS PASSED!")


if __name__ == "__main__":
    main()
