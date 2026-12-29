# Fenrir Bootloader Port — Infinix Note 40 Pro 5G (X6851)

A Little Kernel (LK) patchset for the **Infinix Note 40 Pro 5G (`X6851`)** running **Android 16 (XOS 16.3.0)** on the **MediaTek Dimensity 7020 (`MT6855`)** platform.

Ported from the **[Fenrir-X6851B](https://github.com/MBuTT3178/Fenrir-X6851B)** A16 port (itself derived from [Fenrir-X6871-A16](https://github.com/sheikhmehraann/Fenrir-X6871-A16) / [R0rt1z2/fenrir](https://github.com/R0rt1z2/fenrir)).

> [!WARNING]
> **X6851 ONLY.** Do **not** flash this image or any `X6851B` image on the other model. `X6851` (Note 40 Pro 5G) and `X6851B` (Note 40 Pro+ 5G) have different LK binaries (different offsets and code layout). Flashing the wrong LK can hard-brick the device.

---

## Target Platform & Stock Base

- **Device:** Infinix Note 40 Pro 5G
- **Model:** `X6851`
- **SoC:** MediaTek Dimensity 7020 (`MT6855`)
- **OS Base:** Android 16, XOS 16.3.0
- **Stock base dumps:** `16.3.0.130SP08` (build `301300006`, full OTA) and `16.3.0.160SP02` (build `301600018`, full + incremental) — the stock `lk.img` is **identical** in both builds
- **Stock `lk.img` SHA-256:** `f1d0f9be54b8d61b4d327d58e49f8c1b56d89f8077f6497a6b97d586443de8e8`
- **Stock `vbmeta.img` SHA-256:** `7f9ef7f635fc4e775777b25be911b6d47ce2037efb8f8985d66bd9dd76f0a88a`
- **OEM `vbmeta` public key SHA-256:** `6fdb7dd22bf87c9deeb627b7ea71d39aebf69854779b795344cc9358bd25af2b` (matches the key embedded in the Fenrir port)
- **LK container:** Multi-partition MediaTek GFH (`lk`, `bl2_ext`, `aee`, `lk_main_dtb`, `lk_dtbo`), load base `0xFFFF000050F00000`
- **Signing:** `CertBypass.OVERRIDE` (only `lk` data + `lk` cert2 are modified; `bl2_ext`, `aee`, and DTBs stay byte-identical)

---

## Files

| Path | Description |
|---|---|
| `A16/lk-patched.img` | Patched LK for X6851 Android 16 (`16.3.0.130SP08` / `16.3.0.160SP02`) |
| `A16/lk-stock-backup.img` | Untouched stock X6851 A16 `lk.img` backup |
| `A16/vbmeta-stock-backup.img` | Untouched stock X6851 A16 `vbmeta.img` (reference; `Flags: 0`) |
| `A16/flash_a16.sh` / `A16/flash_a16.bat` | Fastboot flash helpers (Linux/macOS and Windows) |
| `Tools/build_a16.py` | Rebuilds `lk-patched.img` from the stock backup |
| `Tools/verify_a16.py` | Verifies checksums, all 25 patches, Stage 1 payload, and untouched partitions |
| `Tools/cert_bypass.py` | `CertBypass.OVERRIDE` implementation (from R0rt1z2/liblk) |
| `Tools/liblk/` | LibLK container parser (from R0rt1z2/liblk) |

`lk-patched.img` SHA-256: `7792cf1a6f5e6e6adb787e4d36b9895f9fb89c9e0a4a262764d053b599e4640e`

---

## Applied Patches (Android 16)

All 25 Fenrir patches were re-located for X6851's own `lk.img` (many code regions are shifted vs. `X6851B`, e.g. `-0xd8` in the AVB region, `+0x214` around lock-state handling):

1. **Volume Down Direct-to-Fastboot (`lk+0x00EB14`):**
   Hooks the Volume Down key branch inside `boot_mode_check()` to force boot mode `0x63` (fastboot), so holding `Power + Volume Down` from power-off enters fastboot directly.
2. **Stage 1 Fastboot Hook (`lk+0x002800`, hooked at `lk+0x0119C0`):**
   Payload checks `boot_mode == 0x63` and calls X6851's `fastboot_init` (`0x50F2563C`) and `fastboot_handler` (`0x50F8784C`); `boot_mode` global `0x50FE8978` and fastboot target buffer `0x50FD9FA0` are at the same addresses as X6851B.
3. **Lock, Secure Boot & Verified Boot State Spoofing:**
   - `spoof_sboot_state` (`0x96EFC`)
   - `bypass_security_control` (`0x93AC`)
   - `spoof_lock_state` (`0x9C190`) → lock state `4` (`LKS_LOCKED`)
   - `force_get_lock_state_locked` (`0x2F9B0`)
   - `dont_relock_seccfg` (`0x9C564`)
   - `force_set_verified_boot_state_green` (`0x19670`)
   - `force_set_avb_boot_state_green` (`0x5EF70`)
   - `force_get_avb_boot_state` (`0x5EF64`) → `0` (green)
4. **TEE Root of Trust & Cmdline Public Key Digest:**
   - `force_avb_tee_root_of_trust` (`0x19510`)
   - `force_avb_cmdline_pubkey_digest` (`0x63124`)
   - Injects the X6851 OEM `vbmeta` public key SHA-256 into TEE SMC `0xC2000120` and the AVB cmdline digest.
   - `force_avb_green_cmdline` (`0x5EF3C`), `force_avb_device_locked` (`0x6326C`)
5. **AVB Verification Bypass & Warning Screen Neutralization:**
   - `force_avb_load_slot_data` (`0x5E964`)
   - `force_avb_skip_cert_vfy` (`0x5E994`)
   - `force_avb_img_auth_0` (`0x5E4F0`)
   - `force_img_auth_check_0` (`0x5EAAC`)
   - `force_avb_verity_mode_ignore_corruption` (`0x63468`, pointing at X6851's own `ignore_corruption` / `enforcing` strings at `0x50FB5915` / `0x50FB44DD`)
   - `avb_allow_verification_error` (`0x66BD4`)
   - `force_avb_public_key_trusted` (`0xA092C`)
   - `force_avb_cmdline_always` (`0x653A0`)
   - `neutralize_avb_warning_screen` (`0x5EF7C`)
6. **Watchdog, Kernel UART & `cert2` Override:**
   - `disable_ap_watchdog` (`0x43B18`)
   - `disable_ap_watchdog_doe` (`0x43D40`)
   - `enable_kernel_uart_log` (`0xB1C8F`, `mtk_printk_ctrl.disable_uart=0`)
   - Re-signs `lk` via `CertBypass.OVERRIDE`

> [!IMPORTANT]
> **Android 16 requires `vbmeta` to be enabled** (`Flags: 0`). Do **not** flash a `Flags: 2` (`VERIFICATION_DISABLED`) `vbmeta` — it stalls Android 16 `first_stage_init` at the boot logo.

> [!NOTE]
> **Status:** Structure, patches, and addresses are fully verified by `Tools/verify_a16.py`. **On-device flashing has not been tested yet** — keep a stock LK backup / know your recovery path before flashing.

---

## Flashing

> [!IMPORTANT]
> **Format Data Required:** Lock state emulation changes key derivation used by hardware Keymaster. If migrating from an unlocked bootloader or another LK state, format userdata in recovery (`Wipe -> Format Data -> type 'yes'`) before booting the system.

1. Back up your current LK (at least keep `lk-stock-backup.img`; ideally dump yours with `dd`/`payload-dumper`).
2. Reboot to fastboot: `adb reboot bootloader`, or from stock recovery choose `Reboot to bootloader`. Once this Fenrir LK is flashed, holding `Power + Volume Down` from power-off enters fastboot directly.
3. Flash to both slots:

```bash
fastboot flash lk_a lk-patched.img
fastboot flash lk_b lk-patched.img
fastboot reboot
```

Or use the provided helper from inside `A16/`:

```bash
# Linux / macOS
bash flash_a16.sh
```

```bat
:: Windows
flash_a16.bat
```

To revert to stock LK: `fastboot flash lk_a lk-stock-backup.img` and `fastboot flash lk_b lk-stock-backup.img` (both slots; flash `lk-patched.img` back to both if you only want to roll back one).

---

## Building & Verifying from Source

Requirements: Python 3.8+ and `pyasn1`.

```bash
pip install pyasn1

python3 Tools/build_a16.py    # writes A16/lk-patched.img
python3 Tools/verify_a16.py   # checks SHA-256, all 25 patches, Stage 1, and diff scope
```

---

## Credits & Acknowledgments

- **[Sheikh Mehraan](https://github.com/sheikhmehraann):** Author of [Fenrir-X6871-A16](https://github.com/sheikhmehraann/Fenrir-X6871-A16) for Infinix GT 20 Pro, architecture design, and LK patch research.
- **[R0rt1z2](https://github.com/R0rt1z2):** Upstream [Fenrir](https://github.com/R0rt1z2/fenrir) and [liblk](https://github.com/R0rt1z2/liblk), GFH parser and `CertBypass.OVERRIDE` implementation.
- **MBuTT3178:** X6851B A16 port used as the reference for this X6851 port.
- **Port to X6851:** Re-located all patches/stage-1 addresses against X6851's own stock LK dump from OTA `16.3.0.130SP08` / `16.3.0.160SP02`.

---

## License

MIT — see [LICENSE](LICENSE).
