@echo off
echo ========================================================
echo  Fenrir Bootloader Flash - Infinix Note 40 Pro 5G (X6851)
echo  Platform: MediaTek Dimensity 7020 (MT6855) - Android 16
echo ========================================================
echo.
echo  Requirement: VBMeta must be enabled (do not flash a disabled vbmeta).
echo  IMPORTANT: Do NOT flash X6851B lk-patched.img on X6851.
echo.

fastboot flash lk_a lk-patched.img
if errorlevel 1 goto error

fastboot flash lk_b lk-patched.img
if errorlevel 1 goto error

echo.
echo ========================================================
echo  LK flashed to both slots (lk_a and lk_b)!
echo  - VBMeta must be enabled (do not flash a disabled vbmeta).
echo  - Fastboot access on A16: adb reboot bootloader or
echo    Recovery -^> Reboot to bootloader.
echo  - Vol Down fastboot: hold Power + Volume Down from off.
echo  - If migrating from unlocked state, format data in recovery.
echo ========================================================
pause
exit /b 0

:error
echo.
echo [!] Flashing failed! Check fastboot connection.
pause
exit /b 1
