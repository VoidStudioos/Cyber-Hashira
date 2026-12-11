@echo off
title Cyber Hashira - Windows Installer
color 0A
cls
echo ========================================================================
echo   CYBER HASHIRA - Automated Windows Workstation Installer
echo ========================================================================
echo [*] Installing Cyber Hashira to your Windows system...
echo [*] Setting up Desktop Icon, Start Menu, and System Commands...
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\install_windows.ps1"

if %ERRORLEVEL% EQU 0 (
    echo.
    echo ========================================================================
    echo  [SUCCESS] Cyber Hashira was installed successfully!
    echo  [*] Desktop Shortcut created: "Cyber Hashira"
    echo  [*] Start Menu Shortcut added.
    echo ========================================================================
    echo.
    set /p LAUNCH="Do you want to launch Cyber Hashira now? (Y/N): "
    if /i "%LAUNCH%"=="Y" (
        start "" "%LOCALAPPDATA%\Programs\Cyber-Hashira\cyber-hashira.exe"
    )
) else (
    echo.
    echo [!] Installation encountered an error. Please check the logs above.
    pause
)
