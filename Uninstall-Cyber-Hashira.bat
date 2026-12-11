@echo off
title Cyber Hashira - Windows Uninstaller
color 0C
cls
echo ========================================================================
echo   CYBER HASHIRA - Windows Workstation Uninstaller
echo ========================================================================
echo.
set /p CONFIRM="Are you sure you want to uninstall Cyber Hashira from Windows? (Y/N): "
if /i not "%CONFIRM%"=="Y" (
    echo [*] Uninstall cancelled.
    pause
    exit /b 0
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\uninstall_windows.ps1"
echo.
echo ========================================================================
echo  [SUCCESS] Cyber Hashira was uninstalled cleanly.
echo ========================================================================
pause
