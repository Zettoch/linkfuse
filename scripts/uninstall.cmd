@echo off
rem Removes LinkFuse (asks for administrator rights). See uninstall.ps1.
if not exist "%~dp0uninstall.ps1" goto extract
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1"
exit /b

:extract
rem Opened inside the zip: Windows unpacked only this file.
echo Extract the whole zip first (right-click it, Extract All), then run this again from the new folder.
pause
exit /b 1
