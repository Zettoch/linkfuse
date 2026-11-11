@echo off
rem Installs LinkFuse into C:\Program Files\LinkFuse (asks for administrator rights). See install.ps1.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
