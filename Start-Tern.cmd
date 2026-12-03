@echo off
if /i "%~1"=="--smoke-test" goto smoke
start "" "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -STA -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File "%~dp0app\Start-TernVpn.ps1"
exit /b %errorlevel%

:smoke
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -STA -ExecutionPolicy RemoteSigned -File "%~dp0app\Start-TernVpn.ps1" -SmokeTest
exit /b %errorlevel%
