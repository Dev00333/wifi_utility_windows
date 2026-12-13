@echo off
setlocal
set "WIN_DIR=%~dp0"
if "%WIN_DIR:~-1%"=="\" set "WIN_DIR=%WIN_DIR:~0,-1%"

set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS_EXE%" (
  where pwsh.exe >nul 2>&1
  if %errorlevel%==0 (
    set "PS_EXE=pwsh.exe"
  ) else (
    set "PS_EXE=powershell.exe"
  )
)

"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -Command ^
  "$winDir = $env:WIN_DIR;" ^
  "$desktop = [Environment]::GetFolderPath('Desktop');" ^
  "$lnk = Join-Path $desktop 'wi-fi_delector.lnk';" ^
  "$sh = New-Object -ComObject WScript.Shell;" ^
  "$sc = $sh.CreateShortcut($lnk);" ^
  "$sc.TargetPath = Join-Path $winDir 'Run-WifiBandPicker.cmd';" ^
  "$sc.WorkingDirectory = $winDir;" ^
  "$sc.IconLocation = '%%SystemRoot%%\System32\netshell.dll,97';" ^
  "$sc.Description = 'Run Wi-Fi Band Picker (Select-WifiBand.ps1)';" ^
  "$sc.Save();" ^
  "Write-Host ('Desktop shortcut created: ' + $lnk) -ForegroundColor Green"

if "%~1"=="" (
  echo %cmdcmdline% | find /i """%~f0""" >nul 2>&1
  if not errorlevel 1 (
    echo.
    pause
  )
)
endlocal
