@echo off
setlocal
set "REPO_DIR=%~dp0"
if "%REPO_DIR:~-1%"=="\" set "REPO_DIR=%REPO_DIR:~0,-1%"

powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
  "$desktop = [Environment]::GetFolderPath('Desktop');" ^
  "$lnk = Join-Path $desktop 'wi-fi_delector.lnk';" ^
  "$sh = New-Object -ComObject WScript.Shell;" ^
  "$sc = $sh.CreateShortcut($lnk);" ^
  "$sc.TargetPath = Join-Path '%REPO_DIR%' 'Run-WifiBandPicker.cmd';" ^
  "$sc.WorkingDirectory = '%REPO_DIR%';" ^
  "$sc.IconLocation = '%%SystemRoot%%\System32\netshell.dll,97';" ^
  "$sc.Description = 'Run Wi-Fi Band Picker (Select-WifiBand.ps1)';" ^
  "$sc.Save();" ^
  "Write-Host ('Desktop shortcut created: ' + $lnk) -ForegroundColor Green"

echo.
pause
