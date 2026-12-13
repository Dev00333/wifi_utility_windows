@echo off
setlocal EnableExtensions

:: Universal Windows startup script for Wi-Fi Band Picker (wi-fi_delector).
:: Location-independent: resolves paths dynamically from this script's folder (%~dp0).
:: Delegates argument parsing to PowerShell so cmd.exe never evaluates user metacharacters (CWE-78).

set "ROOT_DIR=%~dp0"
set "LAUNCHER_PS=%ROOT_DIR%windows\Invoke-Launcher.ps1"

if /i not "%OS%"=="Windows_NT" (
  echo Unsupported OS detected ^("%OS%"^). On Linux/macOS, run: ./start.sh
  exit /b 1
)

if not exist "%LAUNCHER_PS%" (
  echo Error: Windows launcher not found at "%LAUNCHER_PS%".
  exit /b 1
)

set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS_EXE%" (
  where pwsh.exe >nul 2>&1
  if %errorlevel%==0 (
    set "PS_EXE=pwsh.exe"
  ) else (
    set "PS_EXE=powershell.exe"
  )
)

pushd "%ROOT_DIR%windows" >nul 2>&1
"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%LAUNCHER_PS%" %*
set "EXIT_CODE=%errorlevel%"
popd >nul 2>&1

:: Pause only when launched by double-clicking in Explorer (no CLI args)
if "%~1"=="" (
  echo %cmdcmdline% | find /i """%~f0""" >nul 2>&1
  if not errorlevel 1 (
    echo.
    pause
  )
)

endlocal & exit /b %EXIT_CODE%
