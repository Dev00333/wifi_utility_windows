@echo off
setlocal
set "WIN_DIR=%~dp0"
pushd "%WIN_DIR%" >nul 2>&1

set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS_EXE%" (
  where pwsh.exe >nul 2>&1
  if %errorlevel%==0 (
    set "PS_EXE=pwsh.exe"
  ) else (
    set "PS_EXE=powershell.exe"
  )
)

"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%WIN_DIR%Select-WifiBand.ps1" %*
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
exit /b %EXIT_CODE%
