@echo off
setlocal
pushd "%~dp0" >nul 2>&1

set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS_EXE%" (
  where pwsh.exe >nul 2>&1
  if %errorlevel%==0 (
    set "PS_EXE=pwsh.exe"
  ) else (
    set "PS_EXE=powershell.exe"
  )
)

"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Select-WifiBand.ps1" %*
set "EXIT_CODE=%errorlevel%"

popd >nul 2>&1
echo.
pause
exit /b %EXIT_CODE%
