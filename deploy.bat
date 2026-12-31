@echo off
setlocal
cd /d "%~dp0"

set ELECTRON_RUN_AS_NODE=

echo Closing any running CursorPilot instance...
taskkill /F /IM CursorPilot.exe >nul 2>&1

if exist "dist" (
  echo Removing old build...
  rmdir /s /q "dist"
)

if not exist "node_modules" (
  echo Installing dependencies...
  call npm install
  if errorlevel 1 goto :error
)

echo Building and packaging CursorPilot v1.S.3 installer...
call npm run package
if errorlevel 1 goto :error

echo.
echo Done! Created "dist\CursorPilot Setup v1.S.3.exe".
if exist "dist" start "" "dist"
pause
exit /b 0

:error
echo.
echo Build failed. See errors above.
pause
exit /b 1
