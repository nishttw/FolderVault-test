@echo off
setlocal
echo ==========================================================
echo   FolderVault v2 - Standard-User Windows 11 Installer
echo ==========================================================
echo.

if not exist "dist\FolderVault.exe" (
    echo [ERROR] dist\FolderVault.exe not found. Run build.bat first.
    pause
    exit /b 1
)

set "INSTALL_DIR=%LOCALAPPDATA%\FolderVault\App"
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"

echo [1/3] Installing FolderVault.exe to %INSTALL_DIR%...
copy /Y "dist\FolderVault.exe" "%INSTALL_DIR%\FolderVault.exe" >nul
if errorlevel 1 (
    echo [ERROR] Could not copy FolderVault.exe. Close FolderVault first and try again.
    pause
    exit /b 1
)

echo [2/3] Creating Desktop and Start Menu shortcuts...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell; " ^
  "$s1 = $ws.CreateShortcut([Environment]::GetFolderPath('Desktop') + '\FolderVault.lnk'); " ^
  "$s1.TargetPath = '%INSTALL_DIR%\FolderVault.exe'; $s1.Save(); " ^
  "$s2 = $ws.CreateShortcut([Environment]::GetFolderPath('Programs') + '\FolderVault.lnk'); " ^
  "$s2.TargetPath = '%INSTALL_DIR%\FolderVault.exe'; $s2.Save();"

echo [3/3] Launching FolderVault as current standard user to register .fvault double-click...
start "" "%INSTALL_DIR%\FolderVault.exe"

echo.
echo Installation complete!
echo Reminder: Install WinFsp once (requires Administrator UAC) from https://winfsp.dev/rel/
echo before unlocking folders. Always run FolderVault as a normal user (not Administrator).
echo.
pause
