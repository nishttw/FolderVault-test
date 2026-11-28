@echo off
setlocal
echo ==========================================================
echo   FolderVault v2 - Clean Uninstall (Preserves Vault Data)
echo ==========================================================
echo.
echo This removes FolderVault.exe, shortcuts, and .fvault file association.
echo Encrypted vaults in %LOCALAPPDATA%\FolderVault\Vaults and Archives are NOT deleted.
echo.
pause

reg delete "HKCU\Software\Classes\.fvault" /f >nul 2>nul
reg delete "HKCU\Software\Classes\FolderVault.ProtectedFolder" /f >nul 2>nul
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "FolderVault" /f >nul 2>nul

del /F /Q "%USERPROFILE%\Desktop\FolderVault.lnk" >nul 2>nul
del /F /Q "%APPDATA%\Microsoft\Windows\Start Menu\Programs\FolderVault.lnk" >nul 2>nul
rmdir /S /Q "%LOCALAPPDATA%\FolderVault\App" >nul 2>nul

echo FolderVault v2 uninstalled cleanly.
pause
