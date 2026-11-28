@echo off
setlocal
echo ==========================================================
echo   FolderVault v2.4 - Windows 11 Build & Test Runner
echo ==========================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python 3 is required to run tests\verify_v2_4_spec.py.
    echo Install Python 3 from https://www.python.org/downloads/ and re-run build.bat.
    pause
    exit /b 1
)

where dotnet >nul 2>nul
if errorlevel 1 (
    echo [ERROR] .NET 8 SDK is not installed.
    echo Download it from: https://dotnet.microsoft.com/en-us/download/dotnet/8.0
    pause
    exit /b 1
)

echo [1/4] Running supplementary Python source-invariant verifier...
python tests\verify_v2_4_spec.py
if errorlevel 1 (
    echo [ERROR] Python verifier failed. Aborting build.
    pause
    exit /b 1
)

echo.
echo [2/4] Running xUnit cryptographic unit tests and integration tests (including WinFsp)...
dotnet test tests\FolderVault.Tests\FolderVault.Tests.csproj -c Release --verbosity normal
if errorlevel 1 (
    echo [ERROR] xUnit tests failed. Note: WinFsp must be installed from https://winfsp.dev/rel/.
    pause
    exit /b 1
)

echo.
echo [3/4] Publishing single-file Windows 11 executable (dist\FolderVault.exe)...
dotnet publish src\FolderVault\FolderVault.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o dist
if errorlevel 1 (
    echo [ERROR] Publish failed.
    pause
    exit /b 1
)

echo.
echo [4/4] Build and all test suites succeeded!
echo Output executable: %cd%\dist\FolderVault.exe
echo Next step: Double-click install.bat (as a normal user, NOT Administrator).
echo.
pause
