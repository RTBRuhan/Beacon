@echo off
rem Builds Beacon. No arguments = portable release exe in dist\. Otherwise runs the given command in the build environment.
setlocal
if not defined BEACON_TOOLS set "BEACON_TOOLS=%~dp0..\..\..\Toolchains\lanty"
set "PATH=C:\Program Files (x86)\Microsoft Visual Studio\Installer;%PATH%"
for /f "usebackq delims=" %%i in (`vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%i"
if not defined VSROOT (echo Visual Studio with the C++ tools is needed & exit /b 1)
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
rem Use the private toolchain folder when there is one, otherwise the installed Rust.
if not exist "%BEACON_TOOLS%\cargo" goto tools_ready
set "RUSTUP_HOME=%BEACON_TOOLS%\rustup"
set "CARGO_HOME=%BEACON_TOOLS%\cargo"
set "PATH=%BEACON_TOOLS%\cargo\bin;%PATH%"
:tools_ready
set "RUSTFLAGS=-C target-feature=+crt-static"
cd /d "%~dp0.."
if "%~1"=="" goto release
%*
exit /b %ERRORLEVEL%
:release
cargo build --release --manifest-path src-tauri\Cargo.toml -j 6 || exit /b 1
if not exist dist mkdir dist
copy /y src-tauri\target\release\beacon.exe dist\Beacon.exe >nul
echo Built dist\Beacon.exe
