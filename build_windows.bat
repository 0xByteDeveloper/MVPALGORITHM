@echo off
REM ============================================================================
REM  MVPALGORITHM - Windows yerel derleme (mingw-w64 / MSYS2 veya WinLibs)
REM  Kullanim: build_windows.bat [x64|x86|both]
REM ============================================================================
setlocal enabledelayedexpansion
cd /d "%~dp0"

set CORE=src\pe\PeFile.cpp src\util\hash.cpp src\tls\TlsEngine.cpp src\tls\TlsAlgoStatic.cpp src\tls\TlsAlgoCompiler.cpp src\tls\TlsAlgoPacker.cpp src\tls\TlsAlgoMemory.cpp src\core\Reporter.cpp src\detect\CompilerDetect.cpp src\detect\PackerDetect.cpp
set CLI=src\cli\main.cpp
set GUI=src\gui\gui_main.cpp
set CXXFLAGS=-std=c++17 -O2 -Wall -Wno-unused-function -Isrc -Isrc\core -Isrc\util
set WINLIBS=-lcomctl32 -lcomdlg32 -lshell32 -lshlwapi -lgdi32 -ladvapi32 -luser32 -lkernel32
set WINFLAGS=-municode -mwindows -static -s
set CLIFLAGS=-municode -static -s

if not exist build mkdir build

where x86_64-w64-mingw32-g++ >nul 2>nul
if %errorlevel%==0 set C64=x86_64-w64-mingw32-g++
where i686-w64-mingw32-g++ >nul 2>nul
if %errorlevel%==0 set C32=i686-w64-mingw32-g++

set WHAT=%1
if "%WHAT%"=="" set WHAT=both

if /I "%WHAT%"=="x64" goto do64
if /I "%WHAT%"=="x86" goto do86

:do64
if defined C64 (
  echo [x64] CLI -^> build\MVPALGORITHM_CLI_x64.exe
  %C64% %CXXFLAGS% %CORE% %CLI% %CLIFLAGS% -o build\MVPALGORITHM_CLI_x64.exe
  echo [x64] GUI -^> build\MVPALGORITHM_GUI_x64.exe
  %C64% %CXXFLAGS% %GUI% %CORE% %WINLIBS% %WINFLAGS% -o build\MVPALGORITHM_GUI_x64.exe
)
if /I "%WHAT%"=="x64" goto end

:do86
if defined C32 (
  echo [x86] CLI -^> build\MVPALGORITHM_CLI_x86.exe
  %C32% %CXXFLAGS% %CORE% %CLI% %CLIFLAGS% -o build\MVPALGORITHM_CLI_x86.exe
  echo [x86] GUI -^> build\MVPALGORITHM_GUI_x86.exe
  %C32% %CXXFLAGS% %GUI% %CORE% %WINLIBS% %WINFLAGS% -o build\MVPALGORITHM_GUI_x86.exe
)

:end
dir /b build\*.exe 2>nul
endlocal
