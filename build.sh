#!/bin/bash
# ============================================================================
#  MVPALGORITHM - derleme scripti
#
#  Linux  : ./build.sh linux          -> build/mvp_cli (analiz test CLI'i)
#  Windows: ./build.sh win [x64|x86|both|zig]
#           - zig varsa zig cc ile cross-compile (header/lib bagimsiz)
#           - yoksa x86_64/i686-w64-mingw32-g++ kullanilir
#  Tumu   : ./build.sh all
# ============================================================================
set -e
cd "$(dirname "$0")"

CORE="src/pe/PeFile.cpp src/util/hash.cpp src/tls/TlsEngine.cpp src/tls/TlsAlgoStatic.cpp \
      src/tls/TlsAlgoCompiler.cpp src/tls/TlsAlgoPacker.cpp src/tls/TlsAlgoMemory.cpp \
      src/core/Reporter.cpp src/core/Detect.cpp src/core/Detect2.cpp \
      src/detect/CompilerDetect.cpp src/detect/PackerDetect.cpp"
CLI="src/cli/main.cpp"
GUI="src/gui/gui_main.cpp"
CXXFLAGS="-std=c++17 -O2 -Wall -Wno-unused-function -Isrc -Isrc/core -Isrc/util"

mkdir -p build

# Detect.cpp -> core/Detect.cpp (CompilerDetect.cpp ile ayni dosya; kaynak duzenleme)
# NOT: Bu projede tek tespit motoru src/detect/CompilerDetect.cpp'dir; yukaridaki
# core/Detect*.cpp girdileri yoksa derlemeye dahil edilmez.

collect_sources() {
    # var olmayan dosyalari ele
    local out=""
    for f in $CORE $CLI; do
        [ -f "$f" ] && out="$out $f"
    done
    echo "$out"
}

SRC=$(collect_sources)

do_linux() {
    echo "[Linux] CLI derleniyor -> build/mvp_cli"
    g++ $CXXFLAGS $SRC -o build/mvp_cli
    echo "OK: build/mvp_cli"
}

find_zig() {
    for z in zig /tmp/zig-x86_64-linux-0.14.1/zig /usr/local/bin/zig; do
        if command -v "$z" >/dev/null 2>&1; then command -v "$z"; return; fi
        if [ -x "$z" ]; then echo "$z"; return; fi
    done
    echo ""
}

find_mingw64() { command -v x86_64-w64-mingw32-g++ || true; }
find_mingw32() { command -v i686-w64-mingw32-g++ || true; }

WINLIBS="-lcomctl32 -lcomdlg32 -lshell32 -lshlwapi -lgdi32 -ladvapi32 -luser32 -lkernel32"
WINFLAGS="-municode -mwindows -static -s"
CLIFLAGS="-municode -static -s"

build_with_zig() {
    local Z=$(find_zig)
    [ -z "$Z" ] && return 1
    echo "[zig] $Z"
    ZDEF="-DUNICODE -D_UNICODE -D_CRT_SECURE_NO_WARNINGS"
    ZCLIFLAGS="-static -s"
    ZGUIFLAGS="-static -s -municode -mwindows"
    echo "[zig x64] CLI  -> build/MVPALGORITHM_CLI_x64.exe"
    "$Z" c++ -target x86_64-windows-gnu $CXXFLAGS $ZDEF $SRC $ZCLIFLAGS -o build/MVPALGORITHM_CLI_x64.exe
    echo "[zig x64] GUI  -> build/MVPALGORITHM_GUI_x64.exe"
    "$Z" c++ -target x86_64-windows-gnu $CXXFLAGS $ZDEF $GUI $(echo $SRC | sed 's/src\/cli\/main.cpp//') $WINLIBS $ZGUIFLAGS -o build/MVPALGORITHM_GUI_x64.exe
    echo "[zig x86] CLI  -> build/MVPALGORITHM_CLI_x86.exe"
    "$Z" c++ -target x86-windows-gnu $CXXFLAGS $ZDEF $SRC $ZCLIFLAGS -o build/MVPALGORITHM_CLI_x86.exe
    echo "[zig x86] GUI  -> build/MVPALGORITHM_GUI_x86.exe"
    "$Z" c++ -target x86-windows-gnu $CXXFLAGS $ZDEF $GUI $(echo $SRC | sed 's/src\/cli\/main.cpp//') $WINLIBS $ZGUIFLAGS -o build/MVPALGORITHM_GUI_x86.exe
    # GUI exe'lerinde subsystem = WINDOWS (2) olarak isaretle (zig -mwindows atladiginda)
    python3 - << 'PYFIX'
import struct, glob
for fn in glob.glob('build/MVPALGORITHM_GUI_*.exe'):
    buf = bytearray(open(fn,'rb').read())
    pe = struct.unpack('<I', buf[0x3c:0x40])[0]
    opt = pe + 24
    suboff = opt + 68
    if buf[suboff] == 3:
        buf[suboff:suboff+2] = struct.pack('<H', 2)
        open(fn,'wb').write(bytes(buf))
        print('  subsystem -> WINDOWS:', fn)
PYFIX
    return 0
}

build_with_mingw() {
    local C64=$(find_mingw64), C32=$(find_mingw32)
    C64=$(find_mingw64); C32=$(find_mingw32)
    if [ -n "$C64" ]; then
        echo "[mingw x64] CLI -> build/MVPALGORITHM_CLI_x64.exe"
        "$C64" $CXXFLAGS $SRC $ZCLIFLAGS -o build/MVPALGORITHM_CLI_x64.exe
        echo "[mingw x64] GUI -> build/MVPALGORITHM_GUI_x64.exe"
        "$C64" $CXXFLAGS $GUI $(echo $SRC | sed 's/src\/cli\/main.cpp//') $WINLIBS $WINFLAGS -o build/MVPALGORITHM_GUI_x64.exe
    fi
    if [ -n "$C32" ]; then
        echo "[mingw x86] CLI -> build/MVPALGORITHM_CLI_x86.exe"
        "$C32" $CXXFLAGS $SRC $ZCLIFLAGS -o build/MVPALGORITHM_CLI_x86.exe
        echo "[mingw x86] GUI -> build/MVPALGORITHM_GUI_x86.exe"
        "$C32" $CXXFLAGS $GUI $(echo $SRC | sed 's/src\/cli\/main.cpp//') $WINLIBS $WINFLAGS -o build/MVPALGORITHM_GUI_x86.exe
    fi
    [ -z "$C64" ] && [ -z "$C32" ] && return 1
    return 0
}

do_win() {
    local what="${1:-both}"
    case "$what" in
        zig) build_with_zig || { echo "Hata: zig bulunamadi"; exit 1; } ;;
        mingw) build_with_mingw || { echo "Hata: mingw-w64 bulunamadi"; exit 1; } ;;
        *)
            # otomatik: once mingw, yoksa zig
            if [ -n "$(find_mingw64)" ] || [ -n "$(find_mingw32)" ]; then
                build_with_mingw || exit 1
            elif build_with_zig; then
                :
            else
                echo "Hata: ne mingw-w64 ne de zig bulundu (PATH kontrol et)"; exit 1
            fi
            ;;
    esac
    echo ""
    echo "Windows hedefleri tamam:"
    ls -la build/*.exe 2>/dev/null || true
}

case "${1:-all}" in
    linux) do_linux ;;
    win)   do_win "${2:-both}" ;;
    all)   do_linux; echo; do_win "${2:-both}" ;;
    *) echo "Kullanim: ./build.sh [linux|win [x64|x86|both|zig]|all]"; exit 1 ;;
esac
