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
# KRITIK: stack 16MB (zig x86 default 1KB yapar -> Windows'ta sessiz olum!)
STACKLINK="-Wl,--stack,16777216"
WINFLAGS="-municode -mwindows -static -s $STACKLINK"
CLIFLAGS="-municode -static -s $STACKLINK"

build_with_zig() {
    local Z=$(find_zig)
    [ -z "$Z" ] && return 1
    echo "[zig] $Z"
    ZDEF="-DUNICODE -D_UNICODE -D_CRT_SECURE_NO_WARNINGS"
    ZCLIFLAGS="-static -s $STACKLINK"
    ZGUIFLAGS="-static -s -municode -mwindows $STACKLINK"
    echo "[zig x64] CLI  -> build/MVPALGORITHM_CLI_x64.exe"
    "$Z" c++ -target x86_64-windows-gnu $CXXFLAGS $ZDEF $SRC $ZCLIFLAGS -o build/MVPALGORITHM_CLI_x64.exe
    echo "[zig x64] GUI  -> build/MVPALGORITHM_GUI_x64.exe"
    "$Z" c++ -target x86_64-windows-gnu $CXXFLAGS $ZDEF $GUI $(echo $SRC | sed 's/src\/cli\/main.cpp//') $WINLIBS $ZGUIFLAGS -o build/MVPALGORITHM_GUI_x64.exe
    echo "[zig x86] CLI  -> build/MVPALGORITHM_CLI_x86.exe"
    "$Z" c++ -target x86-windows-gnu $CXXFLAGS $ZDEF $SRC $ZCLIFLAGS -o build/MVPALGORITHM_CLI_x86.exe
    echo "[zig x86] GUI  -> build/MVPALGORITHM_GUI_x86.exe"
    "$Z" c++ -target x86-windows-gnu $CXXFLAGS $ZDEF $GUI $(echo $SRC | sed 's/src\/cli\/main.cpp//') $WINLIBS $ZGUIFLAGS -o build/MVPALGORITHM_GUI_x86.exe
    fix_pe_headers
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
    fix_pe_headers
    return 0
}

# ============================================================================
# fix_pe_headers: TUM exe'lerde stack reserve/commit ve subsystem zorunlu kilar.
# NEDEN: zig x86 hedefinde SizeOfStackReserve=0x400 (1KB!) ve Commit=0 uretilir;
# boyle bir exe Windows'ta CRT baslangicinda aninda coker -> HIC cikti vermez.
# Linux'ta 8MB stack var, bu yuzden hata sadece Windows'ta gorunur.
# ============================================================================
fix_pe_headers() {
    python3 - << 'PYFIX'
import struct, glob, os
STACK_RESERVE = 16*1024*1024   # 16 MB
STACK_COMMIT  =   256*1024     # 256 KB
for fn in sorted(glob.glob('build/MVPALGORITHM_*.exe')):
    buf = bytearray(open(fn,'rb').read())
    pe = struct.unpack('<I', buf[0x3c:0x40])[0]
    opt = pe + 24
    magic = struct.unpack('<H', buf[opt:opt+2])[0]
    off = 60 if magic == 0x10b else 72          # SizeOfStackReserve ofseti (PE32 / PE32+)
    res, com = struct.unpack('<II', buf[opt+off:opt+off+8])
    changed = []
    if res < STACK_RESERVE:
        buf[opt+off:opt+off+4]   = struct.pack('<I', STACK_RESERVE); changed.append(f'stackReserve 0x{res:x}->0x{STACK_RESERVE:x}')
    if com < STACK_COMMIT:
        buf[opt+off+4:opt+off+8] = struct.pack('<I', STACK_COMMIT);  changed.append(f'stackCommit 0x{com:x}->0x{STACK_COMMIT:x}')
    isgui = 'GUI' in os.path.basename(fn)
    want = 2 if isgui else 3
    sub = struct.unpack('<H', buf[opt+68:opt+70])[0]
    if sub != want:
        buf[opt+68:opt+70] = struct.pack('<H', want); changed.append(f'subsystem {sub}->{want}')
    open(fn,'wb').write(bytes(buf))
    print('  PE fix:', os.path.basename(fn), 'OK' if changed else '(zaten dogru)', '; '.join(changed))
PYFIX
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
