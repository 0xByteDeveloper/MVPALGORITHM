#!/bin/bash
# MVPALGORITHM - gercek TLS ornekleri uretimi (zig cc veya mingw)
# Kullanim: ./build_samples.sh [zig|mingw]
cd "$(dirname "$0")"
mkdir -p out
Z=$(command -v zig || echo /tmp/zig-x86_64-linux-0.14.1/zig)
M64=$(command -v x86_64-w64-mingw32-gcc)
M32=$(command -v i686-w64-mingw32-gcc)

case "${1:-auto}" in
  zig)
    zig cc -target x86_64-windows-gnu -O1 -static src/tls_test.c  -o out/mingw_tls_x64.exe
    zig c++ -target x86_64-windows-gnu -O1 -static src/tls_cpp.cpp -o out/mingw_tls_cpp_x64.exe
    zig cc -target x86_64-windows-gnu -O1 -static -shared src/tls_dll.c -o out/mingw_tls_dll.dll
    zig cc -target x86-windows-gnu    -O1 -static src/tls_test.c  -o out/mingw_tls_x86.exe
    zig cc -target x86_64-windows-gnu -O1 -static src/no_tls.c    -o out/mingw_notls_x64.exe
    ;;
  mingw)
    [ -n "$M64" ] && $M64 -O1 -static src/tls_test.c -o out/mingw_tls_x64.exe
    [ -n "$M64" ] && $M64 -O1 -static -shared src/tls_dll.c -o out/mingw_tls_dll.dll
    [ -n "$M32" ] && $M32 -O1 -static src/tls_test.c -o out/mingw_tls_x86.exe
    ;;
  auto) "$0" mingw || "$0" zig ;;
esac
ls -la out/ 2>/dev/null
