#include <windows.h>
#include <cstdio>
struct TlsMarker { int v; };
static TlsMarker g;
thread_local int t_counter = 0;
static void NTAPI cb1(PVOID, DWORD, PVOID) { g.v |= 1; }
static void NTAPI cb2(PVOID, DWORD, PVOID) { g.v |= 2; }
static PIMAGE_TLS_CALLBACK const cbs[] __attribute__((section(".CRT$XLC"), used)) = { cb1, cb2, NULL };
int main(){ t_counter++; printf("cpp tls %d\n", g.v); return 0; }
