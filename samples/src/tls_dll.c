#include <windows.h>
static void NTAPI tls_cb(PVOID h, DWORD reason, PVOID r) { (void)h; (void)reason; (void)r; }
static PIMAGE_TLS_CALLBACK const cbs[] __attribute__((section(".CRT$XLB"), used)) = { tls_cb, NULL };
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) { (void)h; (void)reason; (void)r; return TRUE; }
__declspec(dllexport) int __stdcall Ping(void) { return 42; }
