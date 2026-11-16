// MVPALGORITHM test ornegi: 3 gercek TLS callback (mingw CRT TLS yolu)
#include <windows.h>
#include <stdio.h>

static int tlsMarker = 0;

static void NTAPI tls_cb0(PVOID h, DWORD reason, PVOID reserved) { (void)h; (void)reason; (void)reserved; tlsMarker |= 1; }
static void NTAPI tls_cb1(PVOID h, DWORD reason, PVOID reserved) { (void)h; (void)reason; (void)reserved; tlsMarker |= 2; }
static void NTAPI tls_cb2(PVOID h, DWORD reason, PVOID reserved) { (void)h; (void)reason; (void)reserved; tlsMarker |= 4; }

static PIMAGE_TLS_CALLBACK const my_tls_callbacks[]
    __attribute__((section(".CRT$XLB"), used)) = { tls_cb0, tls_cb1, tls_cb2, NULL };

int main(void) {
    printf("TLS test OK (marker=%d)\n", tlsMarker);
    return 0;
}
