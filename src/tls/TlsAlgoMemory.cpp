// ============================================================================
//  MVPALGORITHM - TlsAlgoMemory.cpp
//  Bellek (mapped) algoritmalari: M01..M06  (yalnizca Windows)
//  i4MConsoleLoader'in PEManualMapper'i ile entegre: map sonrasi TLS dogrulama
// ============================================================================
#ifdef _WIN32
#include "TlsInternal.h"
#include <windows.h>
#include <cstdio>
#include <cstring>

namespace tls {

using pedetect::PeInfo;

void analyzeMapped(const PeInfo& pe, const TlsAnalysis& staticRes,
                   void* mappedBase, uint64_t imageBase, uint64_t delta,
                   bool wasRelocated, uint32_t imageSize, TlsAnalysis& out) {
    char b[384];
    auto* base = (uint8_t*)mappedBase;
    if (!base || !staticRes.directoryPresent) return;

    int psize = pe.isPE32Plus ? 8 : 4;

    // ---- M01: mapped dizi gezinmesi ----
    uint64_t arrVA = staticRes.callbackArrayVA;
    if (arrVA) {
        int cnt = 0, invalid = 0;
        std::vector<CallbackEntry> mappedCbs;
        // dizi adresi: static VA + delta
        uint64_t mArr = arrVA + delta;
        if (mArr >= (uint64_t)(uintptr_t)base && mArr + psize < (uint64_t)(uintptr_t)base + imageSize) {
            uint8_t* p = base + (mArr - (uint64_t)(uintptr_t)base);
            for (int i = 0; i < 64; i++) {
                uint64_t v = 0;
                if (psize == 8) { memcpy(&v, p + (size_t)i * 8, 8); }
                else { uint32_t v32; memcpy(&v32, p + (size_t)i * 4, 4); v = v32; }
                if (v == 0) break;
                cnt++;
                CallbackEntry e;
                e.storedValue = v;
                e.resolvedVA = v;
                uint32_t rva = (v >= (uint64_t)(uintptr_t)base && v < (uint64_t)(uintptr_t)base + imageSize)
                             ? (uint32_t)(v - (uint64_t)(uintptr_t)base) : 0xFFFFFFFFu;
                e.rva = rva;
                if (rva != 0xFFFFFFFFu) {
                    SecLoc L = locateRva(pe, rva);
                    e.section = L.name;
                    e.inExecSection = L.exec;
                    e.prologBytes = hexBytes(p + (v - (uint64_t)(uintptr_t)base), 0); // guvenli: rva
                    size_t off = pe.rvaToOffset(rva);
                    uint8_t pb[8] = {0};
                    if (off != (size_t)-1 && pe.readAt(off, 8, pb)) {
                        e.prologBytes = hexBytes(pb, 8);
                        e.prologLikeCode = (classifyProlog(pb, 8, pe.isPE32Plus) != PK_DATA);
                    }
                } else invalid++;
                mappedCbs.push_back(e);
            }
        }
        snprintf(b, sizeof(b), "M01: mapped bellekte %d callback okundu (%d gecersiz) - dosya gorunumu: %d.",
                 cnt, invalid, staticRes.callbackCount);
        pushFinding(out, "M01", cnt > 0, cnt > 0 ? 95 : 0, b);
        if (cnt > staticRes.callbackCount) {
            snprintf(b, sizeof(b), "Mapped goruntude daha fazla callback (%d > %d): reloc ile duzelen slotlar VAR.",
                     cnt, staticRes.callbackCount);
            pushFinding(out, "M02", true, 85, b);
        }
    }

    // ---- M02: reloc dogrulama ----
    if (wasRelocated && delta != 0 && staticRes.callbackArrayVA) {
        int fixedByReloc = 0;
        // dosyadaki slot degerleri ile bellektekileri karsilastir
        uint64_t arrVA = staticRes.callbackArrayVA;
        uint32_t arrRva = (uint32_t)(arrVA - imageBase);
        size_t fOff = pe.rvaToOffset(arrRva);
        uint64_t mArr = arrVA + delta;
        if (fOff != (size_t)-1 && mArr >= (uint64_t)(uintptr_t)base && mArr + psize < (uint64_t)(uintptr_t)base + imageSize) {
            uint8_t* mp = base + (mArr - (uint64_t)(uintptr_t)base);
            for (int i = 0; i < staticRes.callbackCount; i++) {
                uint64_t fileV = 0, memV = 0;
                if (psize == 8) { memcpy(&fileV, pe.buffer().data() + fOff + (size_t)i * 8, 8); memcpy(&memV, mp + (size_t)i * 8, 8); }
                else { uint32_t a, c; memcpy(&a, pe.buffer().data() + fOff + (size_t)i * 4, 4); memcpy(&c, mp + (size_t)i * 4, 4); fileV = a; memV = c; }
                if (fileV != memV && memV == fileV + delta) fixedByReloc++;
            }
        }
        snprintf(b, sizeof(b), "M02: %d slot relocation ile duzeltildi (delta 0x%llX): mapped bellekte gercek VA'lar hazir.",
                 fixedByReloc, (unsigned long long)delta);
        pushFinding(out, "M02", fixedByReloc > 0, fixedByReloc > 0 ? 90 : 0, b);
    }

    // ---- M03: koruma baglami ----
    int rwx = 0, rx = 0, r = 0, unknown = 0;
    for (const auto& c : staticRes.callbacks) {
        if (c.rva == 0xFFFFFFFFu || c.rva >= imageSize) { unknown++; continue; }
        void* p = base + c.rva;
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi)) {
            DWORD prot = mbi.Protect & 0xFF;
            if (prot == PAGE_EXECUTE_READWRITE) rwx++;
            else if (prot == PAGE_EXECUTE_READ || prot == PAGE_EXECUTE) rx++;
            else if (prot == PAGE_READONLY) r++;
        }
    }
    if (staticRes.callbackCount > 0) {
        snprintf(b, sizeof(b), "M03: mapped korumalar - %d RX, %d RWX, %d R; RWX: packer load-aninda serbest birakma.",
                 rx, rwx, r);
        pushFinding(out, "M03", true, 70, b);
    }

    // ---- M04: dump yeniden tarama karsilastirmasi ----
    if (staticRes.callbackArrayVA) {
        // mapped goruntudeki diziyi dogrudan dosya gorunumuyle karsilastir
        int diff = 0;
        uint64_t arrVA = staticRes.callbackArrayVA;
        uint32_t arrRva = (uint32_t)(arrVA - imageBase);
        size_t fOff = pe.rvaToOffset(arrRva);
        uint64_t mArr = arrVA + delta;
        if (fOff != (size_t)-1 && mArr >= (uint64_t)(uintptr_t)base && mArr + psize < (uint64_t)(uintptr_t)base + imageSize) {
            uint8_t* mp = base + (mArr - (uint64_t)(uintptr_t)base);
            for (int i = 0; i < staticRes.callbackCount; i++) {
                uint64_t fileV = 0, memV = 0;
                if (psize == 8) { memcpy(&fileV, pe.buffer().data() + fOff + (size_t)i * 8, 8); memcpy(&memV, mp + (size_t)i * 8, 8); }
                else { uint32_t a, c; memcpy(&a, pe.buffer().data() + fOff + (size_t)i * 4, 4); memcpy(&c, mp + (size_t)i * 4, 4); fileV = a; memV = c; }
                if (fileV != memV) diff++;
            }
            snprintf(b, sizeof(b), "M04: dosya/mapped dizi farki %d slot (reloc sonrasi gerceklesir).", diff);
            pushFinding(out, "M04", true, 60, b);
        }
    }

    // ---- M05: mapped prolog siniflandirma ----
    if (!staticRes.callbacks.empty()) {
        int real = 0, thunk = 0, data = 0;
        for (const auto& c : staticRes.callbacks) {
            if (c.rva == 0xFFFFFFFFu || c.rva + 8 >= imageSize) continue;
            uint8_t* p = base + c.rva;
            PrologKind pk = classifyProlog(p, 8, pe.isPE32Plus);
            if (pk == PK_CODE) real++;
            else if (pk == PK_THUNK) thunk++;
            else if (pk == PK_DATA) data++;
        }
        snprintf(b, sizeof(b), "M05: mapped govde sinifi - %d gercek, %d thunk, %d veri-benzeri callback.", real, thunk, data);
        pushFinding(out, "M05", true, 65, b);
    }

    // ---- M06: OS loader TLS slot simülasyonu (calistirma YOK) ----
    if (staticRes.directoryPresent) {
        out.log6Sim = true;
        snprintf(b, sizeof(b), "M06 simülasyon: LdrpProcessTlsData akisi - TlsIndex=0 ayrilir, TEB->ThreadLocalStoragePointer[%d] kur, "
                               "%d callback EP'DEN ONCE su sirada cagrilir: ThreadAttach(EP oncesi 1 kez). KOD CALISTIRILMADI.",
                 pe.isPE32Plus ? 8 : 4, staticRes.callbackCount);
        pushFinding(out, "M06", true, 80, b);
    }
}

} // namespace tls
#endif // _WIN32
