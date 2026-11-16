// ============================================================================
//  MVPALGORITHM - TlsAlgoStatic.cpp
//  Statik dosya algoritmalari: S01..S18 + E01..E08
//  (TlsStaticCore / tlsSectionScan / tlsCodeScan / tlsAntiAnalysis)
// ============================================================================
#include "TlsInternal.h"
#include <cstdio>
#include <cstring>
#include <set>
#include <map>
#include <algorithm>

namespace tls {

using pedetect::PeInfo;
using pedetect::SectionInfo;

// ============================================================================
//  PAYLASILAN ICSEL YARDIMCILAR
// ============================================================================
bool readTlsStruct(const PeInfo& pe, uint32_t tlsRva, TlsStruct& s) {
    s = TlsStruct();
    size_t off = pe.rvaToOffset(tlsRva);
    if (off == (size_t)-1) return false;
    s.fileOffsetOfStruct = (uint32_t)off;

    // hedef bir bolume dusuyor mu? (header slack kontrolu)
    bool inSection = false;
    for (const auto& sec : pe.sections)
        if (tlsRva >= sec.rva && tlsRva < sec.rva + std::max<uint32_t>(sec.virtualSize, sec.rawSize))
            { inSection = true; break; }
    s.inHeaderSlack = !inSection;

    if (pe.isPE32Plus) {
        // IMAGE_TLS_DIRECTORY64: 4 x QWORD (32 bayt) + SizeOfZeroFill(DWORD) + Characteristics(DWORD) = 40 bayt
        uint64_t f[4]; uint32_t zeroFill, ch;
        if (!pe.readAt(off, 32, f) || !pe.readAt(off + 32, 8, &zeroFill) || !pe.readAt(off + 36, 4, &ch)) return false;
        s.startRaw = f[0]; s.endRaw = f[1]; s.indexAddr = f[2]; s.callbacks = f[3];
        s.chars = ch;
    } else {
        // IMAGE_TLS_DIRECTORY32: 4 x DWORD (16 bayt) + 2 x DWORD = 24 bayt
        uint32_t f[4], zeroFill, ch;
        if (!pe.readAt(off, 16, f) || !pe.readAt(off + 16, 8, &zeroFill) || !pe.readAt(off + 20, 4, &ch)) return false;
        s.startRaw = f[0]; s.endRaw = f[1]; s.indexAddr = f[2]; s.callbacks = f[3];
        s.chars = ch;
    }
    s.ok = true;
    return true;
}

uint32_t vaToRva(const PeInfo& pe, uint64_t va, uint64_t imageBase) {
    if (va >= imageBase && va - imageBase < pe.sizeOfImage) return (uint32_t)(va - imageBase);
    return 0xFFFFFFFFu;
}

SecLoc locateRva(const PeInfo& pe, uint32_t rva) {
    SecLoc L;
    if (rva == 0xFFFFFFFFu) return L;
    for (const auto& sec : pe.sections) {
        if (rva >= sec.rva && rva < sec.rva + std::max<uint32_t>(sec.virtualSize, 1u)) {
            L.name = sec.name;
            L.exec = (sec.characteristics & SEC_MEM_EXEC) != 0;
            L.writable = (sec.characteristics & SEC_MEM_WRITE) != 0;
            L.hasRaw = sec.rawSize > 0;
            L.entropy = sec.entropy;
            return L;
        }
    }
    L.name = "(bolum disi)";
    return L;
}

PrologKind classifyProlog(const uint8_t* p, size_t n, bool is64) {
    if (n < 1) return PK_UNKNOWN;
    if (p[0] == 0xC3) return PK_RET_ONLY;
    if (n >= 2 && p[0] == 0xC2) return PK_RET_ONLY;             // ret imm16
    if (n >= 3 && p[0] == 0xE9) return PK_THUNK;                // jmp rel32
    if (n >= 5 && p[0] == 0xE8) return PK_THUNK;                // call rel32
    if (n >= 2 && p[0] == 0xEB) return PK_THUNK;                // jmp rel8
    if (n >= 2 && p[0] == 0xFF && (p[1] & 0x38) == 0x20) return PK_THUNK; // jmp [reg]
    if (is64) {
        if (n >= 4 && p[0] == 0x48 && p[1] == 0x89 && (p[2] & 0xF8) == 0x4C) return PK_CODE; // mov [rsp+..],r
        if (n >= 4 && p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC) return PK_CODE;          // sub rsp
        if (n >= 2 && p[0] == 0x48 && p[1] == 0x8B) return PK_CODE;
        if (n >= 3 && p[0] == 0x40 && p[1] == 0x53) return PK_CODE;                          // push rbx
        if (n >= 2 && (p[0] == 0x53 || p[0] == 0x55 || p[0] == 0x56 || p[0] == 0x57)) return PK_CODE;
        if (n >= 3 && p[0] == 0x48 && p[1] == 0x8D && p[2] == 0x64) return PK_CODE;          // lea rsp
    } else {
        if (n >= 3 && p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC) return PK_CODE;          // push ebp; mov ebp,esp
        if (n >= 2 && (p[0] == 0x53 || p[0] == 0x55 || p[0] == 0x56 || p[0] == 0x57)) return PK_CODE;
        if (n >= 3 && p[0] == 0x83 && p[1] == 0xEC) return PK_CODE;                          // sub esp
        if (n >= 2 && p[0] == 0x64 && p[1] == 0xA1) return PK_CODE;                          // mov eax,fs:[..]
    }
    // veri benzeri: ayni dword tekrari / cok sifir
    bool allZero = true, sameWord = (n >= 4);
    for (size_t i = 0; i < n; i++) { if (p[i]) allZero = false; }
    if (allZero) return PK_DATA;
    for (size_t i = 4; i + 4 <= n && sameWord; i += 4)
        if (p[i] != p[0] || p[i+1] != p[1] || p[i+2] != p[2] || p[i+3] != p[3]) sameWord = false;
    if (sameWord) return PK_DATA;
    return PK_UNKNOWN;
}

std::vector<SimpleString> quickStrings(const PeInfo& pe, size_t minLen, size_t cap) {
    std::vector<SimpleString> out;
    const auto& buf = pe.buffer();
    size_t start = 0, limit = std::min<size_t>(buf.size(), 16u << 20);
    std::string cur;
    for (size_t i = start; i < limit; i++) {
        uint8_t c = buf[i];
        if (c >= 0x20 && c < 0x7F) { cur += (char)c; }
        else {
            if (cur.size() >= minLen) { out.push_back({i - cur.size(), cur}); if (out.size() >= cap) break; }
            cur.clear();
        }
    }
    if (out.size() < cap && cur.size() >= minLen) out.push_back({limit - cur.size(), cur});
    return out;
}

std::string compilerFamilyFromPe(const PeInfo& pe) {
    // bolum adlari
    std::string secs;
    for (const auto& s : pe.sections) secs += toLowerS(s.name) + ";";
    // importlar
    std::string imps;
    for (const auto& i : pe.imports) imps += toLowerS(i.dll) + ";";

    if (secs.find("go.buildid") != std::string::npos || containsS(secs, ".gopclntab")) return "Go";
    for (const auto& ss : quickStrings(pe, 5, 2048)) {
        const std::string& s = ss.s;
        if (s.rfind("go1.", 0) == 0) return "Go";
        if (s.find("rustc") != std::string::npos || s.find("cargo") != std::string::npos) return "Rust";
        if (s.find("GCC: (") != std::string::npos) return "MinGW";
        if (s.find("clang version") != std::string::npos) return "LLVM";
        if (s.find("Free Pascal") != std::string::npos || s.find("FPC") == 0) return "FPC";
        if (s.find("Embarcadero") != std::string::npos || s.find("CodeGear") != std::string::npos ||
            s.find("Borland") != std::string::npos) return "Delphi";
        if (s.find("This program was compiled with Visual Basic") != std::string::npos) return "VB";
        if (s.find("MSVBVM60") != std::string::npos || s.find("MSVBVM50") != std::string::npos) return "VB";
        if (s.find("Native") == 0 && s.find(".NET") != std::string::npos) return ".NET";
    }
    if (pe.dirRVA[14]) return ".NET";           // COM+ dizini
    if (imps.find("msvbvm60") != std::string::npos || imps.find("msvbvm50") != std::string::npos) return "VB";
    if (secs.find(".itext") != std::string::npos || secs.find("borlndmm") != std::string::npos) return "Delphi";
    if (pe.hasRich) return "MSVC";
    if (imps.find("libgcc") != std::string::npos || imps.find("libstdc++") != std::string::npos ||
        imps.find("libwinpthread") != std::string::npos) return "MinGW";
    return "Unknown";
}

// ============================================================================
//  RELOCATION TOPLAMA (S06 icin)
// ============================================================================
static std::set<uint32_t> collectRelocFixupRvas(const PeInfo& pe, bool& dirValid) {
    std::set<uint32_t> fixups;
    dirValid = false;
    uint32_t rva = pe.dirRVA[5], size = pe.dirSize[5]; // DD_BASERELOC = 5
    if (!rva || !size) return fixups;
    dirValid = true;
    size_t off = pe.rvaToOffset(rva);
    if (off == (size_t)-1) return fixups;
    const auto& buf = pe.buffer();
    uint32_t pos = 0;
    while (pos + 8 <= size && off + pos + 8 <= buf.size()) {
        uint32_t pageRva, blockSize;
        memcpy(&pageRva, buf.data() + off + pos, 4);
        memcpy(&blockSize, buf.data() + off + pos + 4, 4);
        if (blockSize < 8 || pos + blockSize > size) break;
        uint32_t n = (blockSize - 8) / 2;
        for (uint32_t i = 0; i < n; i++) {
            uint16_t e;
            memcpy(&e, buf.data() + off + pos + 8 + i * 2, 2);
            uint16_t type = e >> 12, o = e & 0xFFF;
            if (type == 0) continue; // ABSOLUTE pad
            // HIGHLOW(3), DIR64(10), HIGH(1)/HIGHADJ(4)
            fixups.insert(pageRva + o);
        }
        pos += blockSize;
    }
    return fixups;
}

// ============================================================================
//  CALLBACK DIZISI GEZINME
// ============================================================================
ArrayWalkResult walkCallbackArray(const PeInfo& pe, uint64_t arrayVA,
                                  uint64_t imageBase, int maxCount) {
    ArrayWalkResult R;
    int psize = pe.isPE32Plus ? 8 : 4;
    uint64_t stored = arrayVA;
    uint32_t arrayRva;

    // VA mi RVA mi? (S03)
    bool asRva = false;
    if (imageBase && stored >= imageBase && stored - imageBase < pe.sizeOfImage)
        arrayRva = (uint32_t)(stored - imageBase);
    else if (stored < pe.sizeOfImage && stored != 0) { arrayRva = (uint32_t)stored; asRva = true; }
    else {
        char vb[32]; snprintf(vb, 32, "%llX", (unsigned long long)stored);
        R.problem = std::string("dizi adresi goruntu disinda (VA=0x") + vb + ")"; return R;
    }

    size_t off = pe.rvaToOffset(arrayRva);
    if (off == (size_t)-1) { R.problem = "dizi RVA dosyaya harcanamadi"; return R; }

    const auto& buf = pe.buffer();
    for (int i = 0; i < maxCount; i++) {
        size_t slotOff = off + (size_t)i * psize;
        if (slotOff + psize > buf.size()) { R.problem = "dizi dosya sonunu asti"; break; }
        uint64_t v = 0;
        memcpy(&v, buf.data() + slotOff, psize);
        if (v == 0) { R.ok = true; break; }   // NULL sonlandirici
        CallbackEntry e;
        e.storedValue = v;
        bool entryAsRva = false;
        uint32_t rva = vaToRva(pe, v, imageBase);
        if (rva == 0xFFFFFFFFu) {
            if (v < pe.sizeOfImage) { rva = (uint32_t)v; entryAsRva = true; }
            else { e.note = "hedef goruntu disinda"; rva = 0xFFFFFFFFu; }
        }
        e.rva = rva;
        e.storedAsRva = entryAsRva;
        e.resolvedVA = (rva != 0xFFFFFFFFu) ? imageBase + rva : v;
        if (rva != 0xFFFFFFFFu) {
            SecLoc L = locateRva(pe, rva);
            e.section = L.name;
            e.inExecSection = L.exec;
            e.inTlsSection = containsS(toLowerS(L.name), "tls");
            size_t toff = pe.rvaToOffset(rva);
            uint8_t pb[8] = {0};
            if (toff != (size_t)-1 && pe.readAt(toff, 8, pb)) {
                e.prologBytes = hexBytes(pb, 8);
                PrologKind pk = classifyProlog(pb, 8, pe.isPE32Plus);
                e.prologLikeCode = (pk == PK_CODE || pk == PK_THUNK || pk == PK_RET_ONLY);
            }
        }
        R.entries.push_back(e);
        R.count++;
    }
    if (!R.ok && R.count >= maxCount) R.problem = "NULL sonlandirici yok (limit doldu)";
    return R;
}

// ============================================================================
//  S GRUBU-CORE: S01,S02,S03,S06,S07,S13,S15,S16,S17
// ============================================================================
void tlsStaticCore(const PeInfo& pe, TlsAnalysis& t) {
    const uint64_t base = pe.imageBase;
    char b[256];

    // ---- S01: standart dizin ----
    bool hasDir = (pe.dirRVA[9] != 0);
    bool sizeZero = hasDir && (pe.dirSize[9] == 0);
    if (hasDir) {
        t.directoryPresent = true;
        t.directoryRva = pe.dirRVA[9];
        t.directorySize = pe.dirSize[9];
        TlsStruct s;
        if (readTlsStruct(pe, t.directoryRva, s)) {
            t.startRawDataAddr = s.startRaw; t.endRawDataAddr = s.endRaw;
            t.indexAddress = s.indexAddr; t.callbackArrayStored = s.callbacks;
            t.tlsCharacteristics = s.chars;
            t.structInHeaderSlack = s.inHeaderSlack;
            if (s.inHeaderSlack) {
                snprintf(b, sizeof(b), "TLS yapisi RVA 0x%X hicbir bolume dusmuyor (header boslugu).", t.directoryRva);
                pushFinding(t, "S16", true, 70, b);
            }
        }
        if (sizeZero) {
            t.directorySizeZero = true;
            snprintf(b, sizeof(b), "TLS dizin RVA 0x%X dolu ama Size=0 (kesik dizin; packer tarafindan kirpilmis olabilir). Yapi RVA'dan okundu.", t.directoryRva);
            pushFinding(t, "S02", true, 85, b);
        } else {
            snprintf(b, sizeof(b), "Standart TLS dizini: RVA 0x%X boyut 0x%X, AddressOfCallBacks=0x%llX.",
                     t.directoryRva, t.directorySize, (unsigned long long)t.callbackArrayStored);
            pushFinding(t, "S01", true, 100, b);
        }

        // ---- S03: RVA/VA fallback ----
        uint64_t cb = t.callbackArrayStored;
        if (cb != 0) {
            if (vaToRva(pe, cb, base) == 0xFFFFFFFFu && cb < pe.sizeOfImage) {
                t.resolvedAsRvaFallback = true;
                ArrayWalkResult w = walkCallbackArray(pe, cb, 0 /*RVA modu*/, 64);
                if (w.ok) {
                    t.callbackArrayResolved = true; t.callbackArrayVA = base + cb;
                    t.callbacks = w.entries; t.callbackCount = w.count;
                    for (auto& c : t.callbacks) c.storedAsRva = true;
                    snprintf(b, sizeof(b), "AddressOfCallBacks=0x%llX goruntu-disi VA; RVA olarak yorumlandi -> %d callback.",
                             (unsigned long long)cb, w.count);
                    pushFinding(t, "S03", true, 75, b);
                }
            } else if (vaToRva(pe, cb, base) != 0xFFFFFFFFu) {
                ArrayWalkResult w = walkCallbackArray(pe, cb, base, 64);
                if (w.ok) {
                    t.callbackArrayResolved = true; t.callbackArrayVA = cb;
                    t.callbacks = w.entries; t.callbackCount = w.count;
                }
            } else {
                t.arrayVaOutsideImage = true;
            }
        }

        // ---- S06: reloc geri izleme ----
        bool relocValid = false;
        auto fixups = collectRelocFixupRvas(pe, relocValid);
        if (relocValid && t.callbackArrayResolved) {
            int fixed = 0;
            for (auto& c : t.callbacks) {
                uint32_t slotRva = vaToRva(pe, t.callbackArrayVA, base);
                (void)slotRva;
            }
            // slot RVAlarini dogrudan denetle
            if (t.callbackArrayResolved) {
                uint32_t arrRva = vaToRva(pe, t.callbackArrayVA, base);
                if (arrRva != 0xFFFFFFFFu) {
                    int ps = pe.isPE32Plus ? 8 : 4;
                    for (int i = 0; i < t.callbackCount; i++) {
                        uint32_t slot = arrRva + (uint32_t)(i * ps);
                        if (fixups.count(slot)) { t.callbacks[i].hasRelocFixup = true; fixed++; }
                    }
                }
            }
            if (fixed > 0) {
                snprintf(b, sizeof(b), "Relocation tablosu callback dizi slotlarindan %d tanesini duzeltiyor (HIGHLOW/DIR64) - ASLR uyumlu dizi.", fixed);
                pushFinding(t, "S06", true, 90, b);
            }
        }
    }

    // ---- S07: rawdata araligi ----
    if (t.directoryPresent && t.startRawDataAddr && t.endRawDataAddr) {
        uint32_t r1 = vaToRva(pe, t.startRawDataAddr, base);
        uint32_t r2 = vaToRva(pe, t.endRawDataAddr, base);
        if (r1 == 0xFFFFFFFFu && t.startRawDataAddr < pe.sizeOfImage) r1 = (uint32_t)t.startRawDataAddr;
        if (r2 == 0xFFFFFFFFu && t.endRawDataAddr < pe.sizeOfImage) r2 = (uint32_t)t.endRawDataAddr;
        if (r1 != 0xFFFFFFFFu && r2 != 0xFFFFFFFFu && r2 > r1) {
            SecLoc L1 = locateRva(pe, r1), L2 = locateRva(pe, r2);
            if (L1.name == L2.name && L1.name != "(bolum disi)") {
                snprintf(b, sizeof(b), "TLS ham veri araligi RVA 0x%X-0x%X (bolum %s) - yapi ile bolum uyumlu.",
                         r1, r2, L1.name.c_str());
                pushFinding(t, "S07", true, 60, b);
            }
        }
    }

    // ---- S13: ust uste binme ----
    if (t.directoryPresent) {
        uint32_t structLen = pe.isPE32Plus ? 40 : 24;
        static const int otherDirs[] = {0,1,2,3,4,5,6,7,8,10,11,12,13,14,15};
        for (int di : otherDirs) {
            uint32_t orva = pe.dirRVA[di];
            if (!orva) continue;
            if (orva < t.directoryRva + structLen && orva + pe.dirSize[di] > t.directoryRva) {
                snprintf(b, sizeof(b), "TLS yapis (0x%X..0x%X) %u numarali dizinle (RVA 0x%X) ust uste biniyor.",
                         t.directoryRva, t.directoryRva + structLen, di, orva);
                pushFinding(t, "S13", true, 80, b);
                break;
            }
        }
    }

    // ---- S15: sayi esigi ----
    if (t.callbackCount > 32) {
        snprintf(b, sizeof(b), "%d callback: olağani disi yuksek (packer zinciri / cok katmanli obfuskasyon).", t.callbackCount);
        pushFinding(t, "S15", true, 65, b);
    }

    // ---- S17: cift TLS yapi tarama ----
    if (t.directoryPresent) {
        // .rdata/.data/.tls icinde ikinci "TLS benzeri" yapi ara
        int ps = pe.isPE32Plus ? 8 : 4;
        for (const auto& sec : pe.sections) {
            std::string ln = toLowerS(sec.name);
            if (ln.find(".rdata") == std::string::npos && ln.find(".data") == std::string::npos &&
                ln.find(".tls") == std::string::npos) continue;
            if (!sec.rawSize) continue;
            for (uint32_t a = 0; a + (uint32_t)(ps * 3 + 4) <= sec.rawSize; a += ps) {
                uint32_t candRva = sec.rva + a;
                if (candRva == t.directoryRva) continue;
                size_t off = sec.rawOffset + a;
                uint64_t f[4];
                bool ok = true;
                for (int k = 0; k < 4 && ok; k++) {
                    if (!pe.readAt(off + (size_t)k * ps, ps, &f[k])) { ok = false; }
                }
                if (!ok) continue;
                // yapi benzeri: startRaw <= endRaw (goruntu icinde), index goruntu icinde, callbacks dizi çözülür
                uint32_t rr1 = vaToRva(pe, f[0], base), rr2 = vaToRva(pe, f[1], base), ri = vaToRva(pe, f[2], base);
                if (rr1 == 0xFFFFFFFFu || rr2 == 0xFFFFFFFFu || ri == 0xFFFFFFFFu) continue;
                if (f[0] > f[1]) continue;
                if (f[3] == 0 || f[3] == t.callbackArrayStored) continue;
                ArrayWalkResult w = walkCallbackArray(pe, f[3], base, 8);
                if (w.ok && w.count > 0) {
                    t.doubleDirectory = true;
                    t.secondDirectoryRva = candRva;
                    snprintf(b, sizeof(b), "Ikinci TLS benzeri yapi RVA 0x%X (%s) bulundu: %d callback (gercek dizin RVA 0x%X).%s",
                             candRva, sec.name.c_str(), w.count, t.directoryRva,
                             t.callbackCount == 0 ? " [KURTARMA: birincil dizi bos, ikinci dizideki callback'ler alindi]" : "");
                    pushFinding(t, "S17", true, t.callbackCount == 0 ? 75 : 60, b);
                    if (t.callbackCount == 0) {
                        t.callbackArrayVA = base + f[3] - (t.callbackArrayVA ? 0 : 0); // VA korunur
                        t.callbacks = w.entries;
                        t.callbackCount = w.count;
                        t.recoveredCallbackCount = w.count;
                        for (auto& e : t.callbacks) e.note = "S17 ikinci-dizin kurtarmasi";
                    }
                    break;
                }
            }
            if (t.doubleDirectory) break;
        }
    }
}

// ============================================================================
//  S GRUBU-SECTIONS: S04,S05,S08,S18,E02
// ============================================================================
static bool tryAdoptArray(const PeInfo& pe, TlsAnalysis& t, uint64_t arrayVA,
                          uint64_t base, const char* srcAlgo, double conf, const char* why) {
    ArrayWalkResult w = walkCallbackArray(pe, arrayVA, base, 64);
    if (!w.ok || w.count == 0) return false;
    if (!t.callbackArrayResolved || w.count > t.callbackCount) {
        t.callbackArrayResolved = true;
        t.callbackArrayVA = arrayVA;
        t.callbacks = w.entries;
        t.callbackCount = w.count;
        if (w.count > 0) t.hiddenTls = !t.directoryPresent;
        char b[256];
        snprintf(b, sizeof(b), "%s (%s): %d callback bulundu.", why, srcAlgo, w.count);
        pushFinding(t, srcAlgo, true, conf, b);
        return true;
    }
    return false;
}

void tlsSectionScan(const PeInfo& pe, TlsAnalysis& t) {
    const uint64_t base = pe.imageBase;
    int ps = pe.isPE32Plus ? 8 : 4;
    char b[256];

    // ---- S08: dizinsiz .tls bolumu ----
    bool hasTlsSection = false;
    for (const auto& s : pe.sections) {
        std::string ln = toLowerS(s.name);
        if (ln == ".tls" || ln == "tls") { hasTlsSection = true; break; }
    }
    if (hasTlsSection && !t.directoryPresent) {
        t.hiddenTls = true;
        snprintf(b, sizeof(b), ".tls bolumu VAR ama TLS dizini (DataDirectory[9]) BOS: gizli TLS (dizin temizlenmis).");
        pushFinding(t, "S08", true, 80, b);
    }

    // ---- S04: adli bolumlerde dizi tarama ----
    if (!t.callbackArrayResolved) {
        for (const auto& s : pe.sections) {
            std::string ln = toLowerS(s.name);
            if (ln.find(".tls") == std::string::npos && ln.find(".rdata") == std::string::npos &&
                ln.find(".data") == std::string::npos && ln.find(".idata") == std::string::npos &&
                ln.find(".vmp") == std::string::npos && ln.find(".enigma") == std::string::npos) continue;
            if (!s.rawSize) continue;
            for (uint32_t a = 0; a + (uint32_t)ps <= s.rawSize && a < 0x200000; a += ps) {
                size_t off = s.rawOffset + a;
                uint64_t v = 0;
                if (!pe.readAt(off, ps, &v) || v == 0) continue;
                uint32_t r = vaToRva(pe, v, base);
                if (r == 0xFFFFFFFFu || r >= pe.sizeOfImage) continue;
                SecLoc L = locateRva(pe, r);
                if (!L.exec) continue;
                // dizi: bu isaretci + sonunda NULL (32 slot icinde)
                int cnt = 0; bool endedNull = false;
                for (int i = 0; i < 32; i++) {
                    uint64_t v2 = 0;
                    if (!pe.readAt(off + (size_t)i * ps, ps, &v2)) break;
                    if (v2 == 0) { endedNull = true; break; }
                    cnt++;
                }
                if (endedNull && cnt >= 1) {
                    snprintf(b, sizeof(b), "%s bolumunde (RVA 0x%X) goruntu-ici calistirilabilir dizilere bakan dizi bulundu.", s.name.c_str(), s.rva + a);
                    pushFinding(t, "S04", true, 55, b);
                    tryAdoptArray(pe, t, base + s.rva + a, base, "S04", 55, "Adli bolum taramasi ile callback dizisi toparlandi");
                    break;
                }
            }
            if (t.callbackArrayResolved) break;
        }
    }

    // ---- S05: tum goruntu ham dizi tarama ----
    if (!t.callbackArrayResolved) {
        for (const auto& s : pe.sections) {
            if (!s.rawSize || s.rawSize > (16u << 20)) continue;
            for (uint32_t a = 0; a + (uint32_t)ps <= s.rawSize; a += ps) {
                size_t off = s.rawOffset + a;
                uint64_t v = 0;
                if (!pe.readAt(off, ps, &v) || v == 0) continue;
                uint32_t r = vaToRva(pe, v, base);
                if (r == 0xFFFFFFFFu || r >= pe.sizeOfImage) continue;
                SecLoc L = locateRva(pe, r);
                if (!L.exec) continue;
                int cnt = 0; bool endedNull = false;
                for (int i = 0; i < 32; i++) {
                    uint64_t v2 = 0;
                    if (!pe.readAt(off + (size_t)i * ps, ps, &v2)) break;
                    if (v2 == 0) { endedNull = true; break; }
                    cnt++;
                }
                if (endedNull && cnt >= 1) {
                    tryAdoptArray(pe, t, base + s.rva + a, base, "S05", 45, "Tum-goruntu ham taramada callback dizisi bulundu");
                    break;
                }
            }
            if (t.callbackArrayResolved) break;
        }
    }

    // ---- S06 (dizinsiz durum): reloc girdileri callback dizisine dusuyor mu ----
    if (!t.directoryPresent && t.callbackArrayResolved && t.callbackCount > 0) {
        bool relocValid = false;
        auto fixups = collectRelocFixupRvas(pe, relocValid);
        if (relocValid) {
            int fixed = 0;
            uint32_t arrRva = vaToRva(pe, t.callbackArrayVA, base);
            if (arrRva != 0xFFFFFFFFu) {
                int ps2 = pe.isPE32Plus ? 8 : 4;
                for (int i = 0; i < t.callbackCount; i++)
                    if (fixups.count(arrRva + (uint32_t)(i * ps2))) {
                        t.callbacks[i].hasRelocFixup = true;
                        fixed++;
                    }
            }
            if (fixed > 0) {
                char bb[256];
                snprintf(bb, sizeof(bb), "Reloc girdilerinden %d tanesi bulunan dizinin slotlarina dusuyor: gizli TLS kuvvetle muhtemel.", fixed);
                pushFinding(t, "S06", true, 85, bb);
            }
        }
    }

    // ---- S18 / E02: callback hedef bolumleri ----
    int nonExec = 0, noRaw = 0;
    for (const auto& c : t.callbacks) {
        if (c.rva == 0xFFFFFFFFu) continue;
        SecLoc L = locateRva(pe, c.rva);
        if (!L.exec) nonExec++;
        if (!L.hasRaw) noRaw++;
    }
    if (nonExec > 0) {
        snprintf(b, sizeof(b), "%d callback yurutulemez (EXEC bayaksiz) bolumde: packer load aninda koruma degistirebilir.", nonExec);
        pushFinding(t, "S18", true, 70, b);
    }
    if (noRaw > 0) {
        t.dynamicCallbacks = true;
        snprintf(b, sizeof(b), "%d callback ham verisi olmayan bolumde (BSS benzeri): calisma aninda uretilecek/decrypt edilecek (dinamik TLS).", noRaw);
        pushFinding(t, "E02", true, 75, b);
    }
}

// ============================================================================
//  S GRUBU-CODE: S09, S10, E07
// ============================================================================
static bool findBytePattern(const PeInfo& pe, size_t startOff, size_t len,
                            const std::vector<uint8_t>& pat, size_t& foundOff) {
    const auto& buf = pe.buffer();
    if (pat.empty() || len < pat.size()) return false;
    size_t end = std::min(startOff + len, buf.size());
    for (size_t i = startOff; i + pat.size() <= end; i++) {
        size_t j = 0;
        while (j < pat.size() && buf[i + j] == pat[j]) j++;
        if (j == pat.size()) { foundOff = i; return true; }
    }
    return false;
}

void tlsCodeScan(const PeInfo& pe, TlsAnalysis& t) {
    char b[256];
    bool x64 = pe.isPE32Plus;
    std::vector<uint8_t> pat;
    size_t epOff = pe.rvaToOffset(pe.entryPointRva);

    // ---- S09: EP TLS erisimi ----
    if (epOff != (size_t)-1) {
        // x64: 65 48 8B 04 25 58 00 00 00  (mov rax, gs:[0x58])
        if (x64) { pat = {0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0x00, 0x00, 0x00}; }
        else     { pat = {0x64, 0xA1, 0x2C, 0x00, 0x00, 0x00}; }             // mov eax, fs:[0x2C]
        size_t fo;
        if (findBytePattern(pe, epOff, 512, pat, fo)) {
            snprintf(b, sizeof(b), "Giris noktasinda TLS dizisi erisimi (%s): %s",
                     x64 ? "gs:[0x58] ThreadLocalStoragePointer" : "fs:[0x2C] ThreadLocalStoragePointer",
                     hexBytes(pe.data() + fo, pat.size()).c_str());
            pushFinding(t, "S09", true, 70, b);
            if (!t.directoryPresent) { t.hiddenTls = true; }
        }
    }

    // ---- S10: tum kod bolumunde TEB TLS slot + Tls* importlari ----
    int hits = 0;
    if (x64) pat = {0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0x00, 0x00, 0x00};
    else     pat = {0x64, 0xA1, 0x2C, 0x00, 0x00, 0x00};
    for (const auto& s : pe.sections) {
        if (!(s.characteristics & SEC_MEM_EXEC) || !s.rawSize) continue;
        size_t off = s.rawOffset;
        size_t scan = std::min<size_t>(s.rawSize, 8u << 20);
        size_t pos = off, fo;
        while (pos < off + scan) {
            if (!findBytePattern(pe, pos, off + scan - pos, pat, fo)) break;
            hits++; pos = fo + pat.size();
            if (hits >= 8) break;
        }
    }
    // Tls* API kullanimi (KERNEL32.TlsGetValue/TlsAlloc/TlsSetValue)
    bool tlsApi = false;
    for (const auto& imp : pe.imports) {
        if (toLowerS(imp.dll).find("kernel32") == std::string::npos) continue;
        for (const auto& f : imp.functions)
            if (f.rfind("TlsGetValue", 0) == 0 || f.rfind("TlsAlloc", 0) == 0 ||
                f.rfind("TlsSetValue", 0) == 0) { tlsApi = true; break; }
    }
    if (hits >= 3 || tlsApi) {
        snprintf(b, sizeof(b), "Kod bolumunde %d TLS slot erisimi%s: runtime TLS kullanimi aktif (dizin silinmis olsa da TLS var).",
                 hits, tlsApi ? " + TlsAlloc/GetValue/SetValue importu" : "");
        pushFinding(t, "S10", true, (hits >= 3 ? 65 : 45), b);
        if (!t.directoryPresent) t.hiddenTls = true;
    }

    // ---- E07: EP'den TLS bolgesine atlama ----
    if (epOff != (size_t)-1 && t.directoryPresent) {
        const auto& buf = pe.buffer();
        if (epOff + 5 <= buf.size() && buf[epOff] == 0xE9) {
            int32_t rel = 0;
            memcpy(&rel, buf.data() + epOff + 1, 4);
            uint32_t target = pe.entryPointRva + 5 + (uint32_t)rel;
            uint32_t tlsLo = t.directoryRva > 0x400 ? t.directoryRva - 0x400 : 0;
            uint32_t tlsHi = t.directoryRva + 0x400;
            if (target >= tlsLo && target <= tlsHi) {
                snprintf(b, sizeof(b), "EP ilk komutu jmp 0x%X: TLS bolgesine atlama (EP-oncesi callback taklidi / ozel akis).", target);
                pushFinding(t, "E07", true, 75, b);
            }
        }
    }
}

// ============================================================================
//  S GRUBU-ANTI: S11,S12,S14,E01,E03,E04,E05,E06,E08
// ============================================================================
void tlsAntiAnalysis(const PeInfo& pe, TlsAnalysis& t) {
    const uint64_t base = pe.imageBase;
    char b[256];

    // ---- S14 / E05: goruntu-disi alanlar ----
    if (t.callbackArrayStored != 0 && t.arrayVaOutsideImage && !t.resolvedAsRvaFallback && !t.callbackArrayResolved) {
        snprintf(b, sizeof(b), "AddressOfCallBacks=0x%llX goruntu haritasi disinda: RVA/VA karisikligi, ozel loader bagimliligi ya da tuzak.",
                 (unsigned long long)t.callbackArrayStored);
        pushFinding(t, "S14", true, 80, b);
    }
    if (t.directoryPresent) {
        int outFields = 0;
        uint64_t fields[4] = {t.startRawDataAddr, t.endRawDataAddr, t.indexAddress, t.callbackArrayStored};
        for (int i = 0; i < 4; i++) {
            if (fields[i] == 0) continue;
            if (vaToRva(pe, fields[i], base) == 0xFFFFFFFFu && fields[i] >= pe.sizeOfImage) outFields++;
        }
        if (outFields >= 2) {
            snprintf(b, sizeof(b), "TLS yapisinin %d alanı goruntu disinda (obfuskator alani kirpmis olabilir).", outFields);
            pushFinding(t, "E05", true, 60, b);
        }
    }

    // ---- S11: prolog dogrulama ----
    int retOnly = 0, thunk = 0, real = 0, data = 0, unknown = 0;
    for (const auto& c : t.callbacks) {
        if (c.prologBytes.empty()) { unknown++; continue; }
        PrologKind pk = PK_UNKNOWN;
        uint8_t pb[8]; size_t got = 0;
        {
            const char* hx = "0123456789ABCDEF";
            int pi = 0;
            for (size_t i = 0; i + 2 < c.prologBytes.size() && pi < 8; i += 3, pi++) {
                auto hval = [&](char ch) { const char* q = strchr(hx, toupper((unsigned char)ch)); return q ? (int)(q - hx) : -1; };
                int hi = hval(c.prologBytes[i]), lo = hval(c.prologBytes[i + 1]);
                if (hi < 0 || lo < 0) break;
                pb[pi] = (uint8_t)((hi << 4) | lo); got++;
            }
        }
        if (got > 0) pk = classifyProlog(pb, got, pe.isPE32Plus);
        if (pk == PK_CODE) real++;
        else if (pk == PK_THUNK) thunk++;
        else if (pk == PK_RET_ONLY) retOnly++;
        else if (pk == PK_DATA) data++;
        else unknown++;
    }
    (void)unknown;
    if ((int)t.callbacks.size() > 0 && retOnly == (int)t.callbacks.size() && retOnly > 0) {
        snprintf(b, sizeof(b), "TUM %d callback 'ret' govdesi: bos (oyalama) TLS.", retOnly);
        pushFinding(t, "S12", true, 85, b);
        t.decoySuspected = true;
    } else if (data > 0) {
        snprintf(b, sizeof(b), "%d callback govdesi veri-benzeri baytlar (PK_DATA): tuzak/yanlis isaretci olabilir.", data);
        pushFinding(t, "S11", true, 60, b);
    }

    // ---- E01: bos dizi decoy ----
    if (t.directoryPresent && t.callbackArrayResolved && t.callbackCount == 0) {
        bool arrayAllZero = true;
        // dizinin oldugu yerde ilk 8 slot sifir mi
        uint32_t arrRva = vaToRva(pe, t.callbackArrayVA, base);
        if (arrRva != 0xFFFFFFFFu) {
            size_t off = pe.rvaToOffset(arrRva);
            int ps = pe.isPE32Plus ? 8 : 4;
            uint8_t zeros[8 * 8] = {0};
            if (off != (size_t)-1) {
                uint8_t tmp[8 * 8];
                if (pe.readAt(off, (size_t)ps * 8, tmp)) {
                    if (memcmp(tmp, zeros, (size_t)ps * 8) != 0) arrayAllZero = false;
                }
            }
        }
        snprintf(b, sizeof(b), "TLS dizini var ama callback dizisi bos (%s): yasal derleyicilerde normal (sadece TLS data), packer'da tuzak olabilir.",
                 arrayAllZero ? "dizi tamamen sifir" : "dizi NULL sonlu");
        pushFinding(t, "E01", true, arrayAllZero ? 40 : 30, b);
        if (arrayAllZero) t.decoySuspected = false; // yasal MSVC /MT boyle yapar: decoy DEGIL
    }

    // ---- E03: entropi ----
    int packedCb = 0;
    for (const auto& c : t.callbacks) {
        if (c.rva == 0xFFFFFFFFu) continue;
        SecLoc L = locateRva(pe, c.rva);
        if (L.entropy > 7.0) packedCb++;
    }
    if (packedCb > 0) {
        t.packedCallbackRegion = true;
        snprintf(b, sizeof(b), "%d callback yuksek entropili (ent>7.0) bolumde: sarmalanmis/sifreli callback.", packedCb);
        pushFinding(t, "E03", true, 70, b);
    }

    // ---- E04: dizinsiz gizli TLS ozeti ----
    if (!t.directoryPresent && t.hiddenTls) {
        snprintf(b, sizeof(b), "TLS dizini DataDirectory[9] BOS ama kanitlar var (bolum/kod/dizi): dizin temizlenmis (anti-analysis), callback'ler ozel yoldan cagrilacak.");
        pushFinding(t, "E04", true, 80, b);
    }

    // ---- E06: NULL sonrasi tuzak veri + KURTARMA ----
    if (t.callbackArrayResolved) {
        uint32_t arrRva = vaToRva(pe, t.callbackArrayVA, base);
        if (arrRva != 0xFFFFFFFFu) {
            size_t off = pe.rvaToOffset(arrRva);
            int ps = pe.isPE32Plus ? 8 : 4;
            if (t.callbackCount == 0) {
                // slot[0] NULL ama arkasinda gecerli isaretci var mi? (mingw &__xl_a+1 tuzaği / toolchain siralama hatasi)
                int recovered = 0;
                bool validTarget = false;
                for (int i = 1; i <= 32; i++) {
                    uint64_t v = 0;
                    if (!pe.readAt(off + (size_t)i * ps, ps, &v)) break;
                    if (v == 0) break; // gercek NULL sonlandirici
                    uint32_t r = vaToRva(pe, v, base);
                    if (r != 0xFFFFFFFFu) {
                        SecLoc L = locateRva(pe, r);
                        if (L.exec) validTarget = true;
                        recovered++;
                    }
                }
                if (recovered > 0 && validTarget) {
                    snprintf(b, sizeof(b), "Dizi slot[0] NULL ama arkasinda %d gecerli calistirilabilir isaretci: "
                             "toolchain siralama hatasi (zig/lld .CRT$XL*) veya kasitli gizleme. "
                             "GERCEK LOADER GORUNUMU: 0 callback (null'da durur); STATIK ANALIZ KURTARMA: %d callback.",
                             recovered, recovered);
                    pushFinding(t, "E06", true, 90, b);
                    // kurtarilan girdileri listeye ekle (loader gorunumu ayri raporlanir)
                    for (int i = 1; i <= recovered; i++) {
                        uint64_t v = 0;
                        if (!pe.readAt(off + (size_t)i * ps, ps, &v) || v == 0) break;
                        CallbackEntry e;
                        e.storedValue = v;
                        uint32_t r = vaToRva(pe, v, base);
                        if (r == 0xFFFFFFFFu && v < pe.sizeOfImage) { r = (uint32_t)v; e.storedAsRva = true; }
                        e.rva = r;
                        e.resolvedVA = (r != 0xFFFFFFFFu) ? base + r : v;
                        if (r != 0xFFFFFFFFu) {
                            SecLoc L = locateRva(pe, r);
                            e.section = L.name;
                            e.inExecSection = L.exec;
                            e.inTlsSection = containsS(toLowerS(L.name), "tls");
                            size_t toff = pe.rvaToOffset(r);
                            uint8_t pb[8] = {0};
                            if (toff != (size_t)-1 && pe.readAt(toff, 8, pb)) {
                                e.prologBytes = hexBytes(pb, 8);
                                e.prologLikeCode = (classifyProlog(pb, 8, pe.isPE32Plus) != PK_DATA);
                            }
                        }
                        e.note = "NULL-sonrasi kurtarilan (loader calistirmaz)";
                        t.callbacks.push_back(e);
                    }
                    t.recoveredCallbackCount = recovered;
                    t.suspiciousCallbackCount += recovered;
                }
            } else {
                int junk = 0;
                size_t joff = off + (size_t)t.callbackCount * ps;
                for (int i = 1; i <= 8; i++) {
                    uint64_t v = 0;
                    if (!pe.readAt(joff + (size_t)i * ps, ps, &v)) break;
                    if (v != 0) junk++;
                }
                if (junk > 0) {
                    snprintf(b, sizeof(b), "NULL sonlandiricidan sonra %d slot dolu: tuzak/anti-disasm veri (loader null'da durur, gerisi oyalar).", junk);
                    pushFinding(t, "E06", true, 55, b);
                }
            }
        }
    }

    // ---- E08: yapi tutarligi ----
    if (t.directoryPresent && t.startRawDataAddr && t.endRawDataAddr) {
        bool dirty = false;
        std::string why;
        if (t.startRawDataAddr > t.endRawDataAddr) { dirty = true; why = "StartRawData > EndRawData"; }
        if (t.indexAddress && vaToRva(pe, t.indexAddress, base) == 0xFFFFFFFFu && t.indexAddress >= pe.sizeOfImage)
            { dirty = true; why = "AddressOfIndex goruntu disinda"; }
        uint32_t chMask = 0x000F0003;
        if (t.tlsCharacteristics & ~chMask) { /* bilgi: bilinmeyen bayrak; dirty yapmayalim (toolchain farklari) */ }
        if (dirty) {
            snprintf(b, sizeof(b), "TLS yapisi kirli: %s (obfuskator elle yazmis olabilir).", why.c_str());
            pushFinding(t, "E08", true, 65, b);
        }
    }
}

} // namespace tls
