// ============================================================================
//  MVPALGORITHM - TlsAlgoCompiler.cpp
//  Derleyici-ozel TLS yerlesim algoritmalari: C01..C12
//  Her derleyici/linker'in TLS callback dizisini NASIL kurdugunun bilgisi
// ============================================================================
#include "TlsInternal.h"
#include <cstdio>
#include <cstring>
#include <algorithm>

namespace tls {

using pedetect::PeInfo;

// --- kucuk yardimcilar ---
static bool hasImportDll(const PeInfo& pe, const char* dllLower) {
    for (const auto& i : pe.imports)
        if (containsS(toLowerS(i.dll), dllLower)) return true;
    return false;
}
static bool hasImportFn(const PeInfo& pe, const char* fnPrefix) {
    for (const auto& i : pe.imports)
        for (const auto& f : i.functions)
            if (f.rfind(fnPrefix, 0) == 0) return true;
    return false;
}
static std::string sectionNamesLower(const PeInfo& pe) {
    std::string s;
    for (const auto& sec : pe.sections) s += toLowerS(sec.name) + ";";
    return s;
}
static std::string stringBlob(const PeInfo& pe) {
    std::string s;
    for (const auto& ss : quickStrings(pe, 6, 2048)) { s += ss.s; s += '\n'; }
    return toLowerS(s);
}

// callback hedeflerini X derleyici yerlesim kriterlerine gore puanla
static double scoreCallbacksIn(const TlsAnalysis& t, const char* secSub) {
    if (t.callbacks.empty()) return 0;
    int in = 0;
    for (const auto& c : t.callbacks)
        if (containsS(toLowerS(c.section), secSub)) in++;
    return (double)in / t.callbacks.size();
}

void tlsCompilerLayouts(const PeInfo& pe, TlsAnalysis& t) {
    char b[384];
    const std::string secs = sectionNamesLower(pe);
    const std::string strs = stringBlob(pe);
    const std::string family = compilerFamilyFromPe(pe);
    bool dir = t.directoryPresent;

    // ---------------- C01: MSVC __xl_a..__xl_z ----------------
    // MSVC: dizin .rdata'da; dizi .rdata'da; callbacks VA; VS2015+ UCRT dizisi
    if (!dir && family == "Go" && !hasImportDll(pe, "msvcrt") && !hasImportDll(pe, "ucrtbase")) {
        // (negatif baslangic; asagida dolduruluyor)
    }
    {
        bool msvcSignals = false;
        if (pe.hasRich) msvcSignals = true;
        if (hasImportDll(pe, "vcruntime140") || hasImportDll(pe, "msvcp140") ||
            hasImportDll(pe, "msvcr120") || hasImportDll(pe, "msvcr110") ||
            hasImportDll(pe, "msvcr100") || hasImportDll(pe, "msvcr90")) msvcSignals = true;
        if (strs.find("microsoft (r) incremental linker") != std::string::npos ||
            strs.find("microsoft (r) c/c++ optimizing compiler") != std::string::npos) msvcSignals = true;
        if (msvcSignals) {
            if (dir) {
                std::string arrSec = "(cozulmedi)";
                {
                    uint32_t arrRva = vaToRva(pe, t.callbackArrayVA, pe.imageBase);
                    if (arrRva != 0xFFFFFFFFu) arrSec = locateRva(pe, arrRva).name;
                }
                snprintf(b, sizeof(b),
                    "MSVC yerlesimi: TLS dizin .rdata'da; callback dizisi __xl_a..__xl_z biciminde (VS2015+ UCRT: __scrt_.. zinciri). "
                    "%d callback (loader gorunumu), dizi %s icinde. VS2013-: dizi .rdata sonu; VS2019/2022: /GS + cookie init ilk sira.",
                    t.callbackCount, arrSec.c_str());
                pushFinding(t, "C01", true, 90, b);
            } else if (t.hiddenTls) {
                snprintf(b, sizeof(b), "MSVC imzali dosyada dizin silinmis ama TLS kanitlari var (gizli MSVC TLS).");
                pushFinding(t, "C01", true, 60, b);
            } else {
                snprintf(b, sizeof(b), "MSVC dosyada TLS dizini yok (normal: statik gosterge veya __declspec(thread) yok).");
                pushFinding(t, "C01", false, 0, b);
            }
        }
        // C02: __tls_index + TEB matematigi
        if (dir && (msvcSignals || pe.hasRich)) {
            uint32_t idxRva = vaToRva(pe, t.indexAddress, pe.imageBase);
            if (t.indexAddress && idxRva != 0xFFFFFFFFu) {
                snprintf(b, sizeof(b), "__tls_index adresi goruntu icinde (RVA 0x%X): loader bu DWORD'u TEB->ThreadLocalStoragePointer'dan once kurar; "
                                       "kod 'gs/fs:[0x58/0x2C] + index*8/4' ulasir. Index != 0 ise thread-attach/detach gerekiyor.", idxRva);
                pushFinding(t, "C02", true, 85, b);
            }
        }
    }

    // ---------------- C03: MinGW-w64 GCC ----------------
    {
        bool gccSig = strs.find("gcc: (") != std::string::npos ||
                      hasImportDll(pe, "libgcc") || hasImportDll(pe, "libstdc++") ||
                      hasImportDll(pe, "libwinpthread") || secs.find(".ctors") != std::string::npos ||
                      secs.find(".gcc_except") != std::string::npos;
        if (gccSig) {
            if (dir) {
                snprintf(b, sizeof(b), "MinGW-w64 GCC yerlesimi: TLS dizini + callback dizisi .rdata'da (__mingw_tls_cbname/_pei386_runtime_relocator yolu); "
                                       "GCC 12+ SEH: .text$x uzerinden toplama. mingw'de .tls bolumu GCC 13'te __thread icin acilir.");
                pushFinding(t, "C03", true, 88, b);
            } else {
                snprintf(b, sizeof(b), "GCC imzali dosyada TLS dizini yok (mingw CRT emulated TLS kullanir: TlsAlloc yolu).");
                pushFinding(t, "C03", false, 0, b);
            }
        }
    }

    // ---------------- C04: llvm-mingw / clang ----------------
    {
        bool clangSig = strs.find("clang version") != std::string::npos ||
                        strs.find("llvm-mingw") != std::string::npos ||
                        strs.find("clang-cl") != std::string::npos;
        if (clangSig) {
            snprintf(b, sizeof(b), "LLVM/Clang yerlesimi: %s; llvm-mingw CRT'si callback'leri .rdata'da toplar, clang-cl ise MSVC CRT dizisini kullanir (__xl_ dizisi).",
                     dir ? "TLS dizini VAR" : "TLS dizini YOK");
            pushFinding(t, "C04", dir, dir ? 85 : 0, b);
        }
    }

    // ---------------- C05: Delphi / Rad Studio / C++Builder ----------------
    {
        bool delphiSig = secs.find(".itext") != std::string::npos ||
                         strs.find("embarcadero") != std::string::npos ||
                         strs.find("codegear") != std::string::npos ||
                         strs.find("borland") != std::string::npos ||
                         hasImportDll(pe, "borlndmm") || hasImportDll(pe, "cc32rtl");
        if (delphiSig) {
            double cbTls = scoreCallbacksIn(t, "tls");
            snprintf(b, sizeof(b), "Delphi/Rad Studio yerlesimi: .tls bolumu (SysInit.pas) + dizin; callback dizisi %s icinde; System unit init (IsMultiThread/bellek yoneticisi). "
                                   "Delphi XE+ thread isimlendirme icin callback kaydedebilir.",
                     cbTls > 0 ? ".tls/.rdata" : "(dizi bos: thread degiskeni yok)");
            pushFinding(t, "C05", true, delphiSig ? 90 : 55, b);
            if (family == "Unknown") t.tlsLayoutFamily = "Delphi (olası)";
        }
    }

    // ---------------- C06: Free Pascal ----------------
    {
        bool fpcSig = strs.find("free pascal") != std::string::npos ||
                      strs.find("fpc ") == 0 || hasImportDll(pe, "fpccrt");
        if (fpcSig) {
            snprintf(b, sizeof(b), "FPC yerlesimi: TLS dizini + %s; RTL init callback'i genelde 1 adet (system unit).",
                     t.callbackCount == 1 ? "1 callback" : "callback dizisi");
            pushFinding(t, "C06", dir, dir ? 85 : 0, b);
        }
    }

    // ---------------- C07: VB5/6 ----------------
    {
        bool vbSig = hasImportDll(pe, "msvbvm60") || hasImportDll(pe, "msvbvm50") ||
                     strs.find("vb5!") != std::string::npos;
        if (vbSig) {
            snprintf(b, sizeof(b), "VB5/6 yerlesimi: TLS dizini %s (runtime DLL TLS'i yonetir); negatif tespit analist icin de bilgi.",
                     dir ? "VAR (nadir)" : "YOK (tipik)");
            pushFinding(t, "C07", dir, dir ? 70 : 30, b);
        }
    }

    // ---------------- C08: .NET / C++/CLI ----------------
    {
        bool comDir = pe.dirRVA[14] != 0;
        bool ilOnly = false;
        if (comDir) {
            size_t off = pe.rvaToOffset(pe.dirRVA[14]);
            if (off != (size_t)-1 && pe.readAt(off + 16, 4, &ilOnly)) {}
            // Flags alanı offset 16 (Cb + MajorRuntimeVersion + MinorRuntimeVersion sonra)
        }
        if (comDir) {
            if (!ilOnly && dir) {
                snprintf(b, sizeof(b), "C++/CLI (mixed, ILONLY=0): yerel CRT TLS dizini + callback VAR; CLR + yerel init birlikte calisir. "
                                       "Analiz: TLS callback'ler CLR yuklemeden ONCE cagrilir.");
                pushFinding(t, "C08", true, 90, b);
            } else {
                snprintf(b, sizeof(b), "Saf IL (.NET): TLS dizini %s; yukleme CLR tarafindan (tls dizini yerel loader'a tabi degil).",
                         dir ? "VAR (mixed/marshall araclar)" : "YOK");
                pushFinding(t, "C08", false, 0, b);
            }
        }
    }

    // ---------------- C09: Go ----------------
    {
        bool goSig = family == "Go" || strs.find("go1.") != std::string::npos ||
                     secs.find(".gopclntab") != std::string::npos ||
                     strs.find("go.buildid") != std::string::npos;
        if (goSig) {
            snprintf(b, sizeof(b), "Go (Windows) yerlesimi: runtime goroutine TLS'i icin dizin %s; callback dizisi tipik %s. "
                                   "'go1.x' runtime dizesi kanit.",
                     dir ? "VAR" : "YOK", t.callbackCount == 0 ? "sadece NULL (0 callback)" : "1-2 girdi");
            pushFinding(t, "C09", true, dir ? 85 : 40, b);
        }
    }

    // ---------------- C10: Rust ----------------
    {
        bool rustSig = family == "Rust" || strs.find("rustc") != std::string::npos ||
                       strs.find(".cargo") != std::string::npos;
        if (rustSig) {
            snprintf(b, sizeof(b), "Rust yerlesimi: MSVC arac zinciri -> MSVC dizini duzeni; gnu hedefi -> MinGW duzeni. thread_local! kullanildiysa TLS VAR: %s",
                     dir ? "dizin VAR" : "dizin YOK (std emulated TLS)");
            pushFinding(t, "C10", true, dir ? 80 : 35, b);
        }
    }

    // ---------------- C11: Borland C++Builder ----------------
    {
        bool bcbSig = hasImportDll(pe, "borlndmm") || strs.find("turbo") != std::string::npos ||
                      secs.find(".tls") != std::string::npos && strs.find("borland") != std::string::npos;
        if (bcbSig && dir) {
            snprintf(b, sizeof(b), "Borland C++Builder: Delphi duzeni miras; callback dizisi .tls/.data; borlndmm.dll runtime.");
            pushFinding(t, "C11", true, 75, b);
        }
    }

    // ---------------- C12: MASM/TASM el yazisi ----------------
    {
        // el yazisi: isimli .tls bolumu + dizin .tls uzerinde + kod cok kucuk
        bool asmLike = false;
        for (const auto& sec : pe.sections)
            if (containsS(toLowerS(sec.name), "tls") && !t.directoryPresent) asmLike = true;
        if (t.structInHeaderSlack) asmLike = true;
        if (asmLike && t.callbackCount > 0) {
            snprintf(b, sizeof(b), "MASM/TASM benzeri elle yazilmis duzen: dizi serbest yerlesimde (S05/S06 taramasi ile bulundu).");
            pushFinding(t, "C12", true, 55, b);
        }
    }

    // ---- ozet aile karari ----
    if (t.tlsLayoutFamily.empty()) {
        if (family == "MSVC" || pe.hasRich) t.tlsLayoutFamily = "MSVC duzeni";
        else if (family == "MinGW") t.tlsLayoutFamily = "MinGW-w64 GCC duzeni";
        else if (family == "LLVM") t.tlsLayoutFamily = "LLVM/Clang duzeni";
        else if (family == "Delphi") t.tlsLayoutFamily = "Delphi/Rad Studio duzeni";
        else if (family == "FPC") t.tlsLayoutFamily = "Free Pascal duzeni";
        else if (family == "Go") t.tlsLayoutFamily = "Go duzeni";
        else if (family == "Rust") t.tlsLayoutFamily = "Rust duzeni";
        else if (family == "VB") t.tlsLayoutFamily = "Visual Basic duzeni";
        else if (family == ".NET") t.tlsLayoutFamily = ".NET/CLR duzeni";
        else t.tlsLayoutFamily = "Genel (belirgin imza yok)";
    }
}

} // namespace tls
