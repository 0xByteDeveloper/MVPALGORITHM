// ============================================================================
// PeDetect MVP - tespit motoru:
//   * derleyici/toolchain imzalari (MSVC, MinGW, Clang, Delphi, FPC, VB, .NET,
//     Go, Rust, AutoIt, NSIS, Inno, PyInstaller...)
//   * disassembly yapisini etkileyen build ozellikleri
//   * calling convention analizi (dekorlu isim + govde bayt analizi)
// ============================================================================
#include "Analysis.h"
#include "../core/StringIndex.h"
#include "hash.h"
#include <algorithm>
#include <cctype>
#include <cstdarg>
#include <ctime>
#include <cstdio>
#include <cstring>
#include <set>
#include <sstream>

namespace pedetect {

// oz-imza: PeDetect'in kendi derlemelerine gomulur; arac kendini
// analiz ederken imza kurallari kendi dize sabitleriyle cakismasin diye
// dosyayi dogrudan "PeDetect MVP" olarak tanir.
// volatile: optimizer'in sabit katlayip array'i binary'den silmesini onler
static const volatile char kSelfSig[] = "PED-MVPSELF-9f27c1";

// ------------------------------------------------------- kucuk yardimcilar --
static std::string toLower(std::string s) {
    for (auto& c : s) c = char(tolower((unsigned char)c));
    return s;
}
// imza needle'ini runtime'da birlestirir: kural dizesi binary icinde
// butun olarak bulunmasin (kendi kendine eslesme / self-match onlemi)
static std::string ns(const char* a, const char* b = "", const char* c = "") {
    return std::string(a) + b + c;
}
static bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}
static bool hasImport(const PeInfo& pe, const std::string& dllUpper) {
    for (const auto& imp : pe.imports) {
        if (imp.dll == dllUpper) {
            return true;
        }
        if (imp.dll.find(dllUpper) != std::string::npos && dllUpper.size() > 4) return true;
    }
    return false;
}
static bool hasAnyImport(const PeInfo& pe, std::initializer_list<const char*> names) {
    for (auto n : names) if (hasImport(pe, n)) return true;
    return false;
}
static bool hasImportFunc(const PeInfo& pe, const std::string& func) {
    for (const auto& imp : pe.imports)
        for (const auto& f : imp.functions)
            if (f == func) return true;
    return false;
}
static bool hasImportFuncPrefix(const PeInfo& pe, const std::string& prefix) {
    for (const auto& imp : pe.imports)
        for (const auto& f : imp.functions)
            if (f.rfind(prefix, 0) == 0) return true;
    return false;
}

static StringIndex collectStrings(const PeInfo& pe) {
    StringIndex idx;
    std::set<size_t> ranges;
    auto addRange = [&](uint32_t off, uint32_t size) {
        if (size == 0 || off == uint32_t(-1)) return;
        if (off + size > pe.buffer().size()) size = uint32_t(pe.buffer().size() - off);
        if (size == 0) return;
        if (size > (8u << 20)) size = 8u << 20;
        ranges.insert(off);
        // dongu ucu: sadece baslangic kayitliyoruz, tararken sinirliyoruz
        (void)ranges;
        const uint8_t* p = pe.buffer().data() + off;
        std::string cur;
        for (uint32_t i = 0; i < size; ++i) {
            uint8_t c = p[i];
            if (c >= 0x20 && c < 0x7F) {
                if (cur.size() < 256) cur += char(c);
            } else {
                if (cur.size() >= 5) idx.add(cur);
                cur.clear();
            }
        }
        if (cur.size() >= 5) idx.add(cur);
    };
    // tum bolumler taranir (uzun isimli /NN = .comment/.debug_* dahil)
    for (const auto& s : pe.sections) {
        if (s.rawSize > 0 && s.rawOffset < pe.buffer().size())
            addRange(s.rawOffset, s.rawSize);
    }
    // COFF string tablosu: stripped olmayan dosyalarda _ZTS/_ZN tipinfo ve
    // mangled sembol isimleri burada durur (bolumler bu bolgeyi kapsamaz)
    if (pe.coffStrTableOff && pe.coffStrTableOff < pe.buffer().size()) {
        uint32_t sz = uint32_t(pe.buffer().size() - pe.coffStrTableOff);
        if (sz > (2u << 20)) sz = 2u << 20;
        addRange(uint32_t(pe.coffStrTableOff), sz);
    }
    // bolum taranamadiysa (UPX vb.) ilk 4MB'yi tara
    if (idx.raw.size() < 50 && pe.buffer().size() > 0x200) {
        uint32_t sz = uint32_t(std::min<size_t>(pe.buffer().size(), 4u << 20));
        addRange(0, sz);
    }
    return idx;
}

static std::string fmt(const char* f, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, f);
    vsnprintf(buf, sizeof(buf), f, ap);
    va_end(ap);
    return buf;
}

// ------------------------------------------------------- MSVC surum tablosu --
static std::string msvcRichVersion(uint32_t build, uint32_t prodId) {
    char b[128];
    if (prodId >= 0x00F0 || prodId >= 0x00E8) { // modern linker ailesi
        if (build >= 23000 && build < 24300)
            snprintf(b, sizeof(b), "Visual Studio 2015 (MSVC 19.00, build %u)", build);
        else if (build < 28000 && build >= 25000)
            snprintf(b, sizeof(b), "Visual Studio 2017 (MSVC 19.1x, build %u)", build);
        else if (build < 30200 && build >= 28000)
            snprintf(b, sizeof(b), "Visual Studio 2019 (MSVC 19.2x, build %u)", build);
        else if (build >= 30200) {
            unsigned minor = build / 1000;
            snprintf(b, sizeof(b), "Visual Studio 2022 (MSVC 19.%u, build %u)", minor, build);
        } else
            snprintf(b, sizeof(b), "MSVC (build %u)", build);
    } else {
        if (build >= 21000 && build < 22000)
            snprintf(b, sizeof(b), "Visual Studio 2013 (MSVC 18.00, build %u)", build);
        else if (build >= 17000 && build < 18000)
            snprintf(b, sizeof(b), "Visual Studio 2012 (MSVC 17.00, build %u)", build);
        else if (build == 30319)
            snprintf(b, sizeof(b), "Visual Studio 2010 (MSVC 16.00, build %u)", build);
        else if (build >= 15000 && build < 17000)
            snprintf(b, sizeof(b), "Visual Studio 2008 (MSVC 15.00, build %u)", build);
        else if (build >= 14000 && build < 15000)
            snprintf(b, sizeof(b), "Visual Studio 2005 (MSVC 14.00, build %u)", build);
        else if (build >= 9000 && build < 11000)
            snprintf(b, sizeof(b), "Visual Studio .NET (MSVC 13.00, build %u)", build);
        else if (build >= 8000 && build < 9000)
            snprintf(b, sizeof(b), "Visual C++ 6.0 (build %u)", build);
        else
            snprintf(b, sizeof(b), "MSVC (build %u)", build);
    }
    return b;
}

static std::string msvcLinkerVersion(uint8_t maj, uint8_t mino) {
    switch (maj) {
        case 14: return "VS 2015 / 2017 / 2019 / 2022 araligi (linker 14.x)";
        case 13: return maj == 13 && mino == 0 ? "VS 2003 (linker 13.0)" : "VS? (linker 13.x)";
        case 12: return "VS 2013 (linker 12.0)";
        case 11: return "VS 2012 (linker 11.0)";
        case 10: return "VS 2010 (linker 10.0)";
        case 9:  return "VS 2008 (linker 9.0)";
        case 8:  return "VS 2005 (linker 8.0)";
        case 7:  return mino >= 10 ? "VS 2003 (linker 7.10)" : "VS .NET (linker 7.0)";
        case 6:  return "VC++ 6.0 (linker 6.x)";
        default: break;
    }
    return fmt("linker %u.%02u", maj, mino);
}

// ----------------------------------------------------------- derleyici tespit --
static ToolchainGuess detectCompiler(const PeInfo& pe, const StringIndex& si,
                                     std::vector<ToolchainGuess>& secondary) {
    ToolchainGuess best;
    // ---- 0) kendi derlememiz mi? (self-detection) ----
    // oz-imza dogrudan dosya baytlarinda aranir (string cap'inden bagimsiz)
    {
        const auto& fb = pe.buffer();
        char sigbuf[sizeof(kSelfSig)];
        for (size_t i = 0; i < sizeof(kSelfSig); ++i)
            sigbuf[i] = kSelfSig[i];  // volatile okuma: katlama yok
        size_t slen = sizeof(kSelfSig) - 1;
        bool selfHit = fb.size() >= slen &&
                       std::search(fb.begin(), fb.end(), sigbuf, sigbuf + slen) != fb.end();
        if (selfHit) {
            ToolchainGuess g;
            g.family = "PeDetect MVP";
            g.product = "PeDetect MVP (bu dosya: analiz aracinin kendi derlemesi)";
            g.version = "0.1";
            g.confidence = 99;
            g.evidence.push_back("Oz-imza eslesti (self signature)");
            g.trWhy = "Hedef dosya PeDetect'in kendi kopyasi; imza kurallarinin dize sabitlerini icerdigi icin dogrudan taninir.";
            return g;
        }
    }
    auto consider = [&](ToolchainGuess g) {
        if (g.confidence > best.confidence) {
            if (best.family.size()) secondary.push_back(best);
            best = g;
        } else if (g.confidence >= 35) {
            secondary.push_back(std::move(g));
        }
    };

    // ---- 1) Rich header -> MSVC ----
    if (pe.hasRich && !pe.richEntries.empty()) {
        uint32_t bestBuild = 0, bestProd = 0, bestCnt = 0;
        for (const auto& e : pe.richEntries) {
            if (e.prodId >= 0x00C0 && e.prodId <= 0x00FF && e.count > bestCnt) {
                bestCnt = e.count; bestBuild = e.build; bestProd = e.prodId;
            }
        }
        ToolchainGuess g;
        g.family = "MSVC";
        g.confidence = 92;
        if (bestBuild) {
            g.product = "Microsoft Visual C++ (Rich: " + msvcRichVersion(bestBuild, bestProd) + ")";
            g.version = fmt("19.x build %u", bestBuild);
            g.evidence.push_back(fmt("Rich header comp.id: prodId=0x%02X build=%u count=%u",
                                     bestProd, bestBuild, bestCnt));
        } else {
            g.product = "Microsoft Visual C++ (Rich header mevcut)";
            g.evidence.push_back("Rich header (DanS) bulundu ama comp.id cikarilamadi");
        }
        g.trWhy = "Microsoft linker'i PE'ye Rich header (DanS/Rich XOR damgasi) gomulur; bu header sadece MSVC araç zincirinde bulunur ve içinde kullanılan derleyici aracının comp.id'si (ürün kimliği + build numarası) saklanır.";
        consider(std::move(g));
    }

    // ---- 2) Clang ----
    {
        std::string cv = si.firstContaining(ns("clang ", "version"));
        if (!cv.empty()) {
            std::string ver;
            size_t p = toLower(cv).find(ns("clang ", "version"));
            size_t q = p + 14;
            while (q < cv.size() && (cv[q] == ' ')) ++q;
            size_t a = q;
            while (a < cv.size() && (isdigit((unsigned char)cv[a]) || cv[a] == '.')) ++a;
            if (a > q) ver = cv.substr(q, a - q);
            bool mingwHost = si.anyContains("mingw-w64") || si.anyContains("windows-gnu") ||
                             si.anyContains("llvm-mingw") || si.anyContains("mingw32");
            ToolchainGuess g;
            g.family = mingwHost ? "Clang (llvm-mingw)" : "Clang / clang-cl";
            g.product = mingwHost ? fmt("Clang %s (llvm-mingw, MinGW CRT/ABI)", ver.c_str())
                                  : fmt("Clang %s (MSVC uyumlu)", ver.c_str());
            g.version = ver;
            g.confidence = 88;
            g.evidence.push_back("clang version dizesi: " + cv.substr(0, 120));
            if (mingwHost)
                g.evidence.push_back("MinGW ortami dizesi (mingw-w64/windows-gnu) bulundu");
            g.trWhy = "Binary icinde clang surum dizesi var; llvm-mingw icin 'x86_64-w64-windows-gnu' hedefi de dizede gorunur (MinGW CRT/ABI).";
            consider(std::move(g));
        }
        if (si.anyContains(ns("__clang_", "version"))) {
            ToolchainGuess g; g.family = "Clang";
            g.confidence = 80; g.evidence.push_back("__clang_version sembol dizesi");
            g.trWhy = "Clang kullanicilarina ozel __clang_version makro dizesi.";
            consider(std::move(g));
        }
    }

    // ---- 3) MinGW GCC ----
    {
        bool mingwDlls = hasAnyImport(pe, {"LIBGCC_S_SEH-1.DLL", "LIBGCC_S_DW2-1.DLL",
                                           "LIBGCC_S_SJLJ-1.DLL", "LIBSTDC++-6.DLL",
                                           "LIBWINPTHREAD-1.DLL"});
        std::string gccStr = si.firstContaining(ns("built by mingw-w64 ", "project"));
        if (mingwDlls || !gccStr.empty()) {
            ToolchainGuess g;
            g.family = "MinGW GCC";
            g.confidence = mingwDlls ? 90 : 80;
            std::string ver = si.tokenAfter(ns("built by mingw-w64 ", "project)"));
            if (ver.empty()) ver = si.tokenAfter(ns("gcc ", "version"));
            // "GCC: (x86_64-posix-seh-rev0, Built by MinGW-W64 project) 13.2.0"
            size_t closeParen = gccStr.find(')');
            std::string model;
            if (gccStr.rfind("GCC: (", 0) == 0 && closeParen != std::string::npos) {
                model = gccStr.substr(6, closeParen - 6);
            }
            g.product = fmt("MinGW-w64 GCC %s%s%s", ver.empty() ? "?" : ver.c_str(),
                            model.empty() ? "" : " [", model.c_str());
            if (!model.empty()) g.product += "]";
            g.version = ver;
            if (mingwDlls)
                g.evidence.push_back("libgcc/libstdc++/libwinpthread DLL importlari");
            if (!gccStr.empty())
                g.evidence.push_back("GCC surum dizesi: " + gccStr.substr(0, 120));
            g.trWhy = "MinGW araclarini isaret eden import kütüphanesi DLL'leri ve derleyicinin .rdata'da biraktigi GCC sürüm dizesi.";
            consider(std::move(g));
        }
    }

    // ---- 4) MSVC (rich yok ama CRT importlari/linker ver.) ----
    // clang/mingw dizesi varsa bu zayif varsayimi bastir
    if (!pe.hasRich && !si.anyContains(ns("clang ", "version")) && !si.anyContains("mingw")) {
        bool crtDll = hasAnyImport(pe, {"UCRTBASE.DLL", "MSVCRT.DLL", "VCRUNTIME140.DLL",
                                        "VCRUNTIME140_1.DLL", "MSVCP140.DLL", "API-MS-WIN-CRT"});
        if (crtDll || (pe.linkerMajor >= 6 && pe.linkerMajor <= 14)) {
            ToolchainGuess g;
            g.family = "MSVC";
            g.confidence = crtDll ? 70 : 45;
            g.product = "Microsoft Visual C++ (" + msvcLinkerVersion(pe.linkerMajor, pe.linkerMinor) + ")";
            g.version = fmt("%u.%02u", pe.linkerMajor, pe.linkerMinor);
            if (crtDll) g.evidence.push_back("UCRT/vcruntime/msvcp CRT DLL importlari");
            g.evidence.push_back("Linker surum bilgisayari: " + fmt("%u.%02u", pe.linkerMajor, pe.linkerMinor));
            g.trWhy = "Rich header olmadan MSVC tespiti zayif: CRT DLL importlari ve linker surum alanina dayanir.";
            consider(std::move(g));
        }
    }

    // ---- 5) Delphi / C++Builder ----
    {
        std::string secLower;
        for (const auto& s : pe.sections) secLower += toLower(s.name) + ";";
        bool delphiSec = contains(secLower, ".itext") ||
                         (contains(secLower, ".idata") && contains(secLower, ".tls") &&
                          contains(secLower, ".rdata") && contains(secLower, ".bss"));
        bool borlandStr = si.anyContains(ns("borl", "and")) || si.anyContains(ns("code", "gear")) ||
                          si.anyContains(ns("embar", "cadero")) || si.anyContains(ns("software\\bor", "land"));
        bool borlandMm = hasAnyImport(pe, {"BORLNDMM.DLL"});
        if (delphiSec || borlandStr || borlandMm) {
            ToolchainGuess g;
            g.family = borlandMm ? "C++Builder" : "Delphi (Object Pascal)";
            g.confidence = (borlandMm || borlandStr) ? 89 : 65;
            g.product = g.family;
            if (delphiSec)
                g.evidence.push_back("Delphi bolum isimleri (.itext/.idata/.tls/.rdata/.bss)");
            if (borlandStr)
                g.evidence.push_back("Borland/CodeGear/Embarcadero dizesi");
            if (borlandMm)
                g.evidence.push_back("borlndmm.dll importu");
            if (pe.linkerMajor == 2 && pe.linkerMinor == 25)
                g.evidence.push_back("Delphi linker damgasi 2.25");
            g.trWhy = "Delphi/C++Builder kendine ozel bolum isimleri ve Borland runtime damgalari birakir; register (Borland fastcall: EAX,EDX,ECX) sozlesmesi varsayilidir.";
            consider(std::move(g));
        }
    }

    // ---- 6) Free Pascal / Lazarus ----
    {
        std::string fpc = si.firstContaining(ns("free ", "pascal"));
        if (!fpc.empty() || hasImport(pe, "FPC") || si.anyContains(ns("\\fpc", "\\"))) {
            ToolchainGuess g;
            g.family = "Free Pascal (FPC)";
            std::string ver = si.tokenAfter(ns("free ", "pascal"));
            g.product = "Free Pascal " + (ver.empty() ? "(surum bilinmiyor)" : ver);
            g.version = ver;
            g.confidence = 89;
            if (!fpc.empty()) g.evidence.push_back("Free Pascal dizesi: " + fpc.substr(0, 100));
            g.trWhy = "FPC runtime icine derleyici surum dizesi gomulur.";
            consider(std::move(g));
        }
    }

    // ---- 7) Visual Basic ----
    {
        bool vb5 = hasImport(pe, "MSVBVM50.DLL") || si.anyContains(ns("vb5", "!"));
        bool vb6 = hasImport(pe, "MSVBVM60.DLL") || si.anyContains(ns("vb6", "project")) || si.anyContains(ns("vb5", "!"));
        if (vb5 || vb6) {
            ToolchainGuess g;
            g.family = "Visual Basic";
            g.product = vb6 ? "Visual Basic 6.0 (p-code/native)" : "Visual Basic 5.0";
            g.confidence = 89;
            g.evidence.push_back("MSVBVM runtime DLL / VB projesi dizesi");
            g.trWhy = "VB programlari yorumlayici runtime DLL'e baglanir ve 'VB5!' imza dizesi tasir.";
            consider(std::move(g));
        }
    }

    // ---- 8) .NET ----
    if (pe.dirSize[DD_COM_DESCR] > 0 || hasImport(pe, "MSCOREE.DLL")) {
        ToolchainGuess g;
        g.family = ".NET";
        g.product = ".NET assembly (C#/VB.NET/F# - IL kodu)";
        g.confidence = 90;
        g.evidence.push_back("COM descriptor dizini / mscoree.dll importu");
        g.trWhy = "CLR baslatma stub'i ve metadata tablolari var: IL yigit tabanli kod.";
        consider(std::move(g));
    }

    // ---- 9) Go ----
    {
        std::string gb = si.firstContaining(ns("go.", "buildid"));
        std::string gv = si.tokenAfter(ns("go", "1."));
        if (!gb.empty() || (!gv.empty() && gv.size() < 12)) {
            ToolchainGuess g;
            g.family = "Go";
            g.product = gv.empty() ? "Go (golang)" : "Go (go" + gv + ")";
            g.version = gv;
            g.confidence = 89;
            if (!gb.empty()) g.evidence.push_back("go.buildid dizesi");
            g.trWhy = "Go runtime self-identifiye eden buildid ve go1.x dizesi birakir.";
            consider(std::move(g));
        }
    }

    // ---- 10) Rust ----
    {
        std::string rc = si.firstContaining(ns("ru", "stc"));
        if (!rc.empty()) {
            ToolchainGuess g;
            g.family = "Rust";
            std::string ver = si.tokenAfter(ns("ru", "stc/"));
            if (ver.empty()) ver = si.tokenAfter(ns("ru", "stc "));
            g.product = "Rust (rustc" + (ver.empty() ? "" : " " + ver) + ")";
            g.confidence = 89;
            g.evidence.push_back("rustc dizesi: " + rc.substr(0, 100));
            g.trWhy = "Rust panik/uzilisim (unwind) mesajlari rustc yollarini tasir.";
            consider(std::move(g));
        }
    }

    // ---- 11) Intel C++ ----
    if (si.anyContains(ns("intel(r) ", "c++")) || si.anyContains(ns("intel(r) comp", "iler"))) {
        ToolchainGuess g;
        g.family = "Intel C++";
        g.product = "Intel C++ Compiler";
        g.confidence = 80;
        g.evidence.push_back("Intel derleyici dizesi");
        g.trWhy = "Intel derleyicileri kendini tanitan dize birakir.";
        consider(std::move(g));
    }

    // ---- 12) Python (PyInstaller/Nuitka) ----
    {
        bool pyDll = false;
        for (const auto& imp : pe.imports)
            if (imp.dll.rfind("PYTHON", 0) == 0) pyDll = true;
        bool pyi = si.anyContains(ns("pyinst", "aller")) || si.anyContains(ns("pyi", "-")) ||
                   si.anyContains(ns("_mei", "pass"));
        bool nuitka = si.anyContains(ns("nu", "itka"));
        if (pyDll || pyi || nuitka) {
            ToolchainGuess g;
            g.family = "Python";
            g.product = nuitka ? "Nuitka derlemesi (C cevirimli)" : "PyInstaller paketi";
            g.confidence = 70;
            g.evidence.push_back(pyDll ? "pythonXX.dll importu" : "PyInstaller/Nuitka dizesi");
            g.trWhy = "Python icin: yorumlayici DLL'i ya da paketleyici damgalari.";
            consider(std::move(g));
        }
    }

    // ---- 13) AutoIt / NSIS / Inno ----
    {
        if (si.anyContains(ns("au3!ea", "06"))) {
            ToolchainGuess g; g.family = "AutoIt v3";
            g.product = "AutoIt v3 script (derlenmis)"; g.confidence = 89;
            g.evidence.push_back("AU3!EA06 imzasi");
            g.trWhy = "AutoIt derlenmis script damgasi."; consider(std::move(g));
        }
        if (si.anyContains(ns("null", "soft"))) {
            ToolchainGuess g; g.family = "NSIS";
            g.product = "NSIS kurulum paketi"; g.confidence = 80;
            g.evidence.push_back("Nullsoft dizesi");
            g.trWhy = "Nullsoft kurulum yukleyicisi."; consider(std::move(g));
        }
        if (si.anyContains(ns("inno ", "setup"))) {
            ToolchainGuess g; g.family = "Inno Setup";
            g.product = "Inno Setup kurulum paketi"; g.confidence = 80;
            g.evidence.push_back("Inno Setup dizesi");
            g.trWhy = "Inno kurulum yukleyicisi."; consider(std::move(g));
        }
    }

    return best;
}

// ------------------------------------------------- govde/convention analizi --
static std::string classifyDecoration(const std::string& name) {
    if (name.empty()) return "";
    if (name[0] == '?') {
        // MSVC C++ mangling: ?fn@@YA.. cdecl, @@YG.. stdcall, @@YI.. fastcall
        if (contains(name, "@@YG")) return "stdcall";
        if (contains(name, "@@YI")) return "fastcall";
        if (contains(name, "@@YA")) return "cdecl";
        if (contains(name, "@@Q")) return "thiscall";
        return "cpp-mangled";
    }
    if (name[0] == '@') {
        size_t p = name.rfind('@');
        if (p != std::string::npos && p > 1 && p + 1 < name.size() &&
            isdigit((unsigned char)name[p + 1])) return "fastcall";
    }
    if (name[0] == '_') {
        size_t p = name.rfind('@');
        if (p != std::string::npos && p > 1 && p + 1 < name.size() &&
            isdigit((unsigned char)name[p + 1])) return "stdcall";
        return "cdecl";
    }
    return "";
}

struct ConvAnalysis {
    std::vector<CallConvItem> items;
    std::map<std::string, int> summary;
    std::string overall;
    std::string overallTr;
};

static ConvAnalysis analyzeCallConvs(const PeInfo& pe) {
    ConvAnalysis out;
    bool isX86 = pe.machine == MT_I386;
    bool isX64 = pe.machine == MT_AMD64;

    // fonksiyon sonlarini bulmak icin sirali rva listesi
    std::vector<uint32_t> rvas;
    for (const auto& e : pe.exports)
        if (e.rva) rvas.push_back(e.rva);
    std::sort(rvas.begin(), rvas.end());
    rvas.erase(std::unique(rvas.begin(), rvas.end()), rvas.end());

    auto nextRva = [&](uint32_t r) -> uint32_t {
        auto it = std::upper_bound(rvas.begin(), rvas.end(), r);
        return it == rvas.end() ? r + 4096 : *it;
    };

    auto readBytes = [&](uint32_t rva, size_t count, std::vector<uint8_t>& out) -> bool {
        out.clear();
        size_t off = pe.rvaToOffset(rva);
        if (off == size_t(-1)) return false;
        for (size_t i = 0; i < count; ++i) {
            if (off + i >= pe.buffer().size()) break;
            out.push_back(pe.buffer()[off + i]);
        }
        return out.size() >= 8;
    };

    for (const auto& e : pe.exports) {
        if (!e.rva) continue;
        CallConvItem cc;
        cc.function = e.name.empty() ? fmt("#ordinal %u", e.ordinal) : e.name;
        cc.decoration = e.name;
        cc.ordinal = e.ordinal;

        if (!isX86 && !isX64) {
            cc.conv = "unknown-arch";
            cc.trConv = "Bilinmeyen mimari";
            cc.method = "n/a";
        } else if (isX64) {
            cc.conv = "msvc-x64";
            cc.trConv = "Microsoft x64 sözleşmesi: ilk 4 arg RCX, RDX, R8, R9; kalanlar yığından + 32B gölge alan (caller temizler)";
            cc.method = "abi";
            cc.note = "x64'te tek yigin sozlesmesi vardir";
        } else {
            // x86
            std::string deco = classifyDecoration(e.name);
            std::vector<uint8_t> code;
            uint32_t nxt = nextRva(e.rva);
            size_t win = std::min<size_t>(nxt > e.rva ? nxt - e.rva : 256, 1024);
            bool haveCode = readBytes(e.rva, win, code);

            // govde: epilogue arama (sondan geriye)
            int stackCleanup = -1; bool bodyRet = false;
            bool fastPrologue = false, thisPrologue = false;
            if (haveCode) {
                // prologue imzasi
                auto findSeq = [&](const uint8_t* pat, size_t plen, size_t limit) -> bool {
                    for (size_t i = 0; i + plen < code.size() && i < limit; ++i)
                        if (memcmp(code.data() + i, pat, plen) == 0) return true;
                    return false;
                };
                static const uint8_t FAST_SPILL[] = {0x89,0x54,0x24,0x08,0x89,0x4C,0x24,0x04};
                static const uint8_t THIS_SPILL[] = {0x89,0x4C,0x24,0x04};
                fastPrologue = findSeq(FAST_SPILL, sizeof(FAST_SPILL), 24);
                thisPrologue = !fastPrologue && findSeq(THIS_SPILL, sizeof(THIS_SPILL), 8);
                // epilogue: sondan geriye C2 xx xx (sonrasinda CC/90/00/next) veya C3
                for (size_t i = code.size(); i >= 3; --i) {
                    size_t k = i - 3;
                    uint8_t b = code[k];
                    if (b == 0xC3) {
                        // ret ; takip eden bayt padding veya bolum sonu
                        bodyRet = true;
                        stackCleanup = 0;
                        break;
                    }
                    if (b == 0xC2) {
                        int n = code[k+1] | (code[k+2] << 8);
                        stackCleanup = n;
                        bodyRet = true;
                        break;
                    }
                    // epiloguin ortasindaki atlamalari atlamak icin C3'u
                    // sadece "padding oncesi son donus" olarak kabul ediyoruz
                }
            }

            std::string conv;
            if (deco == "stdcall" || deco == "fastcall" || deco == "cdecl" || deco == "thiscall") {
                conv = deco;
                cc.method = "decoration";
                // govde dogrulamasi
                if (bodyRet) {
                    if (conv == "stdcall" && stackCleanup > 0)
                        cc.note = fmt("govde dogruladi: ret %d (cagriya alinan yigin %d bayt)", stackCleanup, stackCleanup);
                    else if (conv == "fastcall" && fastPrologue)
                        cc.note = "govde dogruladi: ECX/EDX spill prologu bulundu";
                    else if (conv == "cdecl" && stackCleanup == 0)
                        cc.note = "govde dogruladi: ret N yok (yigini arayan temizler)";
                    cc.method = "decoration+body";
                }
            } else if (deco == "cpp-mangled") {
                conv = "cdecl"; // MSVC'te derleyici-on tanimli degilse
                cc.method = "mangling";
                cc.note = "C++ mangled; sozlesme govdeden teyit edilemedi";
            } else {
                // dekor yok: govde analizi
                if (fastPrologue) { conv = "fastcall"; cc.method = "body"; }
                else if (thisPrologue && stackCleanup >= 0 && stackCleanup <= 64) { conv = "thiscall?"; cc.method = "body"; }
                else if (bodyRet && stackCleanup > 0) { conv = "stdcall"; cc.method = "body"; }
                else if (bodyRet && stackCleanup == 0) { conv = "cdecl"; cc.method = "body"; }
                else { conv = "unknown"; cc.method = "n/a"; }
            }
            cc.conv = conv;
            if (conv == "cdecl")
                cc.trConv = "cdecl: argümanlar sağdan sola yığına; yığını çağıran (caller) temizler; değişken argüman (... ) mümkün";
            else if (conv == "stdcall")
                cc.trConv = "stdcall: yığını çağrılan (callee) temizler (ret N); Win32 API sözleşmesi";
            else if (conv == "fastcall")
                cc.trConv = "fastcall: ilk 2 arg ECX ve EDX'te; kalanlar yığından; callee yığını temizler";
            else if (conv == "thiscall")
                cc.trConv = "thiscall: this ECX'te; argümanlar yığından (Microsoft)";
            else if (conv == "thiscall?")
                cc.trConv = "thiscall şüphesi: ECX spill prologu görüldü";
            else cc.trConv = "belirsiz";
        }

        out.items.push_back(cc);
        out.summary[cc.conv]++;
    }

    if (isX64) {
        out.overall = "Microsoft x64 calling convention (uniform): RCX,RDX,R8,R9 + shadow space; caller-cleans";
        out.overallTr = "x64'te tum derleyiciler tek yigin sozlesmesi kullanir (Microsoft x64 / Win64 ABI). cdecl/stdcall farki ortadan kalkar.";
    } else if (!out.summary.empty()) {
        std::string parts;
        for (const auto& kv : out.summary) {
            parts += fmt("%s=%d ", kv.first.c_str(), kv.second);
        }
        out.overall = "x86 mixed conventions detected: " + parts;
        out.overallTr = "Fonksiyonlar farkli yigin sozlesmeleriyle derlenmis (decorated name + ret/retN bayt analizi).";
    } else {
        out.overall = "no exports to analyze";
        out.overallTr = "Analiz edilebilir export yok.";
    }
    return out;
}

// ------------------------------------------------------ ozellik tespiti ----
static std::vector<Feature> detectFeatures(const PeInfo& pe, const StringIndex& si,
                                           const ToolchainGuess& compiler,
                                           const ConvAnalysis& conv) {
    std::vector<Feature> out;
    auto add = [&](const char* id, const char* label, const std::string& value,
                   const std::string& trNote, const char* cat) {
        Feature f;
        f.id = id; f.label = label; f.value = value; f.trNote = trNote; f.category = cat;
        out.push_back(std::move(f));
    };

    uint16_t dc = pe.dllCharacteristics;
    // --- guvenlik ---
    add("dep", "DEP / NX (NX_COMPAT)", dc & DLLCHAR_NX_COMPAT ? "ON" : "OFF",
        dc & DLLCHAR_NX_COMPAT ? "Yigin-salinabilirlik korumasi acik (/NXCOMPAT): kod sayfasi veri olarak calistirilamaz."
                               : "NX bayragi yok: bootloader DEP'i varsayilan acmaz.",
        "Security");
    add("aslr", "ASLR (DYNAMIC_BASE)", dc & DLLCHAR_DYNAMIC_BASE ? "ON" : "OFF",
        dc & DLLCHAR_DYNAMIC_BASE ? "Yeniden konumlandirma tablolari + tercihsiz taban: her calistirmada farkli adres (/DYNAMICBASE)."
                                  : "ASLR kapali: adresler sabit, exploit icin uygun ortam.",
        "Security");
    add("heva", "HighEntropyVA", dc & DLLCHAR_HIGH_ENTROPY_VA ? "ON" : "OFF",
        dc & DLLCHAR_HIGH_ENTROPY_VA ? "64-bit yuksek entropi ASLR (/HIGHENTROPYVA)."
                                     : "Yuksek entropi VA bayragi yok.",
        "Security");
    add("cfg", "CFG (/guard:cf)",
        (dc & DLLCHAR_GUARD_CF) && pe.loadConfig.hasCFGTable ? "ON" : "OFF",
        (dc & DLLCHAR_GUARD_CF) && pe.loadConfig.hasCFGTable
            ? "Control Flow Guard acik: dolayli cagrilar dogrulanir (/guard:cf); GuardCFCheckFunctionPointer load config'te dolu."
            : "Control Flow Guard kapali.",
        "Security");
    add("noseh", "NO_SEH", dc & DLLCHAR_NO_SEH ? "ON" : "OFF",
        dc & DLLCHAR_NO_SEH ? "SEH kullanilamaz (/SAFESEH + NO_SEH bayragi)." : "-", "Security");

    // --- GS cookie ---
    bool gs = pe.loadConfig.securityCookie != 0 ||
              hasImportFuncPrefix(pe, "__security_check_cookie") ||
              hasImportFuncPrefix(pe, "__report_gsfailure") ||
              hasImportFunc(pe, "__stack_chk_fail");
    add("gs", "Stack cookie (/GS)", gs ? "ON" : "OFF",
        gs ? "Yigin bozulma tespiti: __security_check_cookie (__stack_chk_fail) korumasi aktif; her fonksiyon prologunda/epilogunda cookie kontrollu (ret oncesi ekstra kod)."
           : "GS cookie bulunamadi.",
        "Security");

    // --- SEH handler listesi (x86) ---
    if (!pe.isPE32Plus && pe.loadConfig.seHandlerCount > 0)
        add("safeseh", "SafeSEH handler table", fmt("%llu handler", (unsigned long long)pe.loadConfig.seHandlerCount),
            "SECURE SEH: handler adresleri load config'te listeli (/SAFESEH).", "Security");

    // --- istisna yonetimi ---
    bool cxx = hasImportFuncPrefix(pe, "__CxxFrameHandler");
    bool cxxItanium = si.anyContains(ns("__c", "xa_")) || si.anyContains(ns("_unwind_", "resume"));
    bool sehHandler = hasImportFunc(pe, "__C_specific_handler") ||
                      hasImportFunc(pe, "__CxxFrameHandler4");
    bool dwarfEh = hasImportFuncPrefix(pe, "__gxx_personality_v0");
    bool gccSehEh = hasImportFuncPrefix(pe, "__gxx_personality_seh");
    if (cxx) add("eh_cpp", "C++ exceptions (/EHsc)",
        "ON", "C++ istisna tablolari: __CxxFrameHandler*x* kullanimi var (/EHsc benzeri); unwind fonksiyonlari yaratilir.", "Exception");
    if (cxxItanium && !cxx) add("eh_itanium", "C++ exceptions (Itanium ABI)",
        "ON", "Itanium istisna ABI'si (libunwind/libc++abi): __cxa_* / _Unwind_* izleri - GCC/Clang C++ istisna modeli.", "Exception");
    if (dwarfEh) add("eh_dwarf", "DWARF EH (GCC x86)", "ON",
        "GCC DWARF-zero-sozlesmeli istisna gerceklestirimi (__gxx_personality_v0) - x86 MinGW klasik modeli.", "Exception");
    if (gccSehEh) add("eh_gcc_seh", "GCC SEH EH (x64)", "ON",
        "GCC x64 SEH-tabanli istisna modeli (__gxx_personality_seh).", "Exception");
    if (sehHandler) add("eh_seh", "SEH (__C_specific_handler)", "ON",
        "Yapisal istisna yonetimi handler'i kullaniliyor.", "Exception");
    if (pe.dirSize[DD_EXCEPTION] > 0 && pe.isPE32Plus)
        add("pdata", ".pdata / unwind info", fmt("%u byte", pe.dirSize[DD_EXCEPTION]),
            "x64 unwind metadata (.pdata + .xdata): her fonksiyon icin unwind entry - istisna ve stack walking bu tabloyla calisir.", "Exception");

    // --- RTC / debug ---
    bool rtc = hasImportFuncPrefix(pe, "_RTC_") || hasImportFunc(pe, "__report_rangecheckfailure");
    if (rtc) add("rtc", "/RTC checks", "ON",
        "Calisma zamani hata kontrolleri (/RTC1): yigin ve aralik kontrolleri - DEBUG derleme göstergesi (/Od).", "Debug");

    if (!pe.pdbPath.empty())
        add("codeview", "CodeView PDB (/Zi /DEBUG)", pe.pdbPath,
            "PDB yolu gomulu: sembolik debug bilgisi harici dosyada (/Zi + /DEBUG).", "Debug");
    bool dwarf = false;
    for (const auto& s : pe.sections)
        if (toLower(s.name).rfind(".debug_", 0) == 0) dwarf = true;
    if (dwarf) add("dwarf", "DWARF debug info", "ON",
        ".debug_* bolumleri var: GCC/Clang -g ile derlenmis (disassembly'de sembol/adres esleme kolay).", "Debug");
    if (pe.fpoRecordCount > 0)
        add("fpo_data", "FPO records", fmt("%d record", pe.fpoRecordCount),
            "Frame Pointer Omission verisi var: ebp yerine ESP-frame fonksiyonlar (/Oy).", "Optimization");

    // --- CRT baglama ---
    bool dynamicCrt = hasAnyImport(pe, {"UCRTBASE.DLL", "MSVCRT.DLL", "VCRUNTIME140.DLL",
                                        "MSVCP140.DLL", "API-MS-WIN-CRT"});
    // Debug CRT DLL'leri: ucrtbased/vcruntime140d/msvcp140d/msvcr90d... (ad sonunda 'D')
    bool debugCrt = false;
    {
        static const char* const kCrtPrefixes[] = {"UCRTBASE", "VCRUNTIME", "MSVCP", "MSVCR", "MSVCM", "CONCRT"};
        for (const auto& imp : pe.imports) {
            std::string n = imp.dll;
            if (n.size() > 4 && n.compare(n.size() - 4, 4, ".DLL") == 0) n.resize(n.size() - 4);
            if (n.size() < 2 || n.back() != 'D') continue;
            for (const char* pfx : kCrtPrefixes)
                if (n.rfind(pfx, 0) == 0) { debugCrt = true; break; }
            if (debugCrt) break;
        }
    }
    bool gccDyn = hasAnyImport(pe, {"LIBGCC_S_SEH-1.DLL", "LIBGCC_S_DW2-1.DLL", "LIBSTDC++-6.DLL"});
    if (debugCrt) add("crt", "CRT linking", "Debug DLL (/MDd)",
        "CRT ayiklama (debug) DLL'leri importlu (/MDd): ucrtbased/vcruntime140d/msvcp140d gibi 'D' ekli DLL'ler - kesin DEBUG yapilandirmasi (/Od, optimizasyonsuz derleme).",
        "Runtime");
    else if (dynamicCrt) add("crt", "CRT linking", "Dynamic (/MD)",
        "CRT DLL'e baglanmis (/MD): calistirmada ucrtbase/vcruntime DLL'leri gerekli.", "Runtime");
    else if (compiler.family == "MSVC")
        add("crt", "CRT linking", "Static (/MT)",
            "CRT statik baglanmis (/MT): dosya buyur ama DLL bagimliligi yok.", "Runtime");
    if (gccDyn) add("gcc_dyn", "GCC runtime", "Dynamic (libgcc/libstdc++)",
        "GCC runtime DLL'e bagli (-shared-libgcc benzeri).", "Runtime");
    else if (compiler.family.find("MinGW") != std::string::npos ||
             compiler.family.find("Clang") != std::string::npos)
        add("gcc_dyn", "GCC/LLVM runtime", "Static (-static)",
            "libgcc/libstdc++ statik gomulmus (-static).", "Runtime");

    // --- Debug yapilandirma gostergeleri ---
    bool hasJmc = false, hasTextbss = false;
    for (const auto& s : pe.sections) {
        std::string n = toLower(s.name);
        if (n == ".msvcjmc") hasJmc = true;
        else if (n == ".textbss") hasTextbss = true;
    }
    if (hasJmc) add("jmc", "Just My Code (/JMC)", "ON",
        ".msvcjmc bolumu: VS2019 16.x+ DEBUG yapilandirmalarindaki Just My Code destegi (/JMC) - kesin Debug derleme gostergesi.",
        "Debug");
    if (hasTextbss) add("textbss", "Incremental linking (.textbss)", "ON",
        ".textbss bolumu: /INCREMENTAL acik (Debug'in varsayilani) - artimli baglama thunks icin ayrilmis alan; kisaltilmis fonksiyonlar arasi jmp yapisi.",
        "Linker");
    if (debugCrt || hasJmc)
        add("build_config", "Build configuration", "Debug",
            debugCrt ? "Debug CRT (/MDd) importlari bulundu: dosya Release degil, DEBUG konfigurasyonunda derlenmis (optimizasyon kapali - disassembly beklenmedigi kadar dolu/sirali gorunur)."
                     : ".msvcjmc bolumu var: DEBUG konfigurasyonu gostergesi (optimizasyon kapali).",
            "Misc");

    // --- girişnoktasi bayt analizi (disassembly yapisini etkileyen derleyici ayarlari) ---
    std::vector<uint8_t> ep;
    {
        size_t epOff = pe.rvaToOffset(pe.entryPointRva);
        for (size_t i = 0; epOff != size_t(-1) && epOff + i < pe.buffer().size() && i < 64; ++i)
            ep.push_back(pe.buffer()[epOff + i]);
    }
    if (!pe.isPE32Plus && pe.machine == MT_I386 && ep.size() >= 3) {
        bool ebpFrame = ep[0] == 0x55 && ep[1] == 0x8B && ep[2] == 0xEC;
        add("ep_frame", "Entry frame", ebpFrame ? "EBP frame (push ebp; mov ebp,esp)" : "ESP/FPO frame",
            ebpFrame ? "Giris noktasi klasik yigin cercevesi kuruyor (/Oy- benzeri, debug tarzi)."
                     : "Giris noktasi ebp cercevesi kurmuyor: FPO/esp-frame optimizasyon izi (/Oy).",
            "Optimization");
        if (ep[0] == 0xE9)
            add("incremental", "/INCREMENTAL probable", "EP = jmp stub",
                "Giris noktasi dogrudan atlama (E9) - artimli baglama (incremental linking) thunks izi.", "Optimization");
    }
    if (pe.machine == MT_I386 && ep.size() >= 2 && ep[0] == 0x8B && ep[1] == 0xFF)
        add("hotpatch", "/hotpatch", "ON (mov edi,edi stub)",
            "Hotpatch prologu (mov edi,edi): calisirken yama icin 2 bayt bosluk +5 bayt NOP - /hotpatch derleme secenegi.", "Optimization");
    if (pe.isPE32Plus && ep.size() >= 12) {
        static const uint8_t HP[] = {0x48,0x89,0x4C,0x24,0x08,0x48,0x89,0x54,0x24,0x10};
        bool homeParams = memcmp(ep.data(), HP, sizeof(HP)) == 0;
        if (homeParams)
            add("homeparams", "/homeparams", "ON",
                "Kayit argumanlari giren yerel degerlere kopyalaniyor (mov [rsp+8],rcx...): /homeparams - debug tarzi kod hacmi.", "Optimization");
    }

    // --- fonksiyon hizalama ---
    {
        std::vector<uint32_t> rvas;
        for (const auto& e : pe.exports) if (e.rva) rvas.push_back(e.rva);
        std::sort(rvas.begin(), rvas.end());
        rvas.erase(std::unique(rvas.begin(), rvas.end()), rvas.end());
        if (rvas.size() >= 4) {
            std::vector<uint32_t> gaps;
            for (size_t i = 1; i < rvas.size(); ++i)
                if (rvas[i] - rvas[i-1] > 0 && rvas[i] - rvas[i-1] < 8192)
                    gaps.push_back(rvas[i] - rvas[i-1]);
            if (!gaps.empty()) {
                std::sort(gaps.begin(), gaps.end());
                uint32_t med = gaps[gaps.size() / 2];
                add("align", "Function alignment (median gap)", fmt("%u bytes", med),
                    med >= 16 ? "Fonksiyonlar 16 bayt hizali: MSVC /O2 ve LTO tarzi yerlesim."
                              : "Kucuk hizalama: GCC -O2 / -Os yerlesimi olabilir.",
                    "Optimization");
            }
        }
    }

    // --- RTTI ---
    bool rtti = si.anyContains(ns(".?a", "v")) || si.anyContains(ns(".?a", "u")) ||
                si.anyContains(ns("_z", "ts"));  // Itanium typeinfo strings
    if (rtti) add("rtti", "RTTI (/GR)", "ON",
        "Tip bilgisi stringleri (.?AV... MSVC / _ZTS... Itanium) var: RTTI acik (/GR default) - typeid/dynamic_cast tablolari binary'de.", "Optimization");

    // --- TLS ---
    if (pe.tls.present)
        add("tls", "TLS", fmt("callbacks=%d", pe.tls.callbackCount),
            pe.tls.callbackCount > 0
              ? "TLS dizini + callback var: thread-local baslatma (CRT ve __declspec(thread) kullanimi)."
              : "TLS dizini var (callback gorunmuyor).", "Misc");

    // --- manifest ---
    if (pe.resources.hasManifest)
        add("manifest", "Manifest", "Embedded",
            "SxS manifest kaynagi gomulu (/MANIFEST).", "Misc");

    // --- rich header ---
    if (pe.hasRich)
        add("rich", "Rich header", fmt("key=0x%08X, %d entries", pe.richKey, int(pe.richEntries.size())),
            "Microsoft linker toolstamp'i: derleme araclarinin comp.id kayitlari.", "Misc");

    // --- imza ---
    if (pe.authenticodeSigned)
        add("authenticode", "Authenticode", "Signed",
            fmt("Sertifika tablosu %u bayt: dijital imzali dosya.", pe.certTableSize), "Misc");

    // --- .NET IL ---
    if (pe.dirSize[DD_COM_DESCR] > 0) {
        size_t o = pe.rvaToOffset(pe.dirRVA[DD_COM_DESCR]);
        if (o != size_t(-1) && o + 24 <= pe.buffer().size()) {
            uint32_t flags = pe.buffer()[o + 16] | (pe.buffer()[o + 17] << 8) |
                             (pe.buffer()[o + 18] << 16) | (uint32_t(pe.buffer()[o + 19]) << 24);
            add("clr", "CLR header", fmt("flags=0x%08X%s", flags,
                (flags & 1) ? " [ILONLY]" : " [mixed/native]"),
                (flags & 1) ? "Tam IL: yalnizca yigit tabanli kod (pure .NET)."
                            : "Karma derleme (/clr): yerel + IL kodu karisik.",
                "Misc");
        }
    }

    // --- x64 cagri sozlesmesi notu ---
    if (pe.isPE32Plus) {
        add("x64abi", "x64 calling convention", conv.overall, conv.overallTr, "Calling Convention");
        add("x64_cc_note", "__fastcall on x64", "accepted but ignored (single uniform convention)",
            "x64'te __fastcall/__cdecl/__stdcall anahtar sozcukleri derleyici tarafindan kabul edilir ama YOK SAYILIR: tek bir Microsoft x64 sozlesmesi vardir (RCX,RDX,R8,R9 + shadow space). Fark yalnizca x86 (32-bit) derlemesinde gorunur: x86 fastcall = ECX,EDX + stack (callee temizler, ret N), cdecl = hepsi stack (caller temizler, ret). PeDetect'in fonksiyon bazli tespiti dekorlu isim/ret-N analizi gerektirir; bu veriler yalnizca x86 derlemelerinde bulunur.",
            "Calling Convention");
    }

    return out;
}

// ---------------------------------------------------------- packer tespiti --
static PackerInfo detectPacker(const PeInfo& pe, const StringIndex& si, bool isSelf) {
    PackerInfo p;
    if (isSelf) {  // kendi derlememiz: imza sabitleriyle kendini eslestirmesin
        for (const auto& sec : pe.sections)
            p.sectionEntropy.push_back({sec.name, sec.entropy});
        return p;
    }
    // genel entropy (2MB cap, 16 adim)
    {
        size_t sz = std::min<size_t>(pe.buffer().size(), 8u << 20);
        p.overallEntropy = pe.buffer().empty() ? 0 :
            shannonEntropy(pe.buffer().data(), sz, std::max<size_t>(1, sz / (2u << 20)));
    }
    for (const auto& s : pe.sections)
        p.sectionEntropy.push_back({s.name, s.entropy});

    std::string secNames;
    for (const auto& s : pe.sections) secNames += toLower(s.name) + ";";
    if (contains(secNames, "upx")) {
        p.packed = true; p.name = "UPX";
        p.detail = "UPX bolumleri (UPX0/UPX1/UPX2)";
    } else if (si.anyContains(ns("upx", "!"))) {
        p.packed = true; p.name = "UPX"; p.detail = "UPX magic imzasi bulundu";
    } else if (contains(secNames, "mpress")) {
        p.packed = true; p.name = "MPRESS"; p.detail = "MPRESS bolumleri";
    } else if (contains(secNames, ".aspack") || contains(secNames, "adata")) {
        p.packed = true; p.name = "ASPack"; p.detail = ".aspack/.adata bolumleri";
    } else if (contains(secNames, ".themida")) {
        p.packed = true; p.name = "Themida"; p.detail = "Themida bolumleri";
    } else {
        int high = 0, execSec = 0;
        for (const auto& s : pe.sections)
            if (s.characteristics & SEC_MEM_EXEC) {
                execSec++;
                if (s.entropy > 7.4) high++;
            }
        if (execSec && high == execSec && execSec <= 2 && p.overallEntropy > 7.4) {
            p.packed = true; p.name = "Unknown packer (suspect)";
            p.detail = "Tum yurutulebilir bolumler yuksek entropili";
        }
    }
    return p;
}

// -------------------------------------------------------------- ana analiz --
static std::vector<std::string> detectLanguages(const PeInfo& pe, const StringIndex& si,
                                                const ToolchainGuess& tc) {
    std::set<std::string> langs;
    bool cpp = false;
    // MSVC mangling: importlar ?..@@ veya RTTI
    for (const auto& imp : pe.imports)
        for (const auto& f : imp.functions)
            if (!f.empty() && f[0] == '?') cpp = true;
    for (const auto& e : pe.exports) {
        if (!e.name.empty() && e.name[0] == '?') cpp = true;
        if (e.name.rfind("_Z", 0) == 0) cpp = true; // Itanium mangling
    }
    if (si.anyContains(".?av") || si.anyContains(".?au")) cpp = true;
    if (hasImportFuncPrefix(pe, "__CxxFrameHandler")) cpp = true;
    if (hasAnyImport(pe, {"LIBSTDC++-6.DLL", "MSVCP140.DLL", "LIBC++"})) cpp = true;
    if (cpp) langs.insert("C++");

    if (tc.family == "Delphi (Object Pascal)" || tc.family == "Free Pascal (FPC)")
        langs.insert("Object Pascal");
    if (tc.family == "Visual Basic") langs.insert("Visual Basic");
    if (tc.family == ".NET") langs.insert("C#/IL");
    if (tc.family == "Go") langs.insert("Go");
    if (tc.family == "Rust") langs.insert("Rust");

    if (langs.empty()) langs.insert("C (varsayim: C++ isareti yok)");
    return std::vector<std::string>(langs.begin(), langs.end());
}

static std::string timeToUtcStr(uint32_t stamp) {
    time_t t = time_t(stamp);
    struct tm* gm = gmtime(&t);
    if (!gm) return "(gecersiz)";
    char b[64];
    strftime(b, sizeof(b), "%Y-%m-%d %H:%M:%S UTC", gm);
    return b;
}

void packerDetectExt(const PeInfo& pe, const StringIndex& si, PackerInfo& p); // PackerDetect.cpp



bool runAnalysis(const std::string& path, AnalysisResult& r) {
    r = AnalysisResult();
    r.filePath = path;
    // dosya adi
    size_t p = path.find_last_of("/\\");
    r.fileName = p == std::string::npos ? path : path.substr(p + 1);
    if (!r.pe.loadAndParse(path)) {
        r.error = "Dosya okunamadi ya da PE imzasi gecersiz: " + path;
        return false;
    }
    r.ok = true;
    r.pe.fileSize = r.pe.buffer().size();

    // hashler
    const uint8_t* d = r.pe.buffer().data();
    size_t n = r.pe.buffer().size();
    r.md5 = md5Hex(d, n);
    r.sha1 = sha1Hex(d, n);
    r.sha256 = sha256Hex(d, n);
    r.crc32Val = crc32(d, n);
    // self-detection bayragi (detectPacker icin de)
    bool isSelf = false;
    {
        char sigbuf[sizeof(kSelfSig)];
        for (size_t i = 0; i < sizeof(kSelfSig); ++i) sigbuf[i] = kSelfSig[i];
        const auto& fb = r.pe.buffer();
        isSelf = fb.size() >= sizeof(kSelfSig) - 1 &&
                 std::search(fb.begin(), fb.end(), sigbuf, sigbuf + sizeof(kSelfSig) - 1) != fb.end();
    }
    StringIndex si = collectStrings(r.pe);
    r.compiler = detectCompiler(r.pe, si, r.secondary);
    r.languages = detectLanguages(r.pe, si, r.compiler);
    ConvAnalysis conv = analyzeCallConvs(r.pe);
    r.callConvs = std::move(conv.items);
    r.convSummary = std::move(conv.summary);
    r.convOverall = conv.overall;
    r.convOverallTr = conv.overallTr;
    r.features = detectFeatures(r.pe, si, r.compiler, conv);
    r.packer = detectPacker(r.pe, si, isSelf);
    if (!isSelf) packerDetectExt(r.pe, si, r.packer);   // MVPALGORITHM: genisletilmis packer DB
    // bos family fallback (bilinmeyen toolchain)
    if (r.compiler.family.empty()) {
        r.compiler.family = "Bilinmiyor (C/C++ benzeri)";
        r.compiler.product = "Bilinmeyen derleyici (C/C++ benzeri duzen)";
        r.compiler.confidence = 0;
        r.compiler.trWhy = "Bilinen derleyici imzasi bulunamadi; PE duzeni C/C++ benzeri.";
    }

    // ---- MVPALGORITHM: evrensel TLS callback tespiti (56 algoritma) ----
    tls::analyzeStatic(r.pe, r.tls);
    // derleyici ailesini TLS ozete de yaz (rapor icin)
    if (r.tls.tlsLayoutFamily.empty() || r.tls.tlsLayoutFamily == "Genel (belirgin imza yok)") {
        r.tls.tlsLayoutFamily = r.compiler.family;
    }
    (void)timeToUtcStr;
    return true;
}

} // namespace pedetect
