// ============================================================================
//  MVPALGORITHM - PackerDetect.cpp
//  Gelistirilmis packer / obfuskator / protector imza veritabani
//  PeDetect'in temel detectPacker'ini genisletir: ~25 aile, coklu kanit
// ============================================================================
#include "../core/Analysis.h"
#include "../core/StringIndex.h"
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <set>

namespace pedetect {

namespace {
    std::string toLowerX(std::string s) {
        for (auto& c : s) if (c >= 'A' && c <= 'Z') c += 32;
        return s;
    }
    bool containsX(const std::string& h, const std::string& n) { return h.find(n) != std::string::npos; }

    struct PackerSig {
        const char* name;
        const char* sectionNeedles;  // ';' ile ayrilmis bolum adlari (kucuk harf)
        const char* stringNeedles;   // ';' ile ayrilmis dize imzalari (kucuk harf)
        const char* importNeedles;   // ';' ile ayrilmis dll adlari (kucuk harf)
        const char* trDetail;
    };

    const PackerSig kPackerSigs[] = {
        {"UPX",            "upx0;upx1;upx2",                  "upx!;$info: this file is packed with the upx;upx -> ", "", "UPX0/UPX1/UPX2 bolumleri veya UPX! imzasi"},
        {"MPRESS",         "mpress1;mpress2;.mpress1;.mpress2", "mpress1;mpress2;mpress1.\x16", "", "MPRESS1/MPRESS2 bolumleri"},
        {"ASPack",         ".aspack;.adata",                  "aspack", "", ".aspack/.adata bolumleri"},
        {"Themida",        ".themida;.winlice",               "themida;winlicense", "", "Themida/WinLicense bolumleri veya dizesi"},
        {"VMProtect",      ".vmp;.vmp0;.vmp1;.vmp2",          "vmprotect", "", ".vmp* bolumleri (VMProtect 1.x-3.x)"},
        {"Enigma Protector",".enigma1;.enigma2",              "enigma protector;enigma protector v", "", ".enigma1/.enigma2 bolumleri"},
        {"PECompact",      ".pec1;.pec2;pec1;pec2;.pec",      "pecompact", "", "PECompact 2.x bolumleri"},
        {"Obsidium",       ".obsid;.obsidium",                "obsidium", "", "Obsidium bolumleri/dizesi"},
        {"PE-Armor",       ".armor",                          "pe-armor", "", "PE-Armor koruma bolumu"},
        {"StarForce",      ".sf0;.sf1;.sfc",                  "starforce", "", "StarForce koruma"},
        {"MoleBox",        "molebox",                         "molebox", "", "MoleBox paketleyici"},
        {"PEBundle",       "pebundle",                        "pebundle", "", "PEBundle"},
        {"Neolite",        ".neolit;.neolite",                "neolite", "", "Neolite"},
        {"Shrinker",       ".shrink1",                        "shrinker", "", "Shrinker"},
        {"Mew",            "mew;\\.mew",                      "mew 11", "", "MEW packer"},
        {"FSG",            "fsg",                             "", "", "FSG packer bolumu"},
        {"Petite",         ".petite;.petite2",                "petite", "", "Petite"},
        {"UPX AME/Modded", ".upx;.upxc",                      "", "", "UPX modded bolumleri"},
        {"Safengine",      ".sedata;.sehk",                   "safengine;shielden", "", "Safengine Shielden"},
        {"Execryptor",     ".exph",                           "execryptor", "", "EXECryptor"},
        {"PELock",         ".plock",                          "pelock", "", "PELock"},
        {"NsPack",         ".nsp0;.nsp1;.nspack",             "nspack", "", "NsPack / NetStart Pack"},
        {"JiaJia",         ".jjwxb",                          "jjwxb", "", "JiaJia / BitGuard"},
        {"ZProtect",       ".zprotect",                       "zprotect", "", "ZProtect"},
        {"Code Virtualizer",".cvhook;.cvtext",                "code virtualizer;oreans", "", "Oreans Code Virtualizer/Themida ailesi"},
        {"Denuvo",         ".denovo;.denuvo",                 "denuvo", "", "Denuvo tabanli koruma"},
    };

    // yuksek entropi + iskelet import => genel packer suphesi
    bool genericPackedHeuristic(const PeInfo& pe, double overallEntropy, std::string& why) {
        int execSec = 0, highExec = 0;
        for (const auto& s : pe.sections) {
            if (s.characteristics & SEC_MEM_EXEC) {
                execSec++;
                if (s.entropy > 7.4) highExec++;
            }
        }
        int importCount = 0;
        for (const auto& i : pe.imports) importCount += (int)i.functions.size();
        bool smallImports = importCount <= 12;
        if (execSec >= 1 && highExec == execSec && highExec <= 4 && overallEntropy > 7.2) {
            why = "tum exec bolumler yuksek entropili" +
                  std::string(smallImports ? " + importlar iskelet" : "");
            return true;
        }
        return false;
    }
}

void packerDetectExt(const PeInfo& pe, const StringIndex& si, PackerInfo& p) {
    std::string secNames, strBlob;
    for (const auto& s : pe.sections) secNames += toLowerX(s.name) + ";";
    for (const auto& s : si.raw) {
        if (strBlob.size() > (4u << 20)) break;
        strBlob += toLowerX(s);
        strBlob += "\n";
    }
    std::string impNames;
    for (const auto& i : pe.imports) impNames += toLowerX(i.dll) + ";";

    // kanit tabanli eslesme (SKORLU: ilk vuran degil, en guclu kanit kazanir)
    // bolum kaniti (3) > import kaniti (2) > dize kaniti (1)
    const PackerSig* best = nullptr;
    int bestScore = 0;
    bool bestSec = false, bestStr = false, bestImp = false;
    for (const auto& sig : kPackerSigs) {
        bool secHit = false, strHit = false, impHit = false;
        // bolumler
        {
            std::string needles = toLowerX(sig.sectionNeedles);
            size_t st = 0;
            while (st < needles.size()) {
                size_t en = needles.find(';', st);
                std::string n = needles.substr(st, en == std::string::npos ? std::string::npos : en - st);
                if (!n.empty() && containsX(secNames, n)) { secHit = true; break; }
                if (en == std::string::npos) break;
                st = en + 1;
            }
        }
        // dize imzalari
        {
            std::string needles = toLowerX(sig.stringNeedles);
            size_t st = 0;
            while (st < needles.size()) {
                size_t en = needles.find(';', st);
                std::string n = needles.substr(st, en == std::string::npos ? std::string::npos : en - st);
                if (!n.empty() && si.anyContains(n)) { strHit = true; break; }
                if (en == std::string::npos) break;
                st = en + 1;
            }
        }
        // importlar
        {
            std::string needles = toLowerX(sig.importNeedles);
            size_t st = 0;
            while (st < needles.size()) {
                size_t en = needles.find(';', st);
                std::string n = needles.substr(st, en == std::string::npos ? std::string::npos : en - st);
                if (!n.empty() && containsX(impNames, n)) { impHit = true; break; }
                if (en == std::string::npos) break;
                st = en + 1;
            }
        }
        if (secHit || strHit || impHit) {
            int score = (secHit ? 3 : 0) + (impHit ? 2 : 0) + (strHit ? 1 : 0);
            if (score > bestScore) {
                bestScore = score;
                best = &sig;
                bestSec = secHit; bestStr = strHit; bestImp = impHit;
            }
        }
    }
    if (best) {
        p.packed = true;
        p.name = best->name;
        p.detail = best->trDetail;
        if (bestSec && bestStr) p.detail += " (bolum + dize kanitlari)";
        else if (bestSec)       p.detail += " (bolum kaniti)";
        else if (bestImp)       p.detail += " (import kaniti)";
        else if (bestStr)       p.detail += " (dize kaniti)";
        return;
    }

    // genel suphe
    std::string why;
    if (genericPackedHeuristic(pe, p.overallEntropy, why)) {
        p.packed = true;
        p.name = "Unknown packer (suspect)";
        p.detail = why;
        return;
    }

    // overlay + import iskeleti kombinasyonu (hafif suphe)
    int importCount = 0;
    for (const auto& i : pe.imports) importCount += (int)i.functions.size();
    if (pe.overlaySize > 1024 && importCount <= 3 && p.overallEntropy > 6.8) {
        p.packed = true;
        p.name = "Suspect (overlay + iskelet import)";
        p.detail = "buyuk overlay + az import + artan entropi: hafif sarmalama suphesi";
    }
}

} // namespace pedetect
