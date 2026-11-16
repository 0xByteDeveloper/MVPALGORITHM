// ============================================================================
//  MVPALGORITHM - TlsAlgoPacker.cpp
//  Packer / obfuskator-ozel TLS davranis algoritmalari: P01..P12
//
//  Gercek davranis bilgisi (2026 itibariyla):
//   - VMProtect: TLS dizinini KORUR; callback'leri .vmp bolumune tasir/korur
//   - Themida/WinLicense: TLS'i kendi init'ine alir; dizini kesebilir (Size=0)
//   - UPX: TLS dizinini daraltilmis tutar; callback UPX1 icindeki aciciye gider
//   - Enigma: .enigma1/.enigma2; TLS korunur, dizi .enigma bolgesine gider
//   - ASPack: .aspack/.adata; TLS korunur, stub'a baglanir
//   - MPRESS: MPRESS1/MPRESS2; TLS korunur
// ============================================================================
#include "TlsInternal.h"
#include <cstdio>
#include <cstring>
#include <algorithm>

namespace tls {

using pedetect::PeInfo;

static std::string sectionNamesLower(const PeInfo& pe) {
    std::string s;
    for (const auto& sec : pe.sections) s += toLowerS(sec.name) + ";";
    return s;
}
static std::string stringBlob(const PeInfo& pe) {
    std::string s;
    for (const auto& ss : quickStrings(pe, 5, 2048)) { s += ss.s; s += '\n'; }
    return toLowerS(s);
}
static int highEntropyExecSections(const PeInfo& pe, double th = 7.4) {
    int n = 0;
    for (const auto& s : pe.sections)
        if ((s.characteristics & SEC_MEM_EXEC) && s.entropy > th) n++;
    return n;
}
static bool arrayPointsInto(const TlsAnalysis& t, const char* secSub) {
    if (t.callbackArrayVA == 0) return false;
    // dizinin kendisi hangi bolumde
    uint32_t arrRva = 0xFFFFFFFFu;
    if (t.callbackArrayVA >= t.directoryPresent ? 1 : 1) {
        // callbackArrayVA mutlak VA; pe lazim - cagirmayan yerde kullanma
        return false;
    }
    (void)arrRva;
    return false;
}
static bool callbacksInto(const PeInfo& pe, const TlsAnalysis& t, const char* secSub) {
    if (t.callbacks.empty()) return false;
    int in = 0;
    for (const auto& c : t.callbacks)
        if (containsS(toLowerS(c.section), secSub)) in++;
    return in > 0;
}

void tlsPackerLayouts(const PeInfo& pe, TlsAnalysis& t) {
    char b[384];
    const std::string secs = sectionNamesLower(pe);
    const std::string strs = stringBlob(pe);
    bool dir = t.directoryPresent;
    bool tlsFound = t.tlsDetected;

    // ---------------- P01: Themida / WinLicense ----------------
    {
        bool themida = secs.find(".themida") != std::string::npos ||
                       strs.find("themida") != std::string::npos ||
                       strs.find("winlicense") != std::string::npos;
        // Themida 3.x: random bolum adlari + cok yuksek entropi + EP bolum sonu
        bool themida3Like = highEntropyExecSections(pe, 7.6) >= 2 &&
                            pe.dirSize[1] < 4096 && // importlar iskelet
                            pe.overlaySize > 0;
        bool size0PackedPattern = dir && t.directorySizeZero && t.packedCallbackRegion;
        if (themida || themida3Like || size0PackedPattern) {
            if (themida && dir && t.directorySizeZero) {
                snprintf(b, sizeof(b), "Themida/WinLicense: TLS dizini KESIK (Size=0) + yuksek entropili bolumler: "
                                       "callback'ler Themida init zincirinden cagrilacak; dizin yuzeyde bos.");
                pushFinding(t, "P01", true, 90, b);
            } else if (dir && (callbacksInto(pe, t, "themida") || callbacksInto(pe, t, ".nsp") ||
                        t.packedCallbackRegion)) {
                snprintf(b, sizeof(b), "Themida: callback(ler) sarmalanmis bolum icinde (%d callback, yuksek entropi); "
                                       "gercek init Themida VM'sinde.", t.callbackCount);
                pushFinding(t, "P01", true, 85, b);
            } else if (dir && t.directorySizeZero && t.packedCallbackRegion) {
                snprintf(b, sizeof(b), "Themida benzeri desen: KESIK TLS dizini (Size=0) + sarmalanmis callback bolgesi + yuksek entropili koruma bolumleri.");
                pushFinding(t, "P01", true, 70, b);
            } else if (tlsFound) {
                snprintf(b, sizeof(b), "Themida benzeri koruma + TLS kaniti; dizin %s.", dir ? "korunmus" : "silinmis (E04 gizli TLS)");
                pushFinding(t, "P01", true, 65, b);
            } else {
                snprintf(b, sizeof(b), "Themida benzeri koruma; TLS dizini yok: Themida TLS'i tamamen kendi init'ine almis olabilir (statik gorunmez).");
                pushFinding(t, "P01", true, 50, b);
            }
        }
    }

    // ---------------- P02: VMProtect ----------------
    {
        bool vmp = secs.find(".vmp") != std::string::npos ||
                   strs.find("vmprotect") != std::string::npos;
        if (vmp) {
            if (dir && (callbacksInto(pe, t, ".vmp") || t.packedCallbackRegion)) {
                snprintf(b, sizeof(b), "VMProtect: TLS callback(leri) .vmp bolumunde (korunmus); dizin korunuyor, "
                                       "%d callback VM init yolundan cagrilir. VMProtect 'TLS callbacks' islemesi: koruma seceneginize gore.", t.callbackCount);
                pushFinding(t, "P02", true, 90, b);
            } else if (dir) {
                snprintf(b, sizeof(b), "VMProtect: TLS dizin korunmus (%d callback, .vmp disinda); VMProtect yerel callback'leri birebir cagirir.", t.callbackCount);
                pushFinding(t, "P02", true, 75, b);
            } else if (tlsFound) {
                snprintf(b, sizeof(b), "VMProtect + gizli TLS kaniti (dizin silinmis): S04/S05/S06 toparlanandan cagrilacak.");
                pushFinding(t, "P02", true, 60, b);
            } else {
                snprintf(b, sizeof(b), "VMProtect imzali; TLS dizini yok (VMProtect opsiyonel TLS islemedigini gosterir).");
                pushFinding(t, "P02", true, 45, b);
            }
        }
    }

    // ---------------- P03: UPX ----------------
    {
        bool upx = secs.find("upx") != std::string::npos ||
                   strs.find("upx!") != std::string::npos ||
                   strs.find("$info: this file is packed with the upx") != std::string::npos;
        if (upx) {
            if (dir && callbacksInto(pe, t, "upx")) {
                snprintf(b, sizeof(b), "UPX: TLS dizini korunmus ama callback UPX1 icindeki aciciye yonlenmis; "
                                       "orijinal TLS calisma aninda UPX stub'i tarafindan kurulur.");
                pushFinding(t, "P03", true, 85, b);
            } else if (dir) {
                snprintf(b, sizeof(b), "UPX + TLS dizin: callback dizisi %d adet; UPX 3.96+ TLS alanini tasir (orijinal sayi sifirlanmis olabilir).", t.callbackCount);
                pushFinding(t, "P03", true, 70, b);
            } else {
                snprintf(b, sizeof(b), "UPX; TLS dizini acilmis dosyada gorunecek (sarmali dosyada UPX 2.x TLS'i sifirliyor olabilir).");
                pushFinding(t, "P03", true, 45, b);
            }
        }
    }

    // ---------------- P04: Enigma ----------------
    {
        bool enigma = secs.find(".enigma") != std::string::npos ||
                      strs.find("enigma protector") != std::string::npos;
        if (enigma) {
            snprintf(b, sizeof(b), "Enigma Protector: TLS %s; callback'ler Enigma init yolundan; .enigma1/.enigma2 bolumleri kanit.",
                     dir ? "dizin korunmus" : "dizin silinmis");
            pushFinding(t, "P04", true, dir ? 85 : 55, b);
        }
    }

    // ---------------- P05: ASPack ----------------
    {
        bool aspack = secs.find(".aspack") != std::string::npos ||
                      secs.find(".adata") != std::string::npos ||
                      strs.find("aspack") != std::string::npos;
        if (aspack) {
            snprintf(b, sizeof(b), "ASPack: TLS dizini %s; callback'ler stub'a baglanmis olabilir (import sayisi iskelet).",
                     dir ? "korunmus" : "yok");
            pushFinding(t, "P05", true, dir ? 80 : 50, b);
        }
    }

    // ---------------- P06: MPRESS ----------------
    {
        bool mpress = secs.find("mpress") != std::string::npos;
        if (mpress) {
            snprintf(b, sizeof(b), "MPRESS: MPRESS1/MPRESS2 bolumleri; TLS dizini %s, callback'ler acici icinde.",
                     dir ? "korunmus" : "yok");
            pushFinding(t, "P06", true, dir ? 80 : 50, b);
        }
    }

    // ---------------- P07: PECompact ----------------
    {
        bool pec = secs.find(".pec") != std::string::npos || secs.find("pec1") != std::string::npos ||
                   secs.find("pec2") != std::string::npos || strs.find("pecompact") != std::string::npos;
        if (pec) {
            snprintf(b, sizeof(b), "PECompact 2.x: TLS acici icinde islenir; dizin %s.", dir ? "korunmus" : "silinmis");
            pushFinding(t, "P07", true, dir ? 80 : 50, b);
        }
    }

    // ---------------- P08: Obsidium ----------------
    {
        bool obs = secs.find("obsid") != std::string::npos ||
                   strs.find("obsidium") != std::string::npos;
        if (obs) {
            snprintf(b, sizeof(b), "Obsidium: TLS callback'leri kendi init'ine; dizin %s (gizlenmis olabilir -> S05/S06 ile toparlanir).",
                     dir ? "var" : "yok");
            pushFinding(t, "P08", true, dir ? 75 : 55, b);
        }
    }

    // ---------------- P09: genel packer + TLS ----------------
    {
        int hi = highEntropyExecSections(pe, 7.4);
        int execCount = 0;
        for (const auto& s : pe.sections) if (s.characteristics & SEC_MEM_EXEC) execCount++;
        bool genericPacked = execCount > 0 && hi == execCount && hi <= 3 && pe.overlaySize > 0;
        if (genericPacked && !dir && tlsFound) {
            snprintf(b, sizeof(b), "Tanimlanmayan packer (tum exec bolumler ent>7.4) + gizli TLS kanitlari: callback'ler acilma aninda uretilecek.");
            pushFinding(t, "P09", true, 60, b);
        } else if (genericPacked && dir && t.packedCallbackRegion) {
            snprintf(b, sizeof(b), "Tanimlanmayan packer + callback sarmalanmis bolgede: TLS packer icinde (cagri sirasi acilma sonrasi).");
            pushFinding(t, "P09", true, 65, b);
        }
    }

    // ---------------- P10: ticari koruma (PE-Armor/StarForce) ----------------
    {
        bool armor = secs.find(".armor") != std::string::npos ||
                     strs.find("pe-armor") != std::string::npos ||
                     secs.find(".sf") != std::string::npos ||
                     strs.find("starforce") != std::string::npos;
        if (armor) {
            snprintf(b, sizeof(b), "Ticari koruma (PE-Armor/StarForce tarzi): TLS kendi init zincirinde; dizin %s.",
                     dir ? "korunmus" : "silinmis");
            pushFinding(t, "P10", true, dir ? 75 : 55, b);
        }
    }

    // ---------------- P11: .NET obfuskatorlari ----------------
    {
        bool comDir = pe.dirRVA[14] != 0;
        bool obf = strs.find("confuser") != std::string::npos ||
                   strs.find("netreactor") != std::string::npos ||
                   strs.find("smartassembly") != std::string::npos;
        if (comDir && obf) {
            snprintf(b, sizeof(b), ".NET obfuskator katmani (ConfuserEx/Reactor tarzi): saf IL'de TLS yok; mixed + native stub + TLS dizini birlesimi analiz edilir.");
            pushFinding(t, "P11", true, 60, b);
        }
    }

    // ---------------- P12: ozel loader / dizin-disi TLS ----------------
    {
        if (!dir && tlsFound && t.callbackArrayResolved) {
            snprintf(b, sizeof(b), "Dizin-disi TLS: DataDirectory[9] bos ama callback dizisi bulundu (S04/S05): ozel loader kendi callback mekanizmasini kuruyor.");
            pushFinding(t, "P12", true, 65, b);
        }
        if (dir && t.arrayVaOutsideImage && !t.callbackArrayResolved) {
            snprintf(b, sizeof(b), "Callback dizisi goruntu disinda: ozel loader/injector bagimli duzen (S14) - packer ya da loader kit.");
            pushFinding(t, "P12", true, 60, b);
        }
    }

    // ---- packer + TLS ozet karari ----
    if (tlsFound && (t.packedCallbackRegion || t.directorySizeZero)) {
        // cakisan bulgulari birlikte raporla
        pushFinding(t, "P09", true, 55, "TLS + sarmalanma kanitlari birlikte: statik analist icin 'TLS acilma aninda gerceklesir' karari.");
    }
}

} // namespace tls
