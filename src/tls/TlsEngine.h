// ============================================================================
//  MVPALGORITHM - TlsEngine.h
//  Evrensel TLS Callback Tespit Motoru (Universal TLS Callback Detection Engine)
//
//  36 algoritma, 5 kategori:
//    S01..S18  Statik dosya algoritmalari   (dosya gorunumu, platform bagimsiz)
//    C01..C12  Derleyici-ozel duzenler      (MSVC / MinGW / Delphi / FPC / .NET ...)
//    P01..P12  Packer/obfuskator-ozel       (Themida / VMProtect / UPX / Enigma ...)
//    M01..M06  Bellek (mapped) algoritmalari (PEManualMapper entegrasyonu, Windows)
//    E01..E08  Anti-analysis / tuzak        (decoy, gizli TLS, RVA/VA karisikligi)
//
//  Tasarim hedefi: Windows'un gercek loader'i (LdrpProcessTlsData / LdrpHandleTlsData)
//  hangi yollarla TLS callback buluyorsa, packer'larin ve derleyicilerin o yollari
//  nasil degistirdigini TUM varyasyonlariyla yakalamak.
//
//  Platform bagimsiz core: sadece PeInfo + buffer. Windows ozel kisim #ifdef _WIN32.
// ============================================================================
#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include "../pe/PeFile.h"

namespace tls {

// ---- 36 algoritmanin tanim tablosu (raporlar ve HTML icin) -----------------
struct AlgoMeta {
    const char* id;        // "S01", "C05", "P03", "M02", "E04" ...
    const char* name;      // kisa kod adi
    const char* title;     // TR baslik
    const char* category;  // Statik | Derleyici | Packer | Bellek | Anti-Analysis
    const char* desc;      // TR aciklama
};

extern const AlgoMeta kAlgorithms[];
extern const int      kAlgorithmCount;

// ---- Tek bir TLS callback kaydi --------------------------------------------
struct CallbackEntry {
    uint64_t    storedValue    = 0; // dizi icindeki ham deger (VA veya RVA)
    uint64_t    resolvedVA     = 0; // cozumlenen mutlak VA (imageBase + rva)
    uint32_t    rva            = 0;
    std::string section;            // icinde bulundugu bolum
    bool        inExecSection   = false;
    bool        inTlsSection    = false;
    bool        storedAsRva     = false; // RVA/VA karisikligi ile cozuldu
    bool        hasRelocFixup   = false; // relocation girdisi bu slotu duzeltiyor
    bool        prologLikeCode  = false; // govde baytlari kod benzeri
    std::string prologBytes;         // ilk 8 bayt hex (rapor icin)
    std::string note;
};

// ---- Algoritma bulgusu ------------------------------------------------------
struct Finding {
    std::string algoId;
    std::string algoName;
    std::string category;
    bool        fired = false;    // algoritma calisti ve bir sey buldu
    double      confidence = 0;   // 0..100 (bulgunun guveni)
    std::string detail;           // TR detay
};

// ---- Tam TLS analiz sonucu --------------------------------------------------
struct TlsAnalysis {
    bool analyzed = false;

    // --- dizin (directory) durumu ---
    bool     directoryPresent = false;
    uint32_t directoryRva  = 0;
    uint32_t directorySize = 0;
    bool     directorySizeZero = false; // S02: RVA var ama Size=0 (packer kesik yapar)
    bool     structInHeaderSlack = false; // S16: yapi header boslugunda
    bool     structNotInSection  = false;

    // --- IMAGE_TLS_DIRECTORY alanlari (cozulmus) ---
    uint64_t startRawDataAddr    = 0;  // StartAddressOfRawData (VA, cozulmus)
    uint64_t endRawDataAddr      = 0;
    uint64_t indexAddress        = 0;  // AddressOfIndex
    uint64_t callbackArrayStored = 0;  // AddressOfCallBacks (HAM deger)
    uint32_t tlsCharacteristics  = 0;

    // --- callback dizisi ---
    bool     callbackArrayResolved = false;
    uint64_t callbackArrayVA = 0;        // cozumlenen mutlak VA
    bool     resolvedAsRvaFallback = false; // S03: ham deger RVA yorumlandi
    bool     arrayVaOutsideImage = false;  // S14: ham deger goruntu disinda
    int      callbackCount = 0;              // LOADER GORUNUMU (NULL'a kadar okunan)
    int      recoveredCallbackCount = 0;     // E06 kurtarilan (NULL arkasindaki)
    int      suspiciousCallbackCount = 0;
    std::vector<CallbackEntry> callbacks;

    // --- gizli / ikinci dizin ---
    bool     hiddenTls = false;           // E08: dizin yok ama kanit var
    bool     doubleDirectory = false;     // S17: ikinci TLS benzeri yapi
    uint32_t secondDirectoryRva = 0;

    // --- packer/derleyici yerlesim yorumu ---
    std::string tlsLayoutFamily;         // "MSVC" | "MinGW" | "Delphi" | ...
    std::string tlsLayoutDetail;         // TR

    // --- bulgular ---
    std::vector<Finding> findings;
    int firedCount = 0;

    // --- ozet ---
    bool   tlsDetected = false;          // herhangi bir algoritma TLS buldu
    bool   decoySuspected = false;       // E01
    bool   packedCallbackRegion = false; // E03
    bool   dynamicCallbacks = false;     // E02: raw verisi olmayan bolgede callback
    bool   log6Sim = false;              // M06 simülasyon raporu uretildi
    double confidence = 0;               // 0..100 genel guven
    std::string verdictTr;
    std::string verdictEn;
};

// ---- STATIK ANALIZ: dosya gorunumunde tum S/C/P/E algoritmalari -------------
void analyzeStatic(const pedetect::PeInfo& pe, TlsAnalysis& out);

// ---- BELLEK ANALIZI: manual-map sonrasi (yalnizca Windows) ------------------
// mappedBase: goruntunun bellekteki adresi (relocation + import uygulanmis olabilir)
// wasRelocated/delta: map sonuclari; findings TlsAnalysis'e eklenir
#ifdef _WIN32
struct MemoryTlsResult {
    int mappedCallbackCount = 0;
    int relocFixedSlots = 0;
    bool arrayValidInMemory = false;
    std::vector<std::string> log;
};
void analyzeMapped(const pedetect::PeInfo& pe, const TlsAnalysis& staticRes,
                   void* mappedBase, uint64_t imageBase, uint64_t delta,
                   bool wasRelocated, uint32_t imageSize, TlsAnalysis& out);
#endif

// ---- yardimcilar (rapor/HTML icin) ------------------------------------------
const AlgoMeta* findAlgo(const std::string& id);
std::string tlsVerdictTr(const TlsAnalysis& t);
std::string tlsVerdictEn(const TlsAnalysis& t);

} // namespace tls
