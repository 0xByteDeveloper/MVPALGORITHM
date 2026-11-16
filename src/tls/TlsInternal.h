// ============================================================================
//  MVPALGORITHM - TlsInternal.h (dahili arayuz; TlsEngine.cpp tarafindan cagrılır)
// ============================================================================
#pragma once
#include "TlsEngine.h"

namespace tls {

// --- ortak dize yardimcilari (TlsEngine.cpp'de tanimli) ---
std::string hexBytes(const uint8_t* p, size_t n);
std::string toLowerS(std::string s);
bool containsS(const std::string& hay, const std::string& needle);

// --- ortak arka plan bulgu ekleyici ---
// (TlsEngine.cpp'de tanimli addFinding'ın niteliksiz surumu: TU'lar arası)
Finding& pushFinding(TlsAnalysis& t, const char* id, bool fired,
                     double conf, const std::string& detail);

// --- algoritma gruplari ---
void tlsStaticCore(const pedetect::PeInfo& pe, TlsAnalysis& t);   // S01,S02,S03,S06,S07,S13,S15,S16,S17
void tlsSectionScan (const pedetect::PeInfo& pe, TlsAnalysis& t); // S04,S05,S08,S18,E02
void tlsCodeScan    (const pedetect::PeInfo& pe, TlsAnalysis& t); // S09,S10,E07
void tlsAntiAnalysis(const pedetect::PeInfo& pe, TlsAnalysis& t); // S11,S12,S14,E01,E03,E04,E05,E06,E08
void tlsCompilerLayouts(const pedetect::PeInfo& pe, TlsAnalysis& t); // C01..C12
void tlsPackerLayouts  (const pedetect::PeInfo& pe, TlsAnalysis& t); // P01..P12

// --- paylasilan icsel yardimcilar ---
struct TlsStruct {
    bool     ok = false;
    bool     inHeaderSlack = false;   // hedef bolume dusmuyor
    uint64_t startRaw   = 0;          // alan degerleri HAM (VA oldugu varsayimi)
    uint64_t endRaw     = 0;
    uint64_t indexAddr  = 0;
    uint64_t callbacks  = 0;
    uint32_t chars      = 0;
    uint32_t fileOffsetOfStruct = 0;
};

// TLS yapisini RVA'dan okur (32/64 otomatik) - S01/S02
bool readTlsStruct(const pedetect::PeInfo& pe, uint32_t tlsRva, TlsStruct& s);

// belirtilen VA/RVA degerinin goruntu icinde 'isaretci' olarak yorumlanip
// yorumlanamayacagini (imageBase + rva haritasina) kontrol eder
uint32_t vaToRva(const pedetect::PeInfo& pe, uint64_t va, uint64_t imageBase);

// callback dizisini bir RVA'dan gez: count doldurur, sorun detaylari doner
struct ArrayWalkResult {
    bool   ok = false;
    int    count = 0;
    std::vector<CallbackEntry> entries;
    std::string problem;   // okunamadi/limit asimi...
};
ArrayWalkResult walkCallbackArray(const pedetect::PeInfo& pe, uint64_t arrayVA,
                                  uint64_t imageBase, int maxCount = 64);

// bir RVA'nin bolum adi + ozellikleri
struct SecLoc { std::string name; bool exec=false; bool writable=false; bool hasRaw=false; double entropy=0; };
SecLoc locateRva(const pedetect::PeInfo& pe, uint32_t rva);

// prolog bayt sinifi (S11/M05)
enum PrologKind { PK_UNKNOWN, PK_CODE, PK_THUNK, PK_DATA, PK_RET_ONLY };
PrologKind classifyProlog(const uint8_t* p, size_t n, bool is64);

// string tarama (C/P algoritmalari icin): pe.buffer() uzerinde ASCII dize listesi
struct SimpleString { size_t off; std::string s; };
std::vector<SimpleString> quickStrings(const pedetect::PeInfo& pe, size_t minLen = 5, size_t cap = 4096);

// Rich/derleyici bilgisinden sade aile adi
std::string compilerFamilyFromPe(const pedetect::PeInfo& pe);

} // namespace tls
