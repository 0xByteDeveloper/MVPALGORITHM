// ============================================================================
// PeDetect MVP - analiz sonuc modeli
// ============================================================================
#pragma once
#include <string>
#include <vector>
#include <map>
#include "../pe/PeFile.h"
#include "../tls/TlsEngine.h"

namespace pedetect {

// derleyici/toolchain tespit sonucu
struct ToolchainGuess {
    std::string family;     // "MSVC", "MinGW GCC", "Clang", "Delphi", "FPC", ...
    std::string product;    // insan okunur: "Microsoft Visual C++ (VS 2019 16.x)"
    std::string version;    // "19.29.30133" veya "13.2.0"
    double      confidence = 0; // 0..100
    std::vector<std::string> evidence; // EN kanitlar
    std::string trWhy;      // TR aciklama
};

// disassembly yapisini etkileyen ozellik
struct Feature {
    std::string id;        // makine okunur kimlik (JSON icin)
    std::string label;     // EN etiket
    std::string value;     // EN deger
    std::string trNote;    // TR aciklama
    std::string category;  // Security | Optimization | Exception | Runtime | Debug | Misc
};

// cagri convention kaydi (fonksiyon basina)
struct CallConvItem {
    std::string function;
    uint16_t    ordinal = 0;
    std::string decoration; // dekorlu isim
    std::string conv;       // cdecl | stdcall | fastcall | thiscall | msvc-x64 | register-pascal
    std::string trConv;     // TR aciklama
    std::string method;     // decoration | body (ret N) | both | default
    std::string note;
};

struct PackerInfo {
    bool        packed = false;
    std::string name;         // UPX, MPRESS...
    std::string detail;
    double      overallEntropy = 0.0;
    std::vector<std::pair<std::string, double>> sectionEntropy;
};

struct AnalysisResult {
    std::string filePath;
    std::string fileName;

    PeInfo pe;

    ToolchainGuess compiler;
    std::vector<ToolchainGuess> secondary;   // ikincil isaretler

    std::vector<std::string> languages;      // C, C++, Pascal, Go, C#/IL...

    std::vector<Feature> features;

    std::vector<CallConvItem> callConvs;
    std::map<std::string, int> convSummary;
    std::string convOverall;                 // genel degerlendirme EN
    std::string convOverallTr;               // genel degerlendirme TR

    PackerInfo packer;

    // ---- MVPALGORITHM: evrensel TLS callback tespiti (36 algoritma) ----
    tls::TlsAnalysis tls;

    // hash'ler
    std::string md5, sha1, sha256;
    uint32_t    crc32Val = 0;

    // misliler
    bool ok = false;
    std::string error;
};

} // namespace pedetect

namespace pedetect {
// tam analiz: dosyayi ac, parse et, tespit et
bool runAnalysis(const std::string& path, AnalysisResult& r);
} // namespace pedetect
