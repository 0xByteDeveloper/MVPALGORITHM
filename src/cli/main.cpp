// ============================================================================
//  MVPALGORITHM - CLI
//  Evrensel TLS callback tespiti + derleyici/packer tespiti + loader emulasyonu
//
//  Kullanim:
//    MVPALGORITHM_CLI <dosya>              tam analiz (metin rapor)
//    MVPALGORITHM_CLI <dosya> --json       makine-okunur JSON
//    MVPALGORITHM_CLI <dosya> --tls-only   yalnizca TLS bolumu (kisa)
//    MVPALGORITHM_CLI <dosya> --map        Windows: bellek map + M01..M06 algoritmalari
//    MVPALGORITHM_CLI <dosya> --dump out.bin  mapped goruntuyu dump et (Windows)
//    MVPALGORITHM_CLI <dosya> --html out.html  dosyaya HTML rapor
//    MVPALGORITHM_CLI --algos              36 algoritma tablosunu yaz
// ============================================================================
#include <cstdio>
#include <cstring>
#include <string>
#include "../core/Analysis.h"
#include "../core/Reporter.h"
#include "../tls/TlsEngine.h"

#ifdef _WIN32
#include <windows.h>
#include "../loader/PEManualMapper.h"
static void setupConsole() {
    SetConsoleOutputCP(65001);
}
#else
static void setupConsole() {}
#endif

static void printAlgoTable() {
    printf("MVPALGORITHM - %d TLS tespit algoritmasi\n", tls::kAlgorithmCount);
    printf("%-4s %-30s %-14s %s\n", "ID", "AD", "KATEGORI", "ACIKLAMA");
    for (int i = 0; i < tls::kAlgorithmCount; ++i) {
        const auto& a = tls::kAlgorithms[i];
        printf("%-4s %-30s %-14s %s\n", a.id, a.name, a.category, a.desc);
    }
}

int main(int argc, char** argv) {
    setupConsole();
    if (argc < 2) {
        fprintf(stderr,
            "MVPALGORITHM v1.0 - Evrensel TLS Callback Tespit Motoru\n"
            "  (PeDetect + i4MConsoleLoader birlesimi)\n\n"
            "Kullanim: %s <dosya.exe|dll> [secenekler]\n"
            "  --json       makine-okunur JSON rapor\n"
            "  --tls-only   yalnizca TLS bolumu (kisa rapor)\n"
            "  --map        bellek map + M01..M06 bellek algoritmalari (Windows)\n"
            "  --dump <f>   mapped goruntuyu dump et (Windows)\n"
            "  --html <f>   HTML rapor kaydet\n"
            "  --out <f>    metin raporu kaydet\n"
            "  --algos      36 algoritma tablosunu yaz\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "--algos") == 0) { printAlgoTable(); return 0; }

    const char* path = nullptr;
    const char* dumpPath = nullptr;
    const char* htmlPath = nullptr;
    const char* outPath = nullptr;
    bool json = false, tlsOnly = false, doMap = false;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--json")) json = true;
        else if (!strcmp(argv[i], "--tls-only")) tlsOnly = true;
        else if (!strcmp(argv[i], "--map")) doMap = true;
        else if (!strcmp(argv[i], "--dump") && i + 1 < argc) dumpPath = argv[++i];
        else if (!strcmp(argv[i], "--html") && i + 1 < argc) htmlPath = argv[++i];
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) outPath = argv[++i];
        else path = argv[i];
    }
    if (!path) { fprintf(stderr, "Hata: dosya yolu eksik\n"); return 2; }

    pedetect::AnalysisResult r;
    if (!pedetect::runAnalysis(path, r)) {
        if (json)
            printf("{\"ok\": false, \"error\": \"%s\"}\n", pedetect::jsonEscape(r.error).c_str());
        else
            fprintf(stderr, "Hata: %s\n", r.error.c_str());
        return 1;
    }

#ifdef _WIN32
    // ---- i4M entegrasyonu: bellek map + M algoritmalari ----
    if (doMap) {
        PEManualMapper mapper;
        auto res = mapper.MapFileA(path);
        if (res.success) {
            printf("\n=== BELLEK MAP (i4M PEManualMapper entegrasyonu) ===\n");
            res.PrintLog();
            // M01..M06: mapped TLS dogrulama
            tls::analyzeMapped(r.pe, r.tls, res.base, res.preferredBase, res.delta,
                               res.wasRelocated, (uint32_t)res.imageSize, r.tls);
            // etiketleri güncelle (M bulgulari sonradan eklendi)
            printf("\n=== M-ALGORITMALARI (BELLEK) ===\n");
            for (const auto& f : r.tls.findings)
                if (f.fired && f.algoId.size() && f.algoId[0] == 'M')
                    printf("  [%s] %s (%.0f%%): %s\n", f.algoId.c_str(), f.algoName.c_str(),
                           f.confidence, f.detail.c_str());
            if (dumpPath && res.base) {
                FILE* fp = fopen(dumpPath, "wb");
                if (fp) { fwrite(res.base, 1, res.imageSize, fp); fclose(fp);
                    printf("Dump kaydedildi: %s (%llu bayt)\n", dumpPath, (unsigned long long)res.imageSize); }
            }
            PEManualMapper::Unmap(res);
        } else {
            fprintf(stderr, "Map basarisiz: %s\n", res.error.c_str());
        }
    }
#endif

    std::string out = json ? pedetect::makeJsonReport(r)
                           : pedetect::makeTextReport(r);
    if (tlsOnly && !json) {
        // yalnizca TLS bolumunu yaz
        size_t p = out.find("TLS CALLBACK ANALYSIS");
        if (p != std::string::npos) {
            std::string tail = out.substr(p);
            fputs(tail.c_str(), stdout);
        } else {
            fputs(out.c_str(), stdout);
        }
    } else {
        fputs(out.c_str(), stdout);
    }

    if (htmlPath) {
        std::string html = pedetect::makeHtmlReport(r);
        FILE* fp = fopen(htmlPath, "wb");
        if (fp) { fwrite(html.data(), 1, html.size(), fp); fclose(fp);
            printf("HTML rapor: %s\n", htmlPath); }
    }
    if (outPath) {
        FILE* fp = fopen(outPath, "wb");
        if (fp) { fwrite(out.data(), 1, out.size(), fp); fclose(fp); }
    }
    return 0;
}
