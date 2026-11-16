// ============================================================================
//  MVPALGORITHM - CLI
//  Evrensel TLS callback tespiti + derleyici/packer tespit + loader emulasyonu
//
//  Guvenlik kurallari (v1.1):
//    - stdout tamponu KAPALI (setvbuf _IONBF): her satir aninda konsola yazilir.
//      Program nerede cokerse cokin, yazilan bilgi KAYBOLMAZ.
//    - Analiz ve map asamalari SEH (__try/__except) ile korunur: erisim
//      ihlali olursa program sessizce olmez, hatayi RAPOR eder.
//    - Statik rapor --map'ten ONCE yazdirilir.
//
//  Kullanim:
//    MVPALGORITHM_CLI <dosya>              tam analiz (metin rapor)
//    MVPALGORITHM_CLI <dosya> --json       makine-okunur JSON
//    MVPALGORITHM_CLI <dosya> --tls-only   yalnizca TLS bolumu (kisa)
//    MVPALGORITHM_CLI <dosya> --map        Windows: bellek map + M01..M06 algoritmalari
//    MVPALGORITHM_CLI <dosya> --dump out.bin  mapped goruntuyu dump et (Windows)
//    MVPALGORITHM_CLI <dosya> --html out.html  dosyaya HTML rapor
//    MVPALGORITHM_CLI --algos              56 algoritma tablosunu yaz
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
    // Tampon yok: printf her satirda konsola gitsin. Cokme durumunda bile
    // yazilanlar gorunur kalir (onceki surumde bos cikti sorunuydu).
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);
}

// ---- Son sans cokme yakalayici (SEH yerine: x86/x64 ikisinde de calisir) ----
// Erisim ihlali olursa program sessizce olmez; hatayi konsola yazar ve 3 ile cikar.
static LONG WINAPI mvpCrashFilter(EXCEPTION_POINTERS* ep) {
    DWORD code = ep ? ep->ExceptionRecord->ExceptionCode : 0;
    void* addr = (ep && ep->ExceptionRecord) ? ep->ExceptionRecord->ExceptionAddress : nullptr;
    fprintf(stderr,
        "\n[CRASH] Bellek hatasi (exception 0x%08lX @ %p)\n"
        "        Dosya korumali/bozuk olabilir; statik analiz yukarida yazdirildi.\n"
        "        Not: VMP/Themida dosyalarinda M-algoritmalari kisitli calisir.\n",
        (unsigned long)code, addr);
    fflush(stderr); fflush(stdout);
    ExitProcess(3);
    return EXCEPTION_EXECUTE_HANDLER;
}

static void installCrashFilter() {
    SetUnhandledExceptionFilter(mvpCrashFilter);
}

static int runAnalysisGuarded(const char* path, pedetect::AnalysisResult* r) {
    return pedetect::runAnalysis(path, *r) ? 0 : 1;
}
#else
static void setupConsole() {}
static void installCrashFilter() {}
static int runAnalysisGuarded(const char* path, pedetect::AnalysisResult* r) {
    return pedetect::runAnalysis(path, *r) ? 0 : 1;
}
#endif

static void printAlgoTable() {
    printf("MVPALGORITHM - %d TLS tespit algoritmasi\n", tls::kAlgorithmCount);
    printf("%-4s %-30s %-14s %s\n", "ID", "AD", "KATEGORI", "ACIKLAMA");
    for (int i = 0; i < tls::kAlgorithmCount; ++i) {
        const auto& a = tls::kAlgorithms[i];
        printf("%-4s %-30s %-14s %s\n", a.id, a.name, a.category, a.desc);
    }
}

static void printBanner(const char* path) {
    printf("==================================================================\n");
    printf(" MVPALGORITHM v1.1 - TLS Callback Tespit Motoru\n");
    printf(" PeDetect (derleyici/packer) + i4MConsoleLoader (bellek map)\n");
    printf("==================================================================\n");
    printf(" Dosya : %s\n", path);
    printf(" Analiz basliyor...\n\n");
}

// Cift giris noktasi (v1.2):
//   - mingw/clang default   -> mainCRTStartup  -> main()
//   - -municode ile derleme -> wmainCRTStartup -> wmain()
// Her ikisi de asagidaki mvpMain'i cagirir; wmain UTF-8'e cevirir.
// Boylece derleme scripti -municode ile/ile savrulabilir, ikisi de calisir.
static int mvpMain(int argc, char** argv) {
    setupConsole();
    installCrashFilter();
    if (argc < 2) {
        fprintf(stderr,
            "MVPALGORITHM v1.1 - Evrensel TLS Callback Tespit Motoru\n"
            "  (PeDetect + i4MConsoleLoader birlesimi)\n\n"
            "Kullanim: %s <dosya.exe|dll> [secenekler]\n"
            "  --json       makine-okunur JSON rapor\n"
            "  --tls-only   yalnizca TLS bolumu (kisa rapor)\n"
            "  --map        bellek map + M algoritmalari (Windows)\n"
            "  --dump <f>   mapped goruntuyu dump et (Windows, --map ile)\n"
            "  --html <f>   HTML rapor kaydet\n"
            "  --out <f>    metin raporu kaydet\n"
            "  --algos      56 algoritma tablosunu yaz\n"
            "\nOrnek: %s game.exe --map --dump C:\\out.bin --html C:\\rapor.html\n",
            argv[0], argv[0]);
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

    if (!json && !tlsOnly) printBanner(path);

    pedetect::AnalysisResult r;
    if (runAnalysisGuarded(path, &r) != 0) {
        if (json)
            printf("{\"ok\": false, \"error\": \"%s\"}\n", pedetect::jsonEscape(r.error).c_str());
        else
            fprintf(stderr, "\nHata: %s\n", r.error.c_str());
        return 1;
    }

    // ---- STATIK RAPOR (map'ten once yazilir; cikti garantili) ----
    std::string out = json ? pedetect::makeJsonReport(r)
                           : pedetect::makeTextReport(r);
    if (tlsOnly && !json) {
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
    if (outPath) {
        FILE* fp = fopen(outPath, "wb");
        if (fp) { fwrite(out.data(), 1, out.size(), fp); fclose(fp);
            if (!json) printf("Metin raporu kaydedildi: %s\n", outPath); }
    }
    if (htmlPath) {
        std::string html = pedetect::makeHtmlReport(r);
        FILE* fp = fopen(htmlPath, "wb");
        if (fp) { fwrite(html.data(), 1, html.size(), fp); fclose(fp);
            printf("HTML rapor kaydedildi: %s\n", htmlPath); }
    }

#ifdef _WIN32
    // ---- i4M entegrasyonu: bellek map + M algoritmalari (rapordan SONRA) ----
    if (doMap) {
        printf("\n=== BELLEK MAP (i4M PEManualMapper entegrasyonu) ===\n");
        PEManualMapper mapper;
        PEManualMapper::MapResult res;
        res.success = false;
        try { res = mapper.MapFileA(path); }
        catch (...) { res.success = false; res.error = "Map asamasinda istisna yakalandi"; }
        if (res.success) {
            res.PrintLog();
            tls::analyzeMapped(r.pe, r.tls, res.base, res.preferredBase, res.delta,
                               res.wasRelocated, (uint32_t)res.imageSize, r.tls);
            printf("\n=== M-ALGORITMALARI (BELLEK) ===\n");
            int mCount = 0;
            for (const auto& f : r.tls.findings)
                if (f.fired && f.algoId.size() && f.algoId[0] == 'M') {
                    mCount++;
                    printf("  [%s] %s (%.0f%%): %s\n", f.algoId.c_str(), f.algoName.c_str(),
                           f.confidence, f.detail.c_str());
                }
            if (!mCount) printf("  (M algoritmalarindan kanit uretilmedi)\n");
            if (dumpPath && res.base) {
                FILE* fp = fopen(dumpPath, "wb");
                if (fp) { fwrite(res.base, 1, res.imageSize, fp); fclose(fp);
                    printf("\nDump kaydedildi: %s (%llu bayt)\n", dumpPath, (unsigned long long)res.imageSize); }
                else fprintf(stderr, "\nDump yazilamadi: %s (hata %lu)\n", dumpPath, (unsigned long)GetLastError());
            }
            PEManualMapper::Unmap(res);
        } else {
            fprintf(stderr, "Map basarisiz: %s\n", res.error.c_str());
            fprintf(stderr, "Not: dosya statik raporla analiz edildi (yukarida).\n");
        }
    }
#endif

    if (!json && !tlsOnly) {
        printf("\n==================================================================\n");
        printf(" Analiz tamamlandi.\n");
        printf("==================================================================\n");
    }
    return 0;
}

#ifdef _WIN32
// wmain: -municode derlemeleri icin. wchar_t argv UTF-8 char argv'ye cevrilir
// ( Turkce/Unicode yollar dogru calisir; ic motor UTF-8 bayt ile calisir).
static char* dupWideToUtf8(const wchar_t* w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return nullptr;
    char* s = (char*)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)n);
    if (s) WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, nullptr, nullptr);
    return s;
}

int wmain(int argc, wchar_t** argv) {
    char** uargv = (char**)HeapAlloc(GetProcessHeap(), 0, sizeof(char*) * (size_t)(argc + 1));
    if (!uargv) return 2;
    for (int i = 0; i < argc; ++i) uargv[i] = dupWideToUtf8(argv[i]);
    uargv[argc] = nullptr;
    int rc = mvpMain(argc, uargv);
    for (int i = 0; i < argc; ++i)
        if (uargv[i]) HeapFree(GetProcessHeap(), 0, uargv[i]);
    HeapFree(GetProcessHeap(), 0, uargv);
    return rc;
}
#endif

// Linux/detay ANSI girisleri (default startup)
int main(int argc, char** argv) {
    return mvpMain(argc, argv);
}
