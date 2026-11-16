// ============================================================================
//  MVPALGORITHM - TlsEngine.cpp
//  Algoritma tanim tablosu + orkestrator + ortak yardimcilar
// ============================================================================
#include "TlsEngine.h"
#include "TlsInternal.h"
#include <cstring>
#include <cstdarg>
#include <algorithm>

namespace tls {

// ============================================================================
//  36 ALGORITMA TANIM TABLOSU
// ============================================================================
const AlgoMeta kAlgorithms[] = {
    // ------------------------- STATIK DOSYA (S01..S18) -----------------------
    {"S01","TLS_DIRECTORY_PARSE","Standart TLS dizini cozumu","Statik",
     "DataDirectory[9] (IMAGE_DIRECTORY_ENTRY_TLS) -> IMAGE_TLS_DIRECTORY(32/64) -> AddressOfCallBacks -> NULL sonlu callback dizisi. Windows loader'inin izledigi klasik yol."},
    {"S02","TLS_DIR_SIZE_ZERO","Sifir uzunluklu TLS dizini","Statik",
     "RVA dolu ama Size=0 (bir bolumun kaba kirpmasi): yapi RVA'dan el ile okunur. Bazi packer'lar Size alanini sifirlayarak basit tarayicilari atlatir."},
    {"S03","RVA_AS_VA_FALLBACK","RVA/VA karisikligi cozumu","Statik",
     "AddressOfCallBacks goruntu disindaysa deger RVA olarak yorumlanir (bazı obfuskatorlar ve ozel loader'lar RVA yazar; Delphi arac yapimlari bu duzeni kullanabilir)."},
    {"S04","CALLBACK_ARRAY_SCAN_NAMED","Adli bolumlerde dizi tarama","Statik",
     ".tls/.rdata/.data/.idata gibi adli bolumlerde 'goruntu-ici isaretci + ... + NULL' biciminde callback dizileri aranir; dizin kaybolursa yedek yol."},
    {"S05","RAW_POINTER_ARRAY_SCAN","Ham isaretci dizi tarama (tum goruntu)","Statik",
     "Tum goruntude 8 (x64) / 4 (x86) bayt hizali diziler taranir: en az 1 eleman calistirilabilir bolumu gosterir ve dizi NULL ile biterse callback dizisi kabul edilir."},
    {"S06","RELOC_TABLE_BACKTRACE","Relocation tablosundan geri izleme","Statik",
     "BASE RELOC girdileri hedefleri arasinda callback dizi bolgesine (veya TLS yapisina) HIGHLOW/HIGHLOWADJ/DIR64 duzeltmesi varsa dizin tamamen silinmis olsa da dizi geri kazanilir."},
    {"S07","TLS_RAWDATA_RANGE","StartAddressOfRawData/EndAddressOfRawData ile bolge bulma","Statik",
     "TLS yapisinin ham veri araligi alanlari .tls bolumunu (veya packer'in tasidigi yerleri) bulur; callback dizisi bu araligin civarinda da taranir."},
    {"S08","TLS_SECTION_HEADER_SCAN","Bolum tablosunda .tls imzasi","Statik",
     "TLS DIZINI OLMADAN ad '.tls' olan bolum: gizli TLS kaniti. Dizin alani temizlense bile bolumu kesmek zor oldugu icin packer'lar burada iz birakir."},
    {"S09","ENTRY_TLS_ACCESS_SCAN","Giris noktasi kodunda TLS erisimi","Statik",
     "EP ilk 512 bayt: x64 'gs:[0x58]' (48/4C 8B 04 25 58 00 00 00 / 65), x86 'fs:[0x18]/fs:[0x2C]' (64 A1 18/2C...) TLS slot erisimi -> dizin silinmis olsa runtime TLS kullanimini kanitlar."},
    {"S10","GLOBAL_TLS_ACCESS_SCAN",".text genelinde TEB/TLS slot tarama","Statik",
     "Kod bolumunde TEB ThreadLocalStoragePointer (0x2C x86 / 0x58 x64) ve TlsIndex erisim desenleri; TLS'in gercekte kullanildigini gosterir (dizin yoksa gizli TLS kaniti)."},
    {"S11","CALLBACK_PROLOG_VALIDATION","Callback govde bayt dogrulama","Statik",
     "Her callback hedefinin ilk baytlari derleyici prolog desenleriyle (48 89 5C 24 | 48 83 EC | 55 8B EC | 53 56 57 | E9 ...) karsilastirilir: gercek kod mu, tuzak/decoy mu."},
    {"S12","DECOY_CALLBACK_DETECTION","Tuzak (decoy) callback tespiti","Anti-Analysis",
     "Callback dizisi tamamen NULL (yapi dolu), dizi goruntu disinda, veya tek eleman 'ret (C3)' govdesi: analiz araclari oyalamak icin bos TLS."},
    {"S13","TLS_DIR_OVERLAP_CHECK","TLS yapisinin ust uste binme kontrolu","Anti-Analysis",
     "TLS yapisi diger dizin yapisinin/bolumun uzerine yazilmis mi; bazi obfuskatorlar basligin diger alanlariyla cakisirir."},
    {"S14","TLS_VA_OUT_OF_IMAGE","Dizi VA goruntu disinda","Anti-Analysis",
     "AddressOfCallBacks goruntu haritasi disinda: RVA/VA karisikligi, ozel loader bagimliligi ya da anti-analysis tuzaği olarak siniflandirilir."},
    {"S15","CALLBACK_COUNT_LIMIT","Callback sayisi esik denetimi","Statik",
     "Windows ortaminda normal derlemeler 0-8 callback ister; >32 callback (packer zincirleri, cok katmanli obfuskasyon) supheli olarak isaretlenir."},
    {"S16","TLS_IN_HEADER_SLACK","Header boslugundaki TLS yapis","Statik",
     "TLS yapi hedefi hicbir bolume dusmuyorsa (header boslugu): yasal derleyicilerde nadir, ozel yapim loader/packer'larda gorulur."},
    {"S17","DOUBLE_TLS_DIRECTORY","Cift TLS benzeri yapi tarama","Statik",
     "Iki veya daha fazla IMAGE_TLS_DIRECTORY bicimli yapi: bazi packer'lar sahte bir dizin birakip gercek callback'i ikinci yapida tutar."},
    {"S18","CALLBACK_IN_NONEXEC_SECTION","Yurutulemez bolumde callback","Anti-Analysis",
     "Callback bolumu EXEC bayrakli degil: gercek loader RX yapmazsa SIGSEGV; packer load aninda VirtualProtect ile yurutulebilir yapabilir (dikkat: koruma hilesi)."},

    // ------------------------- DERLEYICI-OZEL (C01..C12) ---------------------
    {"C01","MSVC_XL_ARRAY","MSVC __xl_a..__xl_z duzeni","Derleyici",
     "MSVC callback dizisi .rdata'da __xl_a (ilk) ... __xl_z (son-NULL) biciminde siralanir; VS2015+ UCRT'de __scrt_.. / __security_init_cookie oncesi cagrilar. Dizi hizasi 8/4 bayt."},
    {"C02","MSVC_TLS_INDEX","MSVC __tls_index + TEB slot matematigi","Derleyici",
     "AddressOfIndex .rdata'da DWORD (yukleme aninda doldurulur); kod 'fs/gs:[0x2C/0x58]' uzerinden dizine ulasir. __tls_index != 0 ise thread dll detach ihtiyaci var."},
    {"C03","MINGW_TLS","MinGW-w64 GCC TLS duzeni","Derleyici",
     "GCC: .tls$__a..__z toplanir (SECTION_MERGE), callback dizisi .rdata'da __mingw_TLSCallbacks / _pei386_runtime_relocator yolu. mingw'de dil hatlari (.tls) bolumu gorunur."},
    {"C04","LLVM_MINGW_TLS","llvm-mingw / Clang TLS duzeni","Derleyici",
     "llvm-mingw CRT'si (__mingw_..) callback'leri .rdata'da toplar; clang-cl ise MSVC bicimli CRT + __xl_ dizisini kullanir. Surum dizesi 'clang version' ile ayirt edilir."},
    {"C05","DELPHI_TLS","Delphi / Rad Studio / C++Builder TLS duzeni","Derleyici",
     "SysInit.pas .tls bolumu her zaman var; callback dizisi .rdata veya .tls icinde, System unit'inin (IsMultiThread/bellek yoneticisi) init yolu. Borland/Embarcadero dizesi + .itext/.bss kaniti."},
    {"C06","FPC_TLS","Free Pascal (FPC) TLS duzeni","Derleyici",
     "FPC RTL'si TLS_callback dizisini kendi .tls bolumu icinde tutar; genelde 1 callback (RTL init). 'Free Pascal' / 'FPC' dizesi kaniti."},
    {"C07","VB6_TLS","Visual Basic 5/6 TLS durumu","Derleyici",
     "MSVBVM50/60.DLL + 'VB5!' imzasi: VB6 derlemelerinde TLS dizini genelde YOK; varsa runtime DLL tarafindan yonetilir. Negatif-tespit (yok saptamasi) da raporlanir."},
    {"C08","DOTNET_MIXED_TLS",".NET / C++/CLI (mixed) TLS","Derleyici",
     "Saf IL (C#/VB.NET) yuklemesi CLR yapar, TLS dizini genelde yok; C++/CLI (mixed, ILONLY=0) yerel CRT nedeniyle TLS dizini + callback tasir. COM+ dizini + Flags 0x00000001 ayrimi."},
    {"C09","GO_TLS","Go (Windows) TLS duzeni","Derleyici",
     "Go runtime TLS'i (goroutine g/degeri) icin dizin kurar; callback dizisi cok kez sadece NULL (callback yok) ya da 1-2 girdi. 'go1.x' / 'go.buildid' dizesi ile eslesir."},
    {"C10","RUST_TLS","Rust (rustc) TLS duzeni","Derleyici",
     "Rust std, thread_local! icin yerel TLS kullanir: MSVC arac zincirinde MSVC bicimli, gnu hedefinde MinGW bicimli duzen. 'rustc' / cargo dizesi kaniti."},
    {"C11","BORLAND_BCB_TLS","Borland C++Builder / Turbo Assembler","Derleyici",
     "BCB .tls bolumu + borlndmm.dll/CC32RTL: Delphi duzenuyla ayni miras; Turbo Pascal/Borland eski surumlerinde dizi .data'da olabilir."},
    {"C12","MASM_ASM_TLS","El yazisi MASM/TASM TLS segmenti","Derleyici",
     "MASM '.tls' SEGMENT + tls_callback PROC ile elle yazilan duzen: linker template'i olmadigindan dizi .tls/.data'da serbest yerlesir; S05 ham tarama burada kritik."},

    // ------------------------- PACKER-OZEL (P01..P12) ------------------------
    {"P01","THEMIDA_TLS","Themida / WinLicense TLS hilesi","Packer",
     "Themida 2.x/3.x: TLS dizinini kesebilir (Size=0), callback'i kendi baslatma koduna (random adli yuksek entropili bolum) yonlendirir ya da tamamen silip kendi mekanizmasini kullanir. Ozdes: bolum adlari + VM baslangic imzasi."},
    {"P02","VMPROTECT_TLS","VMProtect TLS yonetimi","Packer",
     "VMProtect .vmp0/.vmp1/.vmp2 bolumleri acar; TLS callback'lerini koruyabilir (dizi .vmp icine tasiniyor) ve ozel init yoluyla cagirir. Dizin genelde korunur; dizinin .vmp'ye dusmesi tespit anahtari."},
    {"P03","UPX_TLS","UPX TLS kalintisi","Packer",
     "UPX0/UPX1/UPX2 bolumleri + 'UPX!' imzasi: TLS dizini daraltilir, callback UPX1 icindeki acilma koduna yonlenir (UPX'in TLS seslerini yeniden kurar). Orijinal callback sayisi sifirlanabilir."},
    {"P04","ENIGMA_TLS","Enigma Protector TLS","Packer",
     ".enigma1/.enigma2 bolumleri: TLS callback'leri korunur ve Enigma baslatma yoluyla cagirilir; dizinin .enigma bolumuna tasindigi gorulur."},
    {"P05","ASPACK_TLS","ASPack TLS davranisi","Packer",
     ".aspack/.adata bolumleri: ASPack TLS dizinini genelde korur ama callback'leri kendi stub'una baglar; import sayisi dramatik dusuk."},
    {"P06","MPRESS_TLS","MPRESS TLS davranisi","Packer",
     "MPRESS1/MPRESS2 bolumleri: TLS dizini korunur, callback'ler acici icinde; dizin RVA'si bolumu hedeflemesi tespit kaniti."},
    {"P07","PECOMPACT_TLS","PECompact TLS davranisi","Packer",
     ".pec* bolumleri: PECompact 2.x TLS'i acici icinde isler; callback sayisi degisebilir, dizi .pec icinde aranir."},
    {"P08","OBSIDIUM_TLS","Obsidium TLS davranisi","Packer",
     "Obsidium (1.x-4.x): TLS callback'lerini kendi init koduna cagirir; .obsid* bolumleri + kucuk EP yuklemesi. Dizin gizlenmis olabilir -> S05/S06 ile toparlanir."},
    {"P09","GENERIC_PACKED_TLS","Genel packer (yuksek entropi) TLS","Packer",
     "Taninmayan packer: tum exec bolumler entropi > 7.4, importlar iskelet, EP bolum sonu: TLS dizini varsa callback yuksek entropili bolgeye dusuyorsa 'sarmalanmis TLS' karari."},
    {"P10","PEARMOR_STARFORCE_TLS","PE-Armor / StarForce / ticari koruma","Packer",
     "Ticari korumalar (PE-Armor .armor, StarForce .sf*, Denuvo tabanlari): TLS'i kendi init zincirine alir; bolum imzalari + lisans kaynaklari ile eslesir."},
    {"P11","NET_OBFUSCATOR_TLS",".NET obfuskatorlari (ConfuserEx/Reactor)","Packer",
     "Saf IL'de TLS yoktur; C++/CLI mixed + ConfuserEx/NETReactor katmani: COM dizini + native stub + TLS dizini birlikte gorunurse 'managed+native karisik' karari."},
    {"P12","CUSTOM_LOADER_TLS","Ozel loader / ALIAS dizin","Packer",
     "Ozel yukleyiciler TLS dizinini (9. dizin) baska dizinle degistirmis olabilir: Dizinde RVA olmayan ama S05/S06'da bulunan 'dizin-disi TLS' durumu; RUNTIME'in kendi callback cagirmasi beklenir."},

    // ------------------------- BELLEK (M01..M06, Windows) --------------------
    {"M01","MAPPED_TLS_WALK","Map edilmi goruntude dizi gezinmesi","Bellek",
     "PEManualMapper sonrasi callback dizisi BELLEKTE gezinilir (reloc uygulanmis VA'lar): dosya gorunumunde koptugu yerden burada dogru cozulur."},
    {"M02","RELOC_FIXUP_VERIFY","Reloc duzeltmesi dogrulama","Bellek",
     "BASE RELOC HIGHLOW/DIR64 girdileri callback dizi slotlarina uygulandi mi; map sonrasi slot degerleri dosya gorunumuyle karsilastirilir (fark = kayan base)."},
    {"M03","SECTION_PROTECTION_CONTEXT","Callback bolgesi PAGE_* baglami","Bellek",
     "Her callback'in bulundugu bolumun uygulanmis korumas (PAGE_EXECUTE_READ / RWX ...) raporlanir; RWX ise packer'in load-aninda serbest birakmasi olarak yorumlanir."},
    {"M04","DUMP_RESCAN_DIFF","Dump yeniden-tarama karsilastirmasi","Bellek",
     "Map edilmis goruntu dump edilip yeniden taranir: dosya gorunumunde gorunmeyen (reloc ile duzeltilen) callback'ler dump'ta gorunur hale gelir; fark raporu cikarilir."},
    {"M05","CALLBACK_PROLOG_DISASM_LITE","Hafif disassembly ile govde sinifi","Bellek",
     "Callback'in ilk komutlari bayt-deseni ile siniflandirilir (push rbx/rbp, sub rsp, mov [rsp+..], jmp => thonk/uzun atlama) ve 'gercek islev / thonk / veri' karari verir."},
    {"M06","TLS_SLOT_SIMULATION","OS loader TLS slot simülasyonu","Bellek",
     "Windows LdrpProcessTlsData akisi simule edilir (calistirmadan): TlsIndex ayrilmasi, TEB slot baglanmasi, callback cagri sirasi (EP ONCESI n adet) raporlanir; KOD CALISTIRILMAZ."},

    // ------------------------- ANTI-ANALYSIS (E01..E08) ----------------------
    {"E01","FAKE_TLS_DETECTION","Sahte/bos TLS tespiti","Anti-Analysis",
     "Dizin dolu ama dizi bos (yalnizca NULL), ya da callback'ler 'ret' govdesi: analiz aracini oyalayan decoy. Confidence: dizi%100 NULL + yapi dolu olunca yuksek."},
    {"E02","TLS_AFTER_EP_DATA","Ham verisiz bolgede callback","Anti-Analysis",
     "Callback hedefi raw verisi olmayan bolumde (BSS benzeri): calisma aninda sifirdan uretilecek/decrypt edilecek callback (dynamik TLS) -> statik analist icin karanlik bolge."},
    {"E03","TLS_CALLBACK_SELFMOD","Yuksek entropili callback bolgesi","Anti-Analysis",
     "Callback'in bulundugu bolumun entropisi > 7.0: sarmalanmis/sifreli callback (packer icinde) -> cagri sirasi gercek loader'da acilma sonrasi."},
    {"E04","TLS_HIDDEN_NO_DIRECTORY","Dizinsiz gizli TLS","Anti-Analysis",
     "DataDirectory[9] bos AMA .tls bolumu / isaretci dizi / TEB erisimi VAR: dizini temizleyip callback'i kendi kodundan cagiran packer/ozel loader davranisi."},
    {"E05","TLS_VA_OUT_OF_IMAGE_XT","Genisletilmis VA disi denetimi","Anti-Analysis",
     "AddressOfCallBacks/StartRawData/EndRawData/AddressOfIndex alanlarindan HERHANGI biri goruntu disinda: obfuskator alani kirpmissa kalan alanlardan dususu toparlanir."},
    {"E06","TLS_COUNT_ANOMALY","Callback sirasi anomalisi","Anti-Analysis",
     "Dizide NULL'dan sonra veri, hizali olmayan slot, ya da tekrar eden ayni callback (pad/anti-disasm): loader null'a kadar okur; gerisi tuzak veri."},
    {"E07","TLS_THUNK_EP","EP'den TLS'ye atlama baglantisi","Anti-Analysis",
     "EP ilk komutlarindan TLS dizisi bolgesine E9/E8 (jmp/call) varsa: 'EP-oncesi callback cagrisini taklit eden' ozel akis; packer/ozel loader imzasi."},
    {"E08","TLS_SELF_CHECK","TLS yapisinin kendi tutarligi","Anti-Analysis",
     "StartRawData <= EndRawData, Index goruntu icinde, Characteristics bilinen bayraklar: yapi kirliyse (obfuskator yazmisi) tutarsizlik raporlanir."},
};
const int kAlgorithmCount = (int)(sizeof(kAlgorithms) / sizeof(kAlgorithms[0]));

// ============================================================================
//  Yardimcilar
// ============================================================================
const AlgoMeta* findAlgo(const std::string& id) {
    for (int i = 0; i < kAlgorithmCount; i++)
        if (id == kAlgorithms[i].id) return &kAlgorithms[i];
    return nullptr;
}

Finding& pushFinding(TlsAnalysis& t, const char* id, bool fired,
                     double conf, const std::string& detail) {
    Finding f;
    f.algoId = id;
    if (const AlgoMeta* m = findAlgo(id)) {
        f.algoName  = m->name;
        f.category  = m->category;
    }
    f.fired = fired;
    f.confidence = conf;
    f.detail = detail;
    t.findings.push_back(f);
    if (fired) t.firedCount++;
    return t.findings.back();
}

// ortak kucuk yardimcilar (extern, diger TUs da kullanir)
std::string hexBytes(const uint8_t* p, size_t n);
std::string toLowerS(std::string s);
bool containsS(const std::string& hay, const std::string& needle);

std::string hexBytes(const uint8_t* p, size_t n) {
    static const char* hx = "0123456789ABCDEF";
    std::string s;
    for (size_t i = 0; i < n; i++) {
        s += hx[p[i] >> 4]; s += hx[p[i] & 0xF];
        if (i + 1 < n) s += ' ';
    }
    return s;
}
std::string toLowerS(std::string s) {
    for (auto& c : s) if (c >= 'A' && c <= 'Z') c += 32;
    return s;
}
bool containsS(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

// ============================================================================
//  ORKESTRATOR
// ============================================================================
void analyzeStatic(const pedetect::PeInfo& pe, TlsAnalysis& out) {
    out = TlsAnalysis();
    out.analyzed = true;

    // --- Statik algoritmalar (S01..S18 + E01..E08) ---
    tlsStaticCore(pe, out);
    tlsSectionScan(pe, out);
    tlsCodeScan(pe, out);
    tlsAntiAnalysis(pe, out);

    // --- Derleyici-ozel duzenler ---
    tlsCompilerLayouts(pe, out);

    // --- Packer-ozel yorumlar ---
    tlsPackerLayouts(pe, out);

    // --- ozet ---
    out.tlsDetected = out.directoryPresent || out.hiddenTls || out.callbackCount > 0;
    out.decoySuspected = false;
    for (const auto& f : out.findings)
        if (f.fired && (f.algoId == std::string("E01") || f.algoId == std::string("S12")))
            out.decoySuspected = true;

    // genel guven: dizin varsa taban + callback saysalara gore
    if (out.directoryPresent) {
        out.confidence = 100.0;
        if (out.directorySizeZero) out.confidence -= 10;
        if (out.resolvedAsRvaFallback) out.confidence -= 5;
        if (out.structInHeaderSlack) out.confidence -= 5;
    } else if (out.hiddenTls) {
        out.confidence = 55.0 + std::min(35.0, out.callbackCount * 10.0);
    } else {
        out.confidence = 0;
    }
    out.verdictTr = tlsVerdictTr(out);
    out.verdictEn = tlsVerdictEn(out);
}

std::string tlsVerdictTr(const TlsAnalysis& t) {
    char buf[512];
    if (!t.tlsDetected) {
        std::string s = "TLS tespit edilmedi: dizin yok, .tls bolumu yok, TLS kod erisimi yok.";
        s += " (Negatif tespit: S01/S08/S09/S10 hepsi kapali)";
        return s;
    }
    // KRITIK DÜZELTME (v1.1): format ile argüman sayisi eslestirildi.
    // Onceki surumde 8 donusturucu + 9 arguman vardi: %.0f char* aliyor,
    // %s double aliyordu -> Windows x86'da strlen(garbage) => SESSIZ CRASH.
    // (Linux x86-64'te double xmm0'dan okundugu icin yanlislikla calisiyordu.)
    std::string recovered;
    if (t.recoveredCallbackCount > 0)
        recovered = std::string(" [+") + std::to_string(t.recoveredCallbackCount) + " kurtarilan (E06)]";
    std::snprintf(buf, sizeof(buf),
        "TLS %s (dizin RVA 0x%X, boyut 0x%X)%s | callback(loader): %d%s%s | guven: %.0f%% | %s",
        t.hiddenTls ? "GIZLI modda bulundu" : "bulundu",
        t.directoryRva, t.directorySize,
        t.directorySizeZero ? " [SIZE=0!]" : "",
        t.callbackCount,
        recovered.c_str(),
        t.decoySuspected ? " [tuzak/decoy suphesi]" : "",
        t.confidence,
        t.tlsLayoutFamily.c_str());
    return buf;
}

std::string tlsVerdictEn(const TlsAnalysis& t) {
    char buf[512];
    if (!t.tlsDetected) return "No TLS detected (negative detection: S01/S08/S09/S10 all closed).";
    std::snprintf(buf, sizeof(buf),
        "TLS %s (dir RVA 0x%X, size 0x%X)%s | callbacks: %d%s | confidence: %.0f%% | %s",
        t.hiddenTls ? "found HIDDEN" : "found",
        t.directoryRva, t.directorySize,
        t.directorySizeZero ? " [SIZE=0!]" : "",
        t.callbackCount,
        t.decoySuspected ? " [decoy suspected]" : "",
        t.confidence,
        t.tlsLayoutFamily.c_str());
    return buf;
}

} // namespace tls
