// ============================================================================
// PeDetect MVP - raporlayici (TR+EN metin + JSON)
// Etiketler EN, aciklamalar TR (kullanici tercihi: TR + EN karisik)
// ============================================================================

#include "Reporter.h"
#include <cstdio>
#include <cstring>
#include <cstdarg>
#include <ctime>
#include <algorithm>

namespace pedetect {

static std::string fmt(const char* f, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, f);
    vsnprintf(buf, sizeof(buf), f, ap);
    va_end(ap);
    return buf;
}

static std::string hex8(uint32_t v) {
    char b[16]; snprintf(b, sizeof(b), "%08X", v); return b;
}

static std::string sizeStr(uint64_t n) {
    if (n >= 1024 * 1024) return fmt("%.1f MB (%llu bytes)", double(n) / (1024 * 1024), (unsigned long long)n);
    if (n >= 1024) return fmt("%.1f KB (%llu bytes)", double(n) / 1024, (unsigned long long)n);
    return fmt("%llu bytes", (unsigned long long)n);
}

// ------------------------------------------------------------------- metin --
std::string makeTextReport(const AnalysisResult& r) {
    std::string o;
    o.reserve(8192);
    auto line = [&](const std::string& s = "") { o += s; o += "\n"; };
    auto head = [&](const std::string& s) {
        o += "\n"; o += s; o += "\n";
        o += std::string(std::min<size_t>(s.size(), 72), '-') + "\n";
    };
    auto kv = [&](const std::string& k, const std::string& v) {
        o += "  ";
        o += k;
        o += " : ";
        o += v;
        o += "\n";
    };

    line("================================================================");
    line("  MVPALGORITHM v1.0  -  PE analyzer + 36-algoritma TLS motoru");
    line("  (PeDetect + i4MConsoleLoader birlesimi)");
    line("  Etiketler: EN  |  Aciklamalar: TR");
    line("================================================================");
    line();
    head("FILE / DOSYA");
    kv("Path", r.filePath);
    kv("Size", sizeStr(r.pe.fileSize));
    kv("MD5", r.md5);
    kv("SHA-1", r.sha1);
    kv("SHA-256", r.sha256);
    kv("CRC32", hex8(r.crc32Val));
    if (!r.ok) {
        kv("ERROR", r.error);
        return o;
    }

    head("HEADER / BASLIK");
    kv("Machine", r.pe.machineName);
    kv("Format", r.pe.isPE32Plus ? "PE32+ (64-bit)" : "PE32 (32-bit)");
    kv("Subsystem", r.pe.subsystemName);
    kv("Type", (r.pe.characteristics & 0x2000) ? "DLL" : "EXE (executable)");
    kv("EntryPoint RVA", fmt("0x%X", r.pe.entryPointRva));
    kv("ImageBase", fmt("0x%llX", (unsigned long long)r.pe.imageBase));
    kv("Linker", fmt("%u.%02u", r.pe.linkerMajor, r.pe.linkerMinor));
    if (r.pe.timeStamp)
        kv("Link timestamp", fmt("%u (%s)", r.pe.timeStamp,
            [] (uint32_t t) {
                time_t tt = time_t(t); struct tm* g = gmtime(&tt); char b[48];
                if (!g) return std::string("invalid");
                strftime(b, sizeof(b), "%Y-%m-%d %H:%M UTC", g);
                return std::string(b);
            } (r.pe.timeStamp).c_str()));
    else
        kv("Link timestamp", "0 (reproducible build / yok)");
    kv("Sections", std::to_string(r.pe.numberOfSections));
    kv("PE signature", "valid");

    if (r.pe.hasRich)
        kv("Rich header", fmt("key=0x%s, %d comp.id entry", hex8(r.pe.richKey).c_str(), int(r.pe.richEntries.size())));

    head("COMPILER / DERLEYICI TESPITI");
    kv("Family", r.compiler.family);
    kv("Product", r.compiler.product);
    if (!r.compiler.version.empty()) kv("Version", r.compiler.version);
    kv("Confidence", fmt("%.0f%%", r.compiler.confidence));
    for (const auto& e : r.compiler.evidence)
        kv("Evidence", e);
    if (!r.compiler.trWhy.empty())
        line("  [TR] " + r.compiler.trWhy);
    for (const auto& s : r.secondary) {
        kv("Hint", fmt("%s - %s (%.0f%%)", s.family.c_str(), s.product.c_str(), s.confidence));
    }

    if (!r.languages.empty()) {
        std::string langs;
        for (const auto& l : r.languages) { if (!langs.empty()) langs += ", "; langs += l; }
        kv("Language(s)", langs);
    }

    head("CALLING CONVENTIONS / CAGRI SOZLESMELERI");
    kv("Summary", r.convOverall);
    line("  [TR] " + r.convOverallTr);
    for (const auto& kvv : r.convSummary)
        kv("Count", fmt("%-12s %d fonksiyon", kvv.first.c_str(), kvv.second));
    int shown = 0;
    for (const auto& c : r.callConvs) {
        if (shown++ >= 40) { kv("...", fmt("%d fonksiyon daha", int(r.callConvs.size()) - shown + 1)); break; }
        std::string nm = c.function.size() > 42 ? c.function.substr(0, 39) + "..." : c.function;
        kv("Export", fmt("%-44s %s (%s%s)", nm.c_str(), c.conv.c_str(), c.method.c_str(),
                         c.note.empty() ? "" : fmt("; %s", c.note.c_str()).c_str()));
    }

    head("BUILD FEATURES / DISASSEMBLY'YI ETKILEYEN AYARLAR");
    for (const auto& f : r.features) {
        std::string val = f.value;
        if (val.size() > 60) val = val.substr(0, 57) + "...";
        kv(f.label, val);
        if (!f.trNote.empty())
            line("      [TR] " + f.trNote);
    }

    head("PACKER / SIKISTIRICI");
    kv("Overall entropy", fmt("%.3f bits/byte", r.packer.overallEntropy));
    if (r.packer.packed) {
        kv("Packer", fmt("%s - %s", r.packer.name.c_str(), r.packer.detail.c_str()));
        line("  [TR] Paketleyici tespit edildi: dinamik analiz/duz metin taramasi kisitlanabilir.");
    } else {
        kv("Packer", "Not detected (yuksek entropi sinyali yok)");
    }
    for (const auto& se : r.packer.sectionEntropy)
        kv("Entropy", fmt("%-12s %.3f", se.first.c_str(), se.second));

    head("IMPORTS / EXPORTS / RESOURCES");
    kv("Import DLLs", std::to_string(r.pe.imports.size()));
    int maxShow = 12;
    for (const auto& imp : r.pe.imports) {
        if (maxShow-- <= 0) { kv("...", fmt("%zu DLL daha", r.pe.imports.size() - 12 > 0 ? r.pe.imports.size() - 12 : 0)); break; }
        kv("Import", fmt("%-28s (%d fonksiyon)", imp.dll.c_str(), int(imp.functions.size())));
    }
    kv("Export count", std::to_string(r.pe.exports.size()));
    kv("Resources", fmt("%s%s%s%s", r.pe.resources.hasVersion ? "version-info " : "",
                        r.pe.resources.hasManifest ? "manifest " : "",
                        r.pe.resources.iconGroups ? fmt("icons=%d ", r.pe.resources.iconGroups).c_str() : "",
                        r.pe.resources.bitmaps ? fmt("bitmaps=%d", r.pe.resources.bitmaps).c_str() : ""));
    {
        int c = 0;
        for (const auto& vs : r.pe.resources.versionStrings) {
            if (c++ > 8) break;
            kv("Version " + vs.first, vs.second.size() > 60 ? vs.second.substr(0, 57) + "..." : vs.second);
        }
    }

    head("SECTIONS / BOLUMLER");
    kv("Name", fmt("%-10s %10s %10s  %6s  %s", "", "virtSize", "rawSize", "entropy", "flags"));
    for (const auto& s : r.pe.sections) {
        std::string flags;
        if (s.characteristics & SEC_MEM_EXEC) flags += "X";
        if (s.characteristics & SEC_MEM_READ) flags += "R";
        if (s.characteristics & SEC_MEM_WRITE) flags += "W";
        if (s.characteristics & SEC_CNT_CODE) flags += "c";
        kv("Section", fmt("%-10s %10u %10u  %6.3f  %s", s.name.c_str(), s.virtualSize, s.rawSize, s.entropy, flags.c_str()));
    }
    kv("Overlay", r.pe.overlaySize ? fmt("%s (offset 0x%llX)", sizeStr(r.pe.overlaySize).c_str(),
                                         (unsigned long long)r.pe.overlayOffset).c_str() : "none");
    kv("Authenticode", r.pe.authenticodeSigned ? fmt("signed (%u byte cert table)", r.pe.certTableSize).c_str() : "unsigned");

    line();

    // ---- MVPALGORITHM: evrensel TLS callback analizi ----
    head("TLS CALLBACK ANALYSIS / TLS CALLBACK ANALIZI (MVPALGORITHM 36-ALGORITMA MOTORU)");
    {
        const tls::TlsAnalysis& t = r.tls;
        kv("TLS detected", t.tlsDetected ? "YES" : "NO (negatif tespit)");
        kv("Verdict (TR)", t.verdictTr);
        if (t.directoryPresent) {
            kv("TLS directory", fmt("RVA 0x%X, size 0x%X%s", t.directoryRva, t.directorySize,
                                    t.directorySizeZero ? "  [SIZE=0 - kesik dizin]" : ""));
            kv("Callback array", fmt("VA 0x%llX%s", (unsigned long long)t.callbackArrayVA,
                                     t.resolvedAsRvaFallback ? "  [RVA olarak yorumlandi (S03)]" : ""));
            kv("TLS struct fields", fmt("start=0x%llX end=0x%llX index=0x%llX chars=0x%X",
                                        (unsigned long long)t.startRawDataAddr, (unsigned long long)t.endRawDataAddr,
                                        (unsigned long long)t.indexAddress, t.tlsCharacteristics));
        }
        kv("Callbacks (loader view)", fmt("%d", t.callbackCount));
        if (t.recoveredCallbackCount)
            kv("Recovered (E06/S17)", fmt("%d adet - LOADER BUNLARI CALISTIRMAZ, analist icin kurtarildi", t.recoveredCallbackCount));
        kv("Flags", fmt("%s%s%s%s", t.hiddenTls ? "HIDDEN-TLS " : "",
                                     t.decoySuspected ? "DECOY-SUSPECT " : "",
                                     t.packedCallbackRegion ? "PACKED-CALLBACK " : "",
                                     t.dynamicCallbacks ? "DYNAMIC-CALLBACK " : ""));
        kv("Layout family", t.tlsLayoutFamily);
        kv("Overall confidence", fmt("%.0f%%", t.confidence));
        if (!t.callbacks.empty()) {
            kv("Callback list", fmt("%-8s %-22s %-14s %s", "RVA", "VA", "section", "prolog"));
            int i = 0;
            for (const auto& c : t.callbacks) {
                if (++i > 24) { kv("", fmt("... + %d daha", (int)t.callbacks.size() - 24)); break; }
                kv("Callback", fmt("0x%06X  0x%016llX  %-14s %s%s",
                                   c.rva == 0xFFFFFFFFu ? 0u : c.rva,
                                   (unsigned long long)c.resolvedVA,
                                   c.section.c_str(), c.prologBytes.c_str(),
                                   c.note.empty() ? "" : fmt("  [%s]", c.note.c_str()).c_str()));
            }
        }
        kv("Algorithms fired", fmt("%d / %d", t.firedCount, tls::kAlgorithmCount));
        for (const auto& f : t.findings) {
            kv(fmt("  [%s] %s%s", f.algoId.c_str(), f.algoName.c_str(), f.fired ? "" : " (bilgi/kapali)"),
               fmt("(%.0f%%) %s", f.confidence, f.detail.c_str()));
        }
    }

    line();
    line("================================================================");
    line("  MVPALGORITHM v1.0 - PeDetect + i4MConsoleLoader birlesimi.");
    line("  36 TLS algoritmasi + derleyici/packer tespiti + loader emulasyonu.");
    line("  Egitim amacli arac. Kanitlar dosyanin kendisinden okunur.");
    line("================================================================");
    return o;
}

// ------------------------------------------------------------------- JSON --
std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) { char b[8]; snprintf(b, sizeof(b), "\\u%04X", c); out += b; }
                else out += char(c);
        }
    }
    return out;
}

std::string makeJsonReport(const AnalysisResult& r) {
    char b[256];
    std::string o;
    o += "{\n";
    o += "  \"tool\": \"PeDetect MVP v0.2\",\n";
    o += "  \"file\": \"" + jsonEscape(r.filePath) + "\",\n";
    o += "  \"ok\": " + std::string(r.ok ? "true" : "false") + ",\n";
    if (!r.ok) {
        o += "  \"error\": \"" + jsonEscape(r.error) + "\"\n}\n";
        return o;
    }
    o += "  \"size\": " + std::to_string(r.pe.fileSize) + ",\n";
    o += "  \"md5\": \"" + r.md5 + "\",\n";
    o += "  \"sha1\": \"" + r.sha1 + "\",\n";
    o += "  \"sha256\": \"" + r.sha256 + "\",\n";
    o += "  \"crc32\": \"" + hex8(r.crc32Val) + "\",\n";
    o += "  \"header\": {\n";
    o += "    \"machine\": \"" + jsonEscape(r.pe.machineName) + "\",\n";
    snprintf(b, sizeof(b), "0x%04X", r.pe.machine);
    o += "    \"machine_raw\": \"" + std::string(b) + "\",\n";
    o += "    \"pe32plus\": " + std::string(r.pe.isPE32Plus ? "true" : "false") + ",\n";
    o += "    \"is_dll\": " + std::string((r.pe.characteristics & 0x2000) ? "true" : "false") + ",\n";
    o += "    \"subsystem\": \"" + jsonEscape(r.pe.subsystemName) + "\",\n";
    snprintf(b, sizeof(b), "0x%X", r.pe.entryPointRva);
    o += "    \"entrypoint_rva\": \"" + std::string(b) + "\",\n";
    snprintf(b, sizeof(b), "0x%llX", (unsigned long long)r.pe.imageBase);
    o += "    \"image_base\": \"" + std::string(b) + "\",\n";
    o += "    \"linker\": \"" + std::to_string(r.pe.linkerMajor) + "." +
         std::to_string(r.pe.linkerMinor) + "\",\n";
    o += "    \"timestamp\": " + std::to_string(r.pe.timeStamp) + "\n";
    o += "  },\n";
    // compiler
    o += "  \"compiler\": {\n";
    o += "    \"family\": \"" + jsonEscape(r.compiler.family) + "\",\n";
    o += "    \"product\": \"" + jsonEscape(r.compiler.product) + "\",\n";
    o += "    \"version\": \"" + jsonEscape(r.compiler.version) + "\",\n";
    snprintf(b, sizeof(b), "%.0f", r.compiler.confidence);
    o += "    \"confidence\": " + std::string(b) + ",\n";
    o += "    \"evidence\": [";
    for (size_t i = 0; i < r.compiler.evidence.size(); ++i) {
        o += "\"" + jsonEscape(r.compiler.evidence[i]) + "\"" + (i + 1 < r.compiler.evidence.size() ? ", " : "");
    }
    o += "],\n";
    o += "    \"tr_why\": \"" + jsonEscape(r.compiler.trWhy) + "\"\n";
    o += "  },\n";
    o += "  \"hints\": [";
    for (size_t i = 0; i < r.secondary.size(); ++i) {
        snprintf(b, sizeof(b), "%.0f", r.secondary[i].confidence);
        o += "{\"family\": \"" + jsonEscape(r.secondary[i].family) + "\", \"confidence\": " + std::string(b) + "}" +
             (i + 1 < r.secondary.size() ? ", " : "");
    }
    o += "],\n";
    // languages
    o += "  \"languages\": [";
    for (size_t i = 0; i < r.languages.size(); ++i)
        o += "\"" + jsonEscape(r.languages[i]) + "\"" + (i + 1 < r.languages.size() ? ", " : "");
    o += "],\n";
    // calling conventions
    o += "  \"calling_conventions\": {\n";
    o += "    \"overall\": \"" + jsonEscape(r.convOverall) + "\",\n";
    o += "    \"tr_overall\": \"" + jsonEscape(r.convOverallTr) + "\",\n";
    o += "    \"summary\": {";
    {
        bool first = true;
        for (const auto& kvv : r.convSummary) {
            if (!first) o += ", ";
            o += "\"" + jsonEscape(kvv.first) + "\": " + std::to_string(kvv.second);
            first = false;
        }
    }
    o += "},\n";
    o += "    \"functions\": [";
    for (size_t i = 0; i < r.callConvs.size(); ++i) {
        const auto& c = r.callConvs[i];
        o += "{";
        o += "\"name\": \"" + jsonEscape(c.function) + "\", ";
        snprintf(b, sizeof(b), "%u", c.ordinal);
        o += "\"ordinal\": " + std::string(b) + ", ";
        o += "\"conv\": \"" + jsonEscape(c.conv) + "\", ";
        o += "\"method\": \"" + jsonEscape(c.method) + "\", ";
        o += "\"note\": \"" + jsonEscape(c.note) + "\"}";
        o += (i + 1 < r.callConvs.size() ? ", " : "");
    }
    o += "]\n";
    o += "  },\n";
    // features
    o += "  \"features\": [";
    for (size_t i = 0; i < r.features.size(); ++i) {
        const auto& f = r.features[i];
        o += "{";
        o += "\"id\": \"" + jsonEscape(f.id) + "\", ";
        o += "\"label\": \"" + jsonEscape(f.label) + "\", ";
        o += "\"value\": \"" + jsonEscape(f.value) + "\", ";
        o += "\"category\": \"" + jsonEscape(f.category) + "\", ";
        o += "\"tr_note\": \"" + jsonEscape(f.trNote) + "\"}";
        o += (i + 1 < r.features.size() ? ", " : "");
    }
    o += "],\n";
    // packer
    o += "  \"packer\": {\n";
    o += "    \"packed\": " + std::string(r.packer.packed ? "true" : "false") + ",\n";
    o += "    \"name\": \"" + jsonEscape(r.packer.name) + "\",\n";
    snprintf(b, sizeof(b), "%.3f", r.packer.overallEntropy);
    o += "    \"overall_entropy\": " + std::string(b) + "\n";
    o += "  },\n";
    // sections
    o += "  \"sections\": [";
    for (size_t i = 0; i < r.pe.sections.size(); ++i) {
        const auto& s = r.pe.sections[i];
        snprintf(b, sizeof(b), "%.3f", s.entropy);
        o += "{";
        o += "\"name\": \"" + jsonEscape(s.name) + "\", ";
        o += "\"virtual_size\": " + std::to_string(s.virtualSize) + ", ";
        o += "\"raw_size\": " + std::to_string(s.rawSize) + ", ";
        o += "\"entropy\": " + std::string(b) + "}";
        o += (i + 1 < r.pe.sections.size() ? ", " : "");
    }
    o += "],\n";
    // imports summary
    o += "  \"imports\": [";
    for (size_t i = 0; i < r.pe.imports.size(); ++i) {
        o += "{\"dll\": \"" + jsonEscape(r.pe.imports[i].dll) + "\", \"count\": " +
             std::to_string(r.pe.imports[i].functions.size()) + "}";
        o += (i + 1 < r.pe.imports.size() ? ", " : "");
    }
    o += "],\n";
    // resources
    o += "  \"resources\": {\n";
    o += "    \"has_version\": " + std::string(r.pe.resources.hasVersion ? "true" : "false") + ",\n";
    o += "    \"has_manifest\": " + std::string(r.pe.resources.hasManifest ? "true" : "false") + ",\n";
    o += "    \"version_strings\": {";
    {
        bool first = true;
        for (const auto& vs : r.pe.resources.versionStrings) {
            if (!first) o += ", ";
            o += "\"" + jsonEscape(vs.first) + "\": \"" + jsonEscape(vs.second) + "\"";
            first = false;
        }
    }
    o += "}\n";
    o += "  },\n";
    o += "  \"overlay_size\": " + std::to_string(r.pe.overlaySize) + ",\n";
    o += "  \"authenticode_signed\": " + std::string(r.pe.authenticodeSigned ? "true" : "false") + ",\n";

    // ---- MVPALGORITHM TLS ----
    {
        const tls::TlsAnalysis& t = r.tls;
        char bb[32];
        o += "  \"tls\": {\n";
        o += "    \"detected\": " + std::string(t.tlsDetected ? "true" : "false") + ",\n";
        o += "    \"directory_present\": " + std::string(t.directoryPresent ? "true" : "false") + ",\n";
        snprintf(bb, sizeof(bb), "%u", t.directoryRva);   o += "    \"directory_rva\": " + std::string(bb) + ",\n";
        snprintf(bb, sizeof(bb), "%u", t.directorySize);  o += "    \"directory_size\": " + std::string(bb) + ",\n";
        o += "    \"directory_size_zero\": " + std::string(t.directorySizeZero ? "true" : "false") + ",\n";
        snprintf(bb, sizeof(bb), "%llu", (unsigned long long)t.callbackArrayVA);
        o += "    \"callback_array_va\": " + std::string(bb) + ",\n";
        o += "    \"resolved_as_rva_fallback\": " + std::string(t.resolvedAsRvaFallback ? "true" : "false") + ",\n";
        o += "    \"callback_count\": " + std::to_string(t.callbackCount) + ",\n";
        o += "    \"recovered_callback_count\": " + std::to_string(t.recoveredCallbackCount) + ",\n";
        o += "    \"hidden_tls\": " + std::string(t.hiddenTls ? "true" : "false") + ",\n";
        o += "    \"decoy_suspected\": " + std::string(t.decoySuspected ? "true" : "false") + ",\n";
        o += "    \"packed_callback_region\": " + std::string(t.packedCallbackRegion ? "true" : "false") + ",\n";
        o += "    \"dynamic_callbacks\": " + std::string(t.dynamicCallbacks ? "true" : "false") + ",\n";
        o += "    \"layout_family\": \"" + jsonEscape(t.tlsLayoutFamily) + "\",\n";
        snprintf(bb, sizeof(bb), "%.0f", t.confidence);
        o += "    \"confidence\": " + std::string(bb) + ",\n";
        o += "    \"verdict_tr\": \"" + jsonEscape(t.verdictTr) + "\",\n";
        o += "    \"callbacks\": [";
        for (size_t i = 0; i < t.callbacks.size(); ++i) {
            const auto& c = t.callbacks[i];
            o += "{";
            o += "\"rva\": " + std::to_string(c.rva == 0xFFFFFFFFu ? 0u : c.rva) + ", ";
            snprintf(bb, sizeof(bb), "%llu", (unsigned long long)c.resolvedVA);
            o += "\"va\": " + std::string(bb) + ", ";
            o += "\"section\": \"" + jsonEscape(c.section) + "\", ";
            o += "\"exec\": " + std::string(c.inExecSection ? "true" : "false") + ", ";
            o += "\"prolog\": \"" + jsonEscape(c.prologBytes) + "\", ";
            o += "\"note\": \"" + jsonEscape(c.note) + "\"}";
            o += (i + 1 < t.callbacks.size() ? ", " : "");
        }
        o += "],\n";
        o += "    \"findings\": [";
        bool firstF = true;
        for (const auto& fnd : t.findings) {
            if (!firstF) o += ", ";
            firstF = false;
            snprintf(bb, sizeof(bb), "%.0f", fnd.confidence);
            o += "{\"id\": \"" + jsonEscape(fnd.algoId) + "\", ";
            o += "\"name\": \"" + jsonEscape(fnd.algoName) + "\", ";
            o += "\"category\": \"" + jsonEscape(fnd.category) + "\", ";
            o += "\"fired\": " + std::string(fnd.fired ? "true" : "false") + ", ";
            o += "\"confidence\": " + std::string(bb) + ", ";
            o += "\"detail\": \"" + jsonEscape(fnd.detail) + "\"}";
        }
        o += "]\n";
        o += "  }\n";
    }

    o += "}\n";
    return o;
}


// ------------------------------------------------------------------- HTML --
static std::string htmlEscape(const std::string& s) {
    std::string o;
    for (char ch : s) {
        if (ch == '<') o += "&lt;";
        else if (ch == '>') o += "&gt;";
        else if (ch == '&') o += "&amp;";
        else if (ch == '"') o += "&quot;";
        else o += ch;
    }
    return o;
}

std::string makeHtmlReport(const AnalysisResult& r) {
    std::string o;
    o.reserve(16 * 1024);
    o += "<!DOCTYPE html>\n<html lang=\"tr\">\n<head>\n<meta charset=\"UTF-8\">\n";
    o += "<title>MVPALGORITHM - " + htmlEscape(r.fileName) + "</title>\n<style>\n";
    o += R"CSS(
:root{--bg:#0d1117;--bg2:#161b22;--fg:#c9d1d9;--dim:#8b949e;--acc:#58a6ff;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--bd:#30363d}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--fg);font:14px/1.55 "Segoe UI",system-ui,sans-serif;padding:24px}
.wrap{max-width:1100px;margin:0 auto}
h1{font-size:22px;color:var(--acc);margin-bottom:4px}
h2{font-size:16px;color:var(--acc);border-bottom:1px solid var(--bd);padding-bottom:6px;margin:26px 0 12px}
.sub{color:var(--dim);font-size:12px;margin-bottom:18px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}
.card{background:var(--bg2);border:1px solid var(--bd);border-radius:10px;padding:14px}
.card .k{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.06em}
.card .v{font-size:15px;margin-top:6px;word-break:break-all}
.pill{display:inline-block;padding:2px 10px;border-radius:99px;font-size:11px;font-weight:600}
.p-ok{background:#12321e;color:var(--ok)}.p-warn{background:#332a12;color:var(--warn)}.p-bad{background:#3b1517;color:var(--bad)}.p-info{background:#12283d;color:var(--acc)}
table{width:100%;border-collapse:collapse;background:var(--bg2);border:1px solid var(--bd);border-radius:10px;overflow:hidden}
th,td{padding:7px 10px;text-align:left;border-bottom:1px solid var(--bd);font-size:12.5px;vertical-align:top}
th{background:#1c2128;color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.05em}
tr:last-child td{border-bottom:none}
.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:12px}
.det{color:var(--dim)}
footer{margin-top:30px;color:var(--dim);font-size:11px;text-align:center}
)CSS";
    o += "</style>\n</head>\n<body>\n<div class=\"wrap\">\n";
    o += "<h1>MVPALGORITHM Analiz Raporu</h1>\n";
    o += "<div class=\"sub\">Evrensel TLS callback tespiti + derleyici/packer analizi &middot; " +
         htmlEscape(r.filePath) + "</div>\n";

    // ozet kartlari
    o += "<div class=\"grid\">\n";
    o += "<div class=\"card\"><div class=\"k\">Derleyici</div><div class=\"v\">" + htmlEscape(r.compiler.product) +
         "</div><div class=\"det\">guven %.0f%%</div></div>\n";
    {
        char cb[32]; snprintf(cb, sizeof(cb), "%.0f", r.compiler.confidence);
        o = o.substr(0, o.size() - 32) + "</div><div class=\"det\">guven " + cb + "%</div></div>\n";
    }
    o += "<div class=\"card\"><div class=\"k\">TLS Durumu</div><div class=\"v\">" +
         std::string(r.tls.tlsDetected ? "<span class=\"pill p-ok\">TLS VAR</span>" : "<span class=\"pill p-bad\">TLS YOK</span>") +
         "</div><div class=\"det\">" + htmlEscape(r.tls.verdictTr) + "</div></div>\n";
    o += "<div class=\"card\"><div class=\"k\">Callback Sayisi</div><div class=\"v\">" +
         std::to_string(r.tls.callbackCount) +
         (r.tls.recoveredCallbackCount ? " <span class=\"pill p-warn\">+" + std::to_string(r.tls.recoveredCallbackCount) + " kurtarilan</span>" : "") +
         "</div><div class=\"det\">loader gorunumu" +
         std::string(r.tls.hiddenTls ? " &middot; <span class=\"pill p-warn\">GIZLI TLS</span>" : "") + "</div></div>\n";
    o += "<div class=\"card\"><div class=\"k\">Packer</div><div class=\"v\">" +
         htmlEscape(r.packer.packed ? r.packer.name : "yok (sarmalanmamis)") + "</div><div class=\"det\">entropi " +
         []{ char b[16]; snprintf(b, sizeof(b), "%.2f", 0.0); return std::string(b); }() + "</div></div>\n";
    o += "</div>\n";

    // TLS bulgulari
    o += "<h2>TLS Algoritma Bulgulari</h2>\n<table>\n<tr><th>ID</th><th>Algoritma</th><th>Kategori</th><th>Guven</th><th>Detay</th></tr>\n";
    for (const auto& fnd : r.tls.findings) {
        if (!fnd.fired) continue;
        std::string cls = fnd.confidence >= 70 ? "p-ok" : (fnd.confidence >= 40 ? "p-warn" : "p-info");
        char cb[16]; snprintf(cb, sizeof(cb), "%.0f%%", fnd.confidence);
        o += "<tr><td class=\"mono\">" + htmlEscape(fnd.algoId) + "</td><td>" + htmlEscape(fnd.algoName) +
             "</td><td><span class=\"pill " + cls + "\">" + htmlEscape(fnd.category) + "</span></td><td>" +
             cb + "</td><td class=\"det\">" + htmlEscape(fnd.detail) + "</td></tr>\n";
    }
    o += "</table>\n";

    // callback tablosu
    if (!r.tls.callbacks.empty()) {
        o += "<h2>Callback Dizisi</h2>\n<table>\n<tr><th>#</th><th>RVA</th><th>VA</th><th>Bolum</th><th>Exec</th><th>Prolog</th><th>Not</th></tr>\n";
        int i = 0;
        for (const auto& c : r.tls.callbacks) {
            char vb[32]; snprintf(vb, sizeof(vb), "0x%016llX", (unsigned long long)c.resolvedVA);
            char rb[16]; snprintf(rb, sizeof(rb), "0x%06X", c.rva == 0xFFFFFFFFu ? 0u : c.rva);
            o += "<tr><td>" + std::to_string(++i) + "</td><td class=\"mono\">" + rb + "</td><td class=\"mono\">" + vb +
                 "</td><td>" + htmlEscape(c.section) + "</td><td>" +
                 std::string(c.inExecSection ? "<span class=\"pill p-ok\">X</span>" : "<span class=\"pill p-bad\">NOEXEC</span>") +
                 "</td><td class=\"mono\">" + htmlEscape(c.prologBytes) + "</td><td class=\"det\">" + htmlEscape(c.note) + "</td></tr>\n";
        }
        o += "</table>\n";
    }

    // bolumler
    o += "<h2>Bolumler</h2>\n<table>\n<tr><th>Ad</th><th>virtSize</th><th>rawSize</th><th>Entropi</th><th>Bayraklar</th></tr>\n";
    for (const auto& s : r.pe.sections) {
        char eb[16]; snprintf(eb, sizeof(eb), "%.3f", s.entropy);
        std::string fl;
        if (s.characteristics & SEC_MEM_EXEC) fl += "X";
        if (s.characteristics & SEC_MEM_READ) fl += "R";
        if (s.characteristics & SEC_MEM_WRITE) fl += "W";
        o += "<tr><td>" + htmlEscape(s.name) + "</td><td>" + std::to_string(s.virtualSize) +
             "</td><td>" + std::to_string(s.rawSize) + "</td><td>" + eb + "</td><td class=\"mono\">" + fl + "</td></tr>\n";
    }
    o += "</table>\n";

    o += "<footer>MVPALGORITHM v1.0 &middot; PeDetect + i4MConsoleLoader birlesimi &middot; egitim amacli analiz araci</footer>\n";
    o += "</div>\n</body>\n</html>\n";
    return o;
}

} // namespace pedetect
