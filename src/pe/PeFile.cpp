// ============================================================================
// PeDetect MVP - PE dosya ayristirici (saf C++17, bamsiz)
// ============================================================================
#include "PeFile.h"
#include "hash.h"
#include <cstdio>
#include <cstring>
#include <cmath>
#include <ctime>
#include <algorithm>
#include <fstream>
#include <sstream>
#ifdef _WIN32
#include <windows.h>
#endif

namespace pedetect {

// ------------------------------------------------------------- yardimcilar --
double shannonEntropy(const uint8_t* p, size_t len, size_t sampleStep) {
    if (!p || len == 0) return 0.0;
    if (sampleStep < 1) sampleStep = 1;
    size_t n = len / sampleStep;
    if (n == 0) n = 1;
    double freq[256] = {0};
    for (size_t i = 0; i < n; ++i) freq[p[i * sampleStep]] += 1.0;
    double ent = 0.0;
    for (int i = 0; i < 256; ++i) {
        if (freq[i] > 0) {
            double pr = freq[i] / double(n);
            ent -= pr * (log2(pr));
        }
    }
    return ent;
}

std::string asciiMachineName(uint16_t m) {
    switch (m) {
        case MT_I386:   return "x86 (i386/i486)";
        case MT_AMD64:  return "x64 (AMD64)";
        case MT_ARM:    return "ARM";
        case MT_ARM64:  return "ARM64";
        case MT_IA64:   return "Itanium (IA-64)";
        case MT_RISCV64: return "RISC-V 64";
        default: {
            char b[64]; sprintf(b, "Unknown (0x%04X)", m);
            return b;
        }
    }
}

std::string asciiSubsystemName(uint16_t s) {
    switch (s) {
        case SUB_NATIVE:  return "NATIVE";
        case SUB_GUI:     return "WINDOWS GUI";
        case SUB_CUI:     return "WINDOWS CUI (console)";
        case SUB_CE:      return "WINDOWS CE";
        case SUB_EFI_APP: return "EFI APPLICATION";
        case SUB_XBOX:    return "XBOX";
        default: {
            char b[64]; sprintf(b, "Unknown (%u)", s);
            return b;
        }
    }
}

// ------------------------------------------------------------------ yukleme --
// NOT: Windows'ta std::ifstream KULLANILMAZ. Zig/clang statik derlemesinde
// libstdc++ iostream/locale mekanizmasi Wine/qemu ortamlarinda (ve bazi
// sistemlerde) blok olabiliyor -> "program hicbir sey yazdirmiyor" belirtisi.
// Win32 ReadFile en dogrudan yol: locale yok, mutex yok, codecvt yok.
bool PeInfo::loadFromFile(const std::string& path) {
#ifdef _WIN32
    HANDLE h = CreateFileA(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER li;
    if (!GetFileSizeEx(h, &li) || li.QuadPart < 0 || li.QuadPart > (int64_t(1) << 40)) {
        CloseHandle(h); return false; // 1TB cap
    }
    size_t sz = size_t(li.QuadPart);
    bool ok = true;
    try { buf_.resize(sz); } catch (...) { CloseHandle(h); return false; }
    size_t total = 0;
    while (ok && total < sz) {
        DWORD chunk = (sz - total) > 0x40000000u ? 0x40000000u : DWORD(sz - total);
        DWORD got = 0;
        if (!ReadFile(h, buf_.data() + total, chunk, &got, nullptr) || got == 0) { ok = false; break; }
        total += got;
    }
    CloseHandle(h);
    if (!ok && sz > 0) return false;
    fileSize = sz;
    return true;
#else
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    std::streamoff sz = f.tellg();
    if (sz < 0 || sz > (int64_t(1) << 40)) return false; // 1TB cap
    buf_.resize(size_t(sz));
    f.seekg(0, std::ios::beg);
    if (sz > 0) f.read(reinterpret_cast<char*>(buf_.data()), sz);
    fileSize = size_t(sz);
    return bool(f) || sz == 0;
#endif
}

size_t PeInfo::rvaToOffset(uint64_t rva) const {
    if (!isPe) return size_t(-1);
    if (rva < sizeOfHeaders && rva < buf_.size()) return size_t(rva);
    for (const auto& s : sections) {
        uint64_t vs = s.virtualSize ? s.virtualSize : s.rawSize;
        if (rva >= s.rva && rva < s.rva + ((vs + sectionAlignment - 1) & ~uint64_t(sectionAlignment - 1))) {
            uint64_t delta = rva - s.rva;
            if (delta >= s.rawSize) {
                // bss benzeri: ham veri yok
                return size_t(-1);
            }
            return s.rawOffset + delta;
        }
    }
    return size_t(-1);
}

bool PeInfo::readAt(size_t off, size_t count, void* out) const {
    if (off == size_t(-1) || off > buf_.size() || count > buf_.size() - off) return false;
    memcpy(out, buf_.data() + off, count);
    return true;
}

std::string PeInfo::readCString(size_t off, size_t maxLen) const {
    if (off == size_t(-1) || off >= buf_.size()) return "";
    size_t end = std::min(buf_.size(), off + maxLen);
    size_t e = off;
    while (e < end && buf_[e] != 0) ++e;
    return std::string(reinterpret_cast<const char*>(buf_.data() + off), e - off);
}

namespace {

uint16_t u16(const uint8_t* p) { return uint16_t(p[0]) | uint16_t(p[1]) << 8; }
uint32_t u32(const uint8_t* p) { return uint16_t(p[0]) | uint16_t(p[1]) << 8 |
                                 uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }
uint64_t u64(const uint8_t* p) { return u32(p) | uint64_t(u32(p + 4)) << 32; }

std::string utf16ToUtf8(const uint16_t* w, size_t maxLen) {
    std::string out;
    for (size_t i = 0; i < maxLen && w[i]; ++i) {
        uint32_t cp = w[i];
        if (cp < 0x80) out += char(cp);
        else if (cp < 0x800) {
            out += char(0xC0 | (cp >> 6));
            out += char(0x80 | (cp & 0x3F));
        } else {
            out += char(0xE0 | (cp >> 12));
            out += char(0x80 | ((cp >> 6) & 0x3F));
            out += char(0x80 | (cp & 0x3F));
        }
    }
    return out;
}

} // namespace

// ------------------------------------------------------------------ parse --
bool PeInfo::parse() {
    isDos = false; isPe = false;
    if (buf_.size() < 64) return false;
    if (u16(buf_.data()) != MZ_MAGIC) return false;
    isDos = true;

    int32_t peOff = int32_t(u32(buf_.data() + 0x3C));
    if (peOff <= 0 || size_t(peOff) + 6 > buf_.size()) return false;
    if (u32(buf_.data() + peOff) != PE_MAGIC) return false;
    isPe = true;

    IMAGE_FILE_HEADER_T ifh;
    if (!readAt(peOff + 4, sizeof(ifh), &ifh)) return false;
    machine = ifh.Machine;
    machineName = asciiMachineName(machine);
    numberOfSections = ifh.NumberOfSections;
    timeStamp = ifh.TimeDateStamp;
    characteristics = ifh.Characteristics;
    coffSymTableOff = ifh.PointerToSymbolTable;
    coffSymCount = ifh.NumberOfSymbols;
    if (coffSymTableOff && coffSymTableOff + uint64_t(coffSymCount) * 18 + 4 < buf_.size())
        coffStrTableOff = coffSymTableOff + uint64_t(coffSymCount) * 18;

    size_t optOff = peOff + 4 + sizeof(ifh);
    if (optOff + 2 > buf_.size()) return false;
    uint16_t optMagic = u16(buf_.data() + optOff);
    isPE32Plus = (optMagic == OPT_MAGIC64);
    if (!isPE32Plus && optMagic != OPT_MAGIC32) return false;

    uint8_t linkerM, linkerMi;
    readAt(optOff + 2, 1, &linkerM);
    readAt(optOff + 3, 1, &linkerMi);
    linkerMajor = linkerM; linkerMinor = linkerMi;

    uint32_t addr = isPE32Plus ? u32(buf_.data() + optOff + 16) : u32(buf_.data() + optOff + 16);
    entryPointRva = addr;
    imageBase = isPE32Plus ? u64(buf_.data() + optOff + 24) : u32(buf_.data() + optOff + 28);
    sectionAlignment = u32(buf_.data() + optOff + 32);
    fileAlignment    = u32(buf_.data() + optOff + 36);
    sizeOfImage      = u32(buf_.data() + optOff + (isPE32Plus ? 56 : 56));
    sizeOfHeaders    = u32(buf_.data() + optOff + (isPE32Plus ? 60 : 60));
    subsystem        = u16(buf_.data() + optOff + (isPE32Plus ? 68 : 68));
    dllCharacteristics = u16(buf_.data() + optOff + (isPE32Plus ? 70 : 70));
    subsystemName = asciiSubsystemName(subsystem);

    size_t ddOff = optOff + (isPE32Plus ? 112 : 96);
    numberOfRvaAndSizes = u32(buf_.data() + optOff + (isPE32Plus ? 108 : 92));
    if (numberOfRvaAndSizes > 16) numberOfRvaAndSizes = 16;
    for (uint32_t i = 0; i < numberOfRvaAndSizes; ++i) {
        size_t o = ddOff + i * 8;
        if (o + 8 > buf_.size()) break;
        dirRVA[i] = u32(buf_.data() + o);
        dirSize[i] = u32(buf_.data() + o + 4);
    }

    // bolumler
    size_t secOff = optOff + ifh.SizeOfOptionalHeader;
    sections.clear();
    // COFF string tablosu (uzun bolum isimleri "/4" -> ".comment")
    size_t strTableOff = size_t(-1);
    if (ifh.PointerToSymbolTable && ifh.PointerToSymbolTable + uint64_t(ifh.NumberOfSymbols) * 18 + 4 < buf_.size())
        strTableOff = size_t(ifh.PointerToSymbolTable + uint64_t(ifh.NumberOfSymbols) * 18);
    for (uint16_t i = 0; i < numberOfSections; ++i) {
        size_t o = secOff + i * sizeof(IMAGE_SECTION_HEADER_T);
        if (o + sizeof(IMAGE_SECTION_HEADER_T) > buf_.size()) break;
        IMAGE_SECTION_HEADER_T sh;
        memcpy(&sh, buf_.data() + o, sizeof(sh));
        SectionInfo si;
        char nm[9]; memcpy(nm, sh.Name, 8); nm[8] = 0;
        si.name = nm;
        if (si.name.size() > 1 && si.name[0] == '/' && strTableOff != size_t(-1)) {
            // sayiyi string tablo offseti olarak coz
            size_t numEnd = 1;
            uint32_t strOff = 0;
            while (numEnd < si.name.size() && isdigit((unsigned char)si.name[numEnd])) {
                strOff = strOff * 10 + (si.name[numEnd] - '0');
                ++numEnd;
            }
            std::string longName = readCString(strTableOff + strOff, 64);
            if (!longName.empty()) si.name = longName;
        }
        si.rva = sh.VirtualAddress;
        si.virtualSize = sh.Misc_VirtualSize;
        si.rawOffset = sh.PointerToRawData;
        si.rawSize = sh.SizeOfRawData;
        si.characteristics = sh.Characteristics;
        if (si.rawSize > 0 && si.rawOffset + si.rawSize <= buf_.size() && si.rawSize < (1u << 30)) {
            size_t step = si.rawSize > (4u << 20) ? (si.rawSize / (4u << 20)) + 1 : 1;
            si.entropy = shannonEntropy(buf_.data() + si.rawOffset, si.rawSize, step);
        }
        sections.push_back(si);
    }

    // overlay: en son bolum sonu (sertifika sonrasina bakmayacagiz, imza overlay sayilmaz)
    uint64_t secEnd = 0;
    for (const auto& s : sections) {
        uint64_t e = uint64_t(s.rawOffset) + s.rawSize;
        if (e > secEnd && e <= buf_.size()) secEnd = e;
    }
    uint64_t certEnd = 0;
    if (dirSize[DD_SECURITY] > 0) {
        // sertifika tablosu dosyanin sonunda
        certEnd = uint64_t(dirRVA[DD_SECURITY]); // PE ozelinde dosya offsetidir
        if (certEnd == 0 || certEnd > buf_.size()) certEnd = secEnd;
    }
    overlayOffset = secEnd;
    overlaySize = buf_.size() > overlayOffset ? buf_.size() - overlayOffset : 0;
    if (dirSize[DD_SECURITY] > 0 && dirRVA[DD_SECURITY] >= overlayOffset &&
        dirRVA[DD_SECURITY] + dirSize[DD_SECURITY] >= buf_.size()) {
        overlaySize = 0; // sertifika sonrasi overlay yok
    }
    authenticodeSigned = dirSize[DD_SECURITY] > 0;
    certTableSize = dirSize[DD_SECURITY];

    // ---- importlar ----
    imports.clear();
    if (dirSize[DD_IMPORT] > 0 && dirRVA[DD_IMPORT]) {
        size_t off = rvaToOffset(dirRVA[DD_IMPORT]);
        for (int i = 0; i < 8192; ++i) {
            size_t o = off + size_t(i) * sizeof(IMAGE_IMPORT_DESCRIPTOR_T);
            if (o + sizeof(IMAGE_IMPORT_DESCRIPTOR_T) > buf_.size()) break;
            IMAGE_IMPORT_DESCRIPTOR_T d;
            memcpy(&d, buf_.data() + o, sizeof(d));
            if (d.OriginalFirstThunk == 0 && d.FirstThunk == 0 && d.Name == 0) break;
            ImportInfo imp;
            size_t no = rvaToOffset(d.Name);
            imp.dll = readCString(no, 256);
            for (auto& c : imp.dll) c = char(toupper((unsigned char)c));
            uint32_t thunk = d.OriginalFirstThunk ? d.OriginalFirstThunk : d.FirstThunk;
            size_t to = rvaToOffset(thunk);
            for (int j = 0; j < 32768; ++j) {
                uint64_t val;
                if (isPE32Plus) {
                    size_t fo = to + size_t(j) * 8;
                    if (fo + 8 > buf_.size()) break;
                    val = u64(buf_.data() + fo);
                } else {
                    size_t fo = to + size_t(j) * 4;
                    if (fo + 4 > buf_.size()) break;
                    val = u32(buf_.data() + fo);
                }
                if (val == 0) break;
                if (val & (isPE32Plus ? (1ull << 63) : (1u << 31))) {
                    imp.functions.push_back("#" + std::to_string(val & (isPE32Plus ? 0xFFFF : 0xFFFF)));
                } else {
                    size_t fo = rvaToOffset(val);
                    imp.functions.push_back(readCString(fo, 1024));
                }
            }
            imports.push_back(std::move(imp));
        }
    }

    // ---- exportlar ----
    exports.clear();
    if (dirSize[DD_EXPORT] > 0 && dirRVA[DD_EXPORT]) {
        size_t eo = rvaToOffset(dirRVA[DD_EXPORT]);
        IMAGE_EXPORT_DIRECTORY_T ed;
        if (eo != size_t(-1) && eo + sizeof(ed) <= buf_.size()) {
            memcpy(&ed, buf_.data() + eo, sizeof(ed));
            size_t nameOff = rvaToOffset(ed.Name);
            exportModuleName = readCString(nameOff, 256);
            uint32_t nFns = std::min<uint32_t>(ed.NumberOfFunctions, 65535);
            uint32_t nNames = std::min<uint32_t>(ed.NumberOfNames, 65535);
            size_t fnsOff = rvaToOffset(ed.AddressOfFunctions);
            size_t namesOff = rvaToOffset(ed.AddressOfNames);
            size_t ordOff = rvaToOffset(ed.AddressOfNameOrdinals);
            std::map<uint32_t, std::string> byOrd;
            for (uint32_t i = 0; i < nNames && namesOff != size_t(-1); ++i) {
                if (namesOff + (i + 1) * 4 > buf_.size() || ordOff + (i + 1) * 2 > buf_.size()) break;
                uint32_t nameRva = u32(buf_.data() + namesOff + i * 4);
                uint16_t ord = u16(buf_.data() + ordOff + i * 2);
                byOrd[ord] = readCString(rvaToOffset(nameRva), 512);
            }
            for (uint32_t i = 0; i < nFns && fnsOff != size_t(-1); ++i) {
                if (fnsOff + (i + 1) * 4 > buf_.size()) break;
                uint32_t fnRva = u32(buf_.data() + fnsOff + i * 4);
                if (fnRva == 0) continue;
                ExportInfo ex;
                ex.ordinal = uint16_t(i + ed.Base);
                ex.rva = fnRva;
                auto it = byOrd.find(i);
                if (it != byOrd.end()) ex.name = it->second;
                // forwarder kontrolu: EAT icindeki adrese isaret ediyorsa
                if (fnRva >= dirRVA[DD_EXPORT] && fnRva < dirRVA[DD_EXPORT] + dirSize[DD_EXPORT])
                    ex.forwarder = readCString(rvaToOffset(fnRva), 512);
                exports.push_back(std::move(ex));
            }
        }
    }

    // ---- Rich header ----
    // DOS stub sonrasindan PE header oncesine "Rich" markerini tara
    size_t scanStart = 0x40;
    size_t scanEnd = std::min(size_t(peOff), buf_.size());
    hasRich = false;
    for (size_t o = scanStart; o + 8 <= scanEnd; ++o) {
        if (u32(buf_.data() + o) == RICH_MAGIC_RICH) {
            richKey = u32(buf_.data() + o + 4);
            // DanS: Rich'ten geriye dogru XOR'lanmis marker
            for (size_t b = o; b > scanStart; --b) {
                if (u32(buf_.data() + b - 4) == (RICH_MAGIC_DANS ^ richKey)) {
                    dansOffset = uint32_t(b - 4);
                    hasRich = true;
                    break;
                }
            }
            if (hasRich) {
                // DanS + 3 pad dword atlanir, ardindan comp.id entry'lari gelir
                size_t cur = dansOffset + 4 + 12;
                size_t endMark = o;
                while (cur + 8 <= endMark) {
                    uint32_t id = u32(buf_.data() + cur) ^ richKey;
                    uint32_t cnt = u32(buf_.data() + cur + 4) ^ richKey;
                    RichEntry e;
                    e.prodId = id >> 16;
                    e.build  = id & 0xFFFF;
                    e.count  = cnt;
                    if (e.prodId != 0 || e.build != 0) richEntries.push_back(e);
                    cur += 8;
                }
            }
            break;
        }
    }

    // ---- debug dizini ----
    debugEntries.clear();
    pdbPath.clear();
    fpoRecordCount = -1;
    if (dirSize[DD_DEBUG] > 0 && dirRVA[DD_DEBUG]) {
        size_t doff = rvaToOffset(dirRVA[DD_DEBUG]);
        uint32_t n = dirSize[DD_DEBUG] / sizeof(IMAGE_DEBUG_DIRECTORY_T);
        n = std::min<uint32_t>(n, 512);
        for (uint32_t i = 0; i < n; ++i) {
            size_t o = doff + i * sizeof(IMAGE_DEBUG_DIRECTORY_T);
            if (o + sizeof(IMAGE_DEBUG_DIRECTORY_T) > buf_.size()) break;
            IMAGE_DEBUG_DIRECTORY_T d;
            memcpy(&d, buf_.data() + o, sizeof(d));
            DebugEntryInfo de;
            de.type = d.Type;
            de.size = d.SizeOfData;
            switch (d.Type) {
                case DBG_COFF: de.typeName = "COFF"; break;
                case DBG_CODEVIEW: de.typeName = "CODEVIEW"; break;
                case DBG_FPO: de.typeName = "FPO"; break;
                case DBG_MISC: de.typeName = "MISC"; break;
                case DBG_REPRO: de.typeName = "REPRO"; break;
                case DBG_EMBED_PDB: de.typeName = "EMBEDDED_PDB"; break;
                default: {
                    char b[32]; sprintf(b, "TYPE_%u", d.Type);
                    de.typeName = b;
                }
            }
            size_t ro = d.PointerToRawData;
            if (d.Type == DBG_CODEVIEW && ro + d.SizeOfData <= buf_.size() && d.SizeOfData >= 24) {
                const char* sig = reinterpret_cast<const char*>(buf_.data() + ro);
                if (memcmp(sig, "RSDS", 4) == 0 && d.SizeOfData >= 28) {
                    size_t pathOff = ro + 24; // 4 sig + 16 guid + 4 age
                    de.detail = readCString(pathOff, 512);
                    pdbPath = de.detail;
                } else if (memcmp(sig, "NB10", 4) == 0 && d.SizeOfData >= 20) {
                    size_t pathOff = ro + 16; // 4 sig + 4 timestamp + 4 age + 4? NB10: sig+ts+age+cv
                    de.detail = readCString(pathOff, 512);
                    pdbPath = de.detail;
                }
            }
            if (d.Type == DBG_FPO) fpoRecordCount = int(d.SizeOfData / 16);
            debugEntries.push_back(std::move(de));
        }
    }

    // ---- load config ----
    loadConfig.valid = false;
    if (dirSize[DD_LOAD_CONFIG] > 0 && dirRVA[DD_LOAD_CONFIG]) {
        size_t co = rvaToOffset(dirRVA[DD_LOAD_CONFIG]);
        if (co != size_t(-1) && co + 8 <= buf_.size()) {
            uint32_t sz = u32(buf_.data() + co);
            if (sz > buf_.size() - co) sz = uint32_t(buf_.size() - co);
            loadConfig.size = sz;
            loadConfig.valid = sz >= (isPE32Plus ? 96u : 72u);
            // IMAGE_LOAD_CONFIG_DIRECTORY alan ofsetleri:
            //  Size(0) TimeStamp(4) Version(8:2+2) GlobalFlagsClear(12) GlobalFlagsSet(16)
            //  CriticalSectionDefaultTimeout(20)
            //  PE32+: 5 ptr(24..63) ProcessAffinityMask(64) ProcessHeapFlags(72)
            //         CSDVersion(76:2) DependentLoadFlags(78:2) EditList(80)
            //         SecurityCookie(88) SEHandlerTable(96) SEHandlerCount(104)
            //         GuardCFCheck(112) GuardCFDispatch(120) GuardCFFunctionTable(128)
            //         GuardCFFunctionCount(136) GuardFlags(144)  [toplam 148]
            //  PE32 : 5 dword(24..43) ProcessHeapFlags(44) ProcessAffinityMask(48)
            //         CSDVersion(52:2) pad(54:2) EditList(56) SecurityCookie(60)
            //         SEHandlerTable(64) SEHandlerCount(68) GuardCFCheck(72)
            //         GuardCFFunctionTable(76) GuardCFFunctionCount(80) GuardFlags(84)
            if (sz >= 16) loadConfig.globalFlagsClear = u32(buf_.data() + co + 12);
            if (isPE32Plus) {
                if (sz >= 96) loadConfig.securityCookie = u64(buf_.data() + co + 88);
                if (sz >= 104) loadConfig.seHandlerTable = u64(buf_.data() + co + 96);
                if (sz >= 112) loadConfig.seHandlerCount = u64(buf_.data() + co + 104);
                if (sz >= 120) {
                    loadConfig.guardCFCheckFunctionPointer = u64(buf_.data() + co + 112);
                    loadConfig.hasCFGTable = loadConfig.guardCFCheckFunctionPointer != 0;
                }
                if (sz >= 136) loadConfig.guardCFFunctionTable = u64(buf_.data() + co + 128);
                if (sz >= 144) loadConfig.guardCFFunctionCount = u64(buf_.data() + co + 136);
                if (sz >= 148) loadConfig.guardFlags = u32(buf_.data() + co + 144);
            } else {
                if (sz >= 64) loadConfig.securityCookie = u32(buf_.data() + co + 60);
                if (sz >= 68) loadConfig.seHandlerTable = u32(buf_.data() + co + 64);
                if (sz >= 72) loadConfig.seHandlerCount = u32(buf_.data() + co + 68);
                if (sz >= 76) {
                    loadConfig.guardCFCheckFunctionPointer = u32(buf_.data() + co + 72);
                    loadConfig.hasCFGTable = loadConfig.guardCFCheckFunctionPointer != 0;
                }
                if (sz >= 80) loadConfig.guardCFFunctionTable = u32(buf_.data() + co + 76);
                if (sz >= 84) loadConfig.guardCFFunctionCount = u32(buf_.data() + co + 80);
                if (sz >= 88) loadConfig.guardFlags = u32(buf_.data() + co + 84);
            }
        }
    }

    // ---- TLS ----
    tls.present = false; tls.callbackCount = 0;
    if (dirSize[DD_TLS] > 0 && dirRVA[DD_TLS]) {
        size_t to = rvaToOffset(dirRVA[DD_TLS]);
        if (to != size_t(-1)) {
            tls.present = true;
            uint64_t cbVA = 0;
            if (isPE32Plus) {
                if (to + sizeof(IMAGE_TLS_DIRECTORY64_T) <= buf_.size()) {
                    IMAGE_TLS_DIRECTORY64_T t;
                    memcpy(&t, buf_.data() + to, sizeof(t));
                    cbVA = t.AddressOfCallBacks;
                }
            } else {
                if (to + sizeof(IMAGE_TLS_DIRECTORY32_T) <= buf_.size()) {
                    IMAGE_TLS_DIRECTORY32_T t;
                    memcpy(&t, buf_.data() + to, sizeof(t));
                    cbVA = t.AddressOfCallBacks;
                }
            }
            tls.callbacksVA = cbVA;
            if (cbVA) {
                uint64_t cbRva = cbVA - imageBase;
                size_t cbo = rvaToOffset(cbRva);
                if (cbo != size_t(-1)) {
                    for (int i = 0; i < 64; ++i) {
                        uint64_t v;
                        if (isPE32Plus) {
                            size_t o = cbo + i * 8;
                            if (o + 8 > buf_.size()) break;
                            v = u64(buf_.data() + o);
                        } else {
                            size_t o = cbo + i * 4;
                            if (o + 4 > buf_.size()) break;
                            v = u32(buf_.data() + o);
                        }
                        if (v == 0) break;
                        tls.callbackCount++;
                    }
                }
            }
        }
    }

    // ---- kaynaklar (version info, manifest, ikon) ----
    resources = ResourceStats();
    if (dirSize[DD_RESOURCE] > 0 && dirRVA[DD_RESOURCE]) {
        size_t ro = rvaToOffset(dirRVA[DD_RESOURCE]);
        if (ro != size_t(-1)) {
            // agac: tip -> id -> dil
            auto dirEntries = [&](size_t dirOff, std::vector<uint32_t>& names,
                                  std::vector<uint32_t>& offsets) {
                if (dirOff + sizeof(IMAGE_RESOURCE_DIRECTORY_T) > buf_.size()) return;
                IMAGE_RESOURCE_DIRECTORY_T rd;
                memcpy(&rd, buf_.data() + dirOff, sizeof(rd));
                int total = rd.NumberOfNamedEntries + rd.NumberOfIdEntries;
                for (int i = 0; i < total && i < 256; ++i) {
                    size_t o = dirOff + sizeof(IMAGE_RESOURCE_DIRECTORY_T) + i * 8;
                    if (o + 8 > buf_.size()) break;
                    uint32_t nm = u32(buf_.data() + o);
                    uint32_t of = u32(buf_.data() + o + 4);
                    names.push_back(nm);
                    offsets.push_back(of);
                }
            };
            std::vector<uint32_t> tNames, tOffs;
            dirEntries(ro, tNames, tOffs);
            for (size_t i = 0; i < tOffs.size(); ++i) {
                uint32_t type = tNames[i] & 0x7FFFFFFF;
                bool isSub = (tOffs[i] & 0x80000000) != 0;
                if (!isSub) continue;
                size_t subOff = ro + (tOffs[i] & 0x7FFFFFFF);
                if (type == RES_RT_VERSION) resources.hasVersion = true;
                if (type == RES_RT_MANIFEST) resources.hasManifest = true;
                if (type == RES_RT_GROUPICON) resources.iconGroups++;
                if (type == RES_RT_STRING) resources.stringTables++;
                if (type == RES_RT_BITMAP) resources.bitmaps++;
                if (type != RES_RT_VERSION) continue;
                // id seviyesi
                std::vector<uint32_t> iNames, iOffs;
                dirEntries(subOff, iNames, iOffs);
                for (size_t j = 0; j < iOffs.size(); ++j) {
                    if (!(iOffs[j] & 0x80000000)) continue;
                    std::vector<uint32_t> lNames, lOffs;
                    dirEntries(ro + (iOffs[j] & 0x7FFFFFFF), lNames, lOffs);
                    for (size_t k = 0; k < lOffs.size(); ++k) {
                        if (lOffs[k] & 0x80000000) continue;
                        size_t de = ro + lOffs[k];
                        if (de + sizeof(IMAGE_RESOURCE_DATA_ENTRY_T) > buf_.size()) continue;
                        IMAGE_RESOURCE_DATA_ENTRY_T dat;
                        memcpy(&dat, buf_.data() + de, sizeof(dat));
                        size_t vo = rvaToOffset(dat.OffsetToDataRVA);
                        if (vo == size_t(-1) || vo + dat.Size > buf_.size()) continue;
                        // VS_VERSIONINFO
                        const uint8_t* vp = buf_.data() + vo;
                        size_t vlen = dat.Size;
                        if (vlen < 40) continue;
                        size_t cur = 6; // wLength wValueLength wType
                        auto wstr = [&](size_t& pos) -> std::string {
                            if (pos + 2 > vlen) return "";
                            const uint16_t* w = reinterpret_cast<const uint16_t*>(vp + pos);
                            size_t cap = (vlen - pos) / 2;
                            std::string s = utf16ToUtf8(w, cap);
                            while (pos + 2 <= vlen && (w[pos/2] || pos/2 < cap)) {
                                if (w[pos/2] == 0) { pos += 2; break; }
                                pos += 2;
                            }
                            return s;
                        };
                        std::string szKey = wstr(cur);
                        cur = (cur + 3) & ~size_t(3);
                        if (szKey == "VS_VERSION_INFO" && cur + 52 <= vlen) {
                            uint32_t sig = u32(vp + cur);
                            if (sig == 0xFEEF04BD) {
                                resources.fixedFileVersionMS = u32(vp + cur + 8);
                                resources.fixedFileVersionLS = u32(vp + cur + 12);
                            }
                        }
                        cur += 52;
                        cur = (cur + 3) & ~size_t(3);
                        // cocuklar: StringFileInfo / VarFileInfo
                        while (cur + 6 <= vlen) {
                            size_t childStart = cur;
                            uint32_t cLen = u16(vp + cur);
                            if (cLen == 0 || cLen > vlen - cur) break;
                            size_t cc = cur + 6;
                            std::string cKey = wstr(cc);
                            cc = (cc + 3) & ~size_t(3);
                            if (cKey == "StringFileInfo") {
                                while (cc + 6 <= childStart + cLen) {
                                    size_t tblStart = cc;
                                    uint32_t tLen = u16(vp + cc);
                                    if (tLen == 0 || tLen > childStart + cLen - cc) break;
                                    size_t tc = cc + 6;
                                    std::string tKey = wstr(tc); // "040904b0"
                                    tc = (tc + 3) & ~size_t(3);
                                    while (tc + 6 <= tblStart + tLen) {
                                        uint32_t sLen = u16(vp + tc);
                                        if (sLen == 0 || sLen > tblStart + tLen - tc) break;
                                        size_t sc = tc + 6;
                                        std::string sKey = wstr(sc);
                                        sc = (sc + 3) & ~size_t(3);
                                        size_t valStart = sc;
                                        std::string sVal = wstr(sc);
                                        if (!sKey.empty())
                                            resources.versionStrings[sKey] = sVal;
                                        (void)valStart;
                                        tc = (tc + sLen + 3) & ~size_t(3);
                                    }
                                    cc = (cc + tLen + 3) & ~size_t(3);
                                }
                            }
                            cur = (childStart + cLen + 3) & ~size_t(3);
                        }
                    }
                }
            }
        }
    }

    return true;
}

bool PeInfo::loadAndParse(const std::string& path) {
    if (!loadFromFile(path)) return false;
    return parse();
}

} // namespace pedetect
