// ============================================================================
// PeDetect MVP - PE dosya ayristirici (saf C++17, Windows'a ozel bagimlilik yok)
// ============================================================================
#pragma once
#include <string>
#include <vector>
#include <map>
#include <cstdint>
#include "pe_defs.h"

namespace pedetect {

struct SectionInfo {
    std::string name;
    uint32_t    rva = 0;
    uint32_t    virtualSize = 0;
    uint32_t    rawOffset = 0;
    uint32_t    rawSize = 0;
    uint32_t    characteristics = 0;
    double      entropy = 0.0;
};

struct ImportInfo {
    std::string              dll;         // buyuk harfe cevrilmis
    std::vector<std::string> functions;
};

struct ExportInfo {
    std::string name;
    std::string forwarder;
    uint32_t    rva = 0;
    uint16_t    ordinal = 0;
};

struct RichEntry {
    uint32_t prodId;   // ust 16 bit
    uint32_t build;    // alt 16 bit
    uint32_t count;
};

struct DebugEntryInfo {
    uint32_t    type;
    std::string typeName;
    uint32_t    size;
    std::string detail;    // RSDS/NB10 pdb yolu vb.
};

struct ResourceStats {
    bool hasManifest = false;
    bool hasVersion  = false;
    int  iconGroups  = 0;
    int  stringTables = 0;
    int  bitmaps     = 0;
    std::map<std::string, std::string> versionStrings; // FileVersion, CompanyName...
    uint32_t fixedFileVersionMS = 0, fixedFileVersionLS = 0;
};

struct LoadConfigInfo {
    bool     valid = false;
    uint32_t size = 0;
    uint64_t securityCookie = 0;
    uint64_t seHandlerTable = 0;
    uint64_t seHandlerCount = 0;
    uint64_t guardCFCheckFunctionPointer = 0;
    uint64_t guardCFFunctionTable = 0;
    uint64_t guardCFFunctionCount = 0;
    uint32_t guardFlags = 0;
    uint32_t globalFlagsClear = 0;
    bool     hasCFGTable = false;
};

struct TlsInfo {
    bool     present = false;
    uint64_t callbacksVA = 0;
    int      callbackCount = 0;
};

struct PeInfo {
    // dosya
    uint64_t      fileSize = 0;
    bool          isDos = false;
    bool          isPe = false;
    bool          isPE32Plus = false;
    uint16_t      machine = 0;
    std::string   machineName;
    uint16_t      subsystem = 0;
    std::string   subsystemName;
    uint16_t      characteristics = 0;
    uint16_t      dllCharacteristics = 0;
    uint32_t      entryPointRva = 0;
    uint64_t      imageBase = 0;
    uint32_t      sizeOfImage = 0;
    uint32_t      sizeOfHeaders = 0;
    uint32_t      sectionAlignment = 0, fileAlignment = 0;
    uint8_t       linkerMajor = 0, linkerMinor = 0;
    uint32_t      timeStamp = 0;
    uint16_t      numberOfSections = 0;
    uint32_t      numberOfRvaAndSizes = 0;

    // dizinler
    uint32_t dirRVA[16] = {0};
    uint32_t dirSize[16] = {0};

    // bolumler
    std::vector<SectionInfo> sections;
    std::vector<ImportInfo>  imports;
    std::vector<ExportInfo>  exports;
    uint32_t                 exportDllName;

    std::string exportModuleName;

    // Rich header
    bool                  hasRich = false;
    uint32_t              richKey = 0;
    uint32_t              dansOffset = 0;
    std::vector<RichEntry> richEntries;

    // debug
    std::vector<DebugEntryInfo> debugEntries;
    std::string                 pdbPath;
    int                         fpoRecordCount = -1; // -1: yok

    // load config / tls
    LoadConfigInfo loadConfig;
    TlsInfo        tls;

    // kaynaklar
    ResourceStats resources;

    // overlay / imza
    uint64_t overlayOffset = 0, overlaySize = 0;
    bool     authenticodeSigned = false;
    uint32_t certTableSize = 0;

    // veri erisimi (imza taramasi icin)
    const uint8_t* data() const { return buf_.data(); }
    const std::vector<uint8_t>& buffer() const { return buf_; }

    // COFF sembol/string tablosu (stripped olmayan dosyalar icin)
    uint64_t coffSymTableOff = 0;
    uint32_t coffSymCount = 0;
    uint64_t coffStrTableOff = 0;

    // rva -> dosya offset (basarisizse SIZE_MAX)
    size_t rvaToOffset(uint64_t rva) const;
    // adreste okunabilir dongu
    bool readAt(size_t off, size_t count, void* out) const;
    std::string readCString(size_t off, size_t maxLen) const;

    std::vector<uint8_t> buf_;
    bool loadFromFile(const std::string& path);
    bool parse();
    bool loadAndParse(const std::string& path);
};

double shannonEntropy(const uint8_t* p, size_t len, size_t sampleStep = 1);
std::string asciiMachineName(uint16_t m);
std::string asciiSubsystemName(uint16_t s);

} // namespace pedetect
