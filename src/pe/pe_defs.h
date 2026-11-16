// ============================================================================
// PeDetect MVP - PE format structures and constants (saf C++17, bamsiz)
// ============================================================================
#pragma once
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

#pragma pack(push, 1)

struct IMAGE_DOS_HEADER_T {
    uint16_t e_magic;      // 'MZ'
    uint16_t e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc;
    uint16_t e_ss, e_sp, e_csum, e_ip, e_cs, e_lfarlc, e_ovno;
    uint16_t e_res[4];
    uint16_t e_oemid, e_oeminfo;
    uint16_t e_res2[10];
    int32_t  e_lfanew;     // offset of PE header
};

struct IMAGE_FILE_HEADER_T {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
};

struct IMAGE_OPTIONAL_HEADER32_T {
    uint16_t Magic;              // 0x10B
    uint8_t  MajorLinkerVersion, MinorLinkerVersion;
    uint32_t SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint, BaseOfCode, BaseOfData;
    uint32_t ImageBase;
    uint32_t SectionAlignment, FileAlignment;
    uint16_t MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    uint16_t MajorImageVersion, MinorImageVersion;
    uint16_t MajorSubsystemVersion, MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage, SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem, DllCharacteristics;
    uint32_t SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    uint32_t LoaderFlags, NumberOfRvaAndSizes;
    // data directories follow
};

struct IMAGE_OPTIONAL_HEADER64_T {
    uint16_t Magic;              // 0x20B
    uint8_t  MajorLinkerVersion, MinorLinkerVersion;
    uint32_t SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint, BaseOfCode;
    uint64_t ImageBase;
    uint32_t SectionAlignment, FileAlignment;
    uint16_t MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    uint16_t MajorImageVersion, MinorImageVersion;
    uint16_t MajorSubsystemVersion, MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage, SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem, DllCharacteristics;
    uint64_t SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    uint32_t LoaderFlags, NumberOfRvaAndSizes;
    // data directories follow
};

struct IMAGE_SECTION_HEADER_T {
    char     Name[8];
    uint32_t Misc_VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations, PointerToLinenumbers;
    uint16_t NumberOfRelocations, NumberOfLinenumbers;
    uint32_t Characteristics;
};

struct IMAGE_DATA_DIRECTORY_T { uint32_t VirtualAddress, Size; };

struct IMAGE_IMPORT_DESCRIPTOR_T {
    uint32_t OriginalFirstThunk;
    uint32_t TimeDateStamp, ForwarderChain;
    uint32_t Name;               // RVA of dll name
    uint32_t FirstThunk;
};

struct IMAGE_EXPORT_DIRECTORY_T {
    uint32_t Characteristics, TimeDateStamp;
    uint16_t MajorVersion, MinorVersion;
    uint32_t Name;
    uint32_t Base;
    uint32_t NumberOfFunctions, NumberOfNames;
    uint32_t AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals;
};

struct IMAGE_RESOURCE_DIRECTORY_T {
    uint32_t Characteristics, TimeDateStamp;
    uint16_t MajorVersion, MinorVersion;
    uint16_t NumberOfNamedEntries, NumberOfIdEntries;
};

struct IMAGE_RESOURCE_DIR_ENTRY_T {
    uint32_t NameOrId;
    uint32_t OffsetToData;       // high bit 1 => subdir
};

struct IMAGE_RESOURCE_DATA_ENTRY_T {
    uint32_t OffsetToDataRVA, Size, CodePage, Reserved;
};

struct IMAGE_DEBUG_DIRECTORY_T {
    uint32_t Characteristics, TimeDateStamp;
    uint16_t MajorVersion, MinorVersion;
    uint32_t Type;
    uint32_t SizeOfData;
    uint32_t AddressOfRawData;
    uint32_t PointerToRawData;
};

struct IMAGE_TLS_DIRECTORY64_T {
    uint64_t StartAddressOfRawData, EndAddressOfRawData;
    uint64_t AddressOfIndex, AddressOfCallBacks;
    uint32_t SizeOfZeroFill, Characteristics;
};

struct IMAGE_TLS_DIRECTORY32_T {
    uint32_t StartAddressOfRawData, EndAddressOfRawData;
    uint32_t AddressOfIndex, AddressOfCallBacks;
    uint32_t SizeOfZeroFill, Characteristics;
};

#pragma pack(pop)

// --- constants -------------------------------------------------------------
static const uint16_t MZ_MAGIC   = 0x5A4D;   // 'MZ'
static const uint32_t PE_MAGIC   = 0x00004550; // 'PE\0\0'
static const uint16_t OPT_MAGIC32 = 0x10B;
static const uint16_t OPT_MAGIC64 = 0x20B;

// data directory indices
enum DataDirIndex {
    DD_EXPORT       = 0,
    DD_IMPORT       = 1,
    DD_RESOURCE     = 2,
    DD_EXCEPTION    = 3,
    DD_SECURITY     = 4,
    DD_BASERELOC    = 5,
    DD_DEBUG        = 6,
    DD_ARCHITECTURE = 7,
    DD_GLOBALPTR    = 8,
    DD_TLS          = 9,
    DD_LOAD_CONFIG  = 10,
    DD_BOUND_IMPORT = 11,
    DD_IAT          = 12,
    DD_DELAY_IMPORT = 13,
    DD_COM_DESCR    = 14,
    DD_RESERVED     = 15
};

// DllCharacteristics bits
static const uint16_t DLLCHAR_HIGH_ENTROPY_VA = 0x0020;
static const uint16_t DLLCHAR_DYNAMIC_BASE    = 0x0040; // ASLR
static const uint16_t DLLCHAR_NX_COMPAT       = 0x0100; // DEP
static const uint16_t DLLCHAR_NO_SEH          = 0x0400;
static const uint16_t DLLCHAR_NO_BIND         = 0x0800;
static const uint16_t DLLCHAR_TERMINAL_AWARE  = 0x8000;
static const uint16_t DLLCHAR_GUARD_CF        = 0x4000; // /guard:cf
static const uint16_t DLLCHAR_APPCONTAINER    = 0x1000;

// section characteristics
static const uint32_t SEC_CNT_CODE  = 0x00000020;
static const uint32_t SEC_CNT_DATA  = 0x00000040;
static const uint32_t SEC_CNT_BSS   = 0x00000080;
static const uint32_t SEC_MEM_EXEC  = 0x20000000;
static const uint32_t SEC_MEM_READ  = 0x40000000;
static const uint32_t SEC_MEM_WRITE = 0x80000000;

// debug directory types
static const uint32_t DBG_COFF      = 1;
static const uint32_t DBG_CODEVIEW  = 2;
static const uint32_t DBG_FPO       = 3;
static const uint32_t DBG_MISC      = 4;
static const uint32_t DBG_EXCEPTION = 5;
static const uint32_t DBG_REPRO     = 16;
static const uint32_t DBG_EMBED_PDB = 17;

// subsystems
static const uint16_t SUB_NATIVE    = 1;
static const uint16_t SUB_GUI       = 2;
static const uint16_t SUB_CUI       = 3;
static const uint16_t SUB_CE        = 9;
static const uint16_t SUB_EFI_APP   = 10;
static const uint16_t SUB_XBOX      = 14;

// Rich header
static const uint32_t RICH_MAGIC_DANS  = 0x536E6144; // "DanS"
static const uint32_t RICH_MAGIC_RICH  = 0x68636952; // "Rich"

// resource type ids
static const uint32_t RES_RT_MANIFEST  = 24;
static const uint32_t RES_RT_VERSION   = 16;
static const uint32_t RES_RT_GROUPICON = 14;
static const uint32_t RES_RT_STRING    = 6;
static const uint32_t RES_RT_BITMAP    = 2;

// machine types
static const uint16_t MT_I386  = 0x014C;
static const uint16_t MT_AMD64 = 0x8664;
static const uint16_t MT_ARM   = 0x01C0;
static const uint16_t MT_ARM64 = 0xAA64;
static const uint16_t MT_IA64  = 0x0200;
static const uint16_t MT_RISCV64 = 0x5064;
