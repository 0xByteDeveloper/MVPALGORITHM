#!/usr/bin/env python3
# ============================================================================
# MVPALGORITHM - sentetik PE fixture uretici
# Her derleyici/packer TLS yerlesimini taklit eden test dosyalari uretir.
# Kullanim: python3 tests/make_fixtures.py <cikti_klasoru>
# ============================================================================
import struct, sys, os, zlib

FILE_ALIGN = 0x200
SEC_ALIGN  = 0x1000

def align(v, a): return (v + a - 1) & ~(a - 1)

def entropy(data):
    if not data: return 0.0
    from collections import Counter
    c = Counter(data); n = len(data); e = 0.0
    for k in c.values():
        p = k / n
        e -= p * (p.bit_length() and __import__('math').log2(p))
    return e

class PEBuilder:
    """Sentetik PE uretici: bolumler, dizinler, TLS, importlar, zengin veri."""
    def __init__(self, is64=True, imageBase=None, subsystem=3):
        self.is64 = is64
        self.base = imageBase if imageBase is not None else (0x140000000 if is64 else 0x400000)
        self.subsystem = subsystem
        self.sections = []       # (name, bytes_raw, virtual_size, chars, rva=None)
        self.dirs = {}           # idx -> (rva, size)
        self.epRva = 0x1000
        self.dllChars = 0x0160   # NX_COMPAT | DYNAMIC_BASE
        self.fileChars = 0x0022  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        self.linker = (14, 29)
        self.timeStamp = 0x5D9BC000
        self.rich = None         # bytes
        self.strings = []        # (offset_in_file, bytes)
        self.imports = []        # (dllname, [funcs])
        self.isDll = False

    def addSection(self, name, raw, vsize=None, chars=0x60000020):
        self.sections.append([name, raw, vsize if vsize is not None else max(len(raw), 1), chars])

    def build(self):
        is64 = self.is64
        nsec = len(self.sections)
        optSize = 240 if is64 else 224
        # ---- bolum RVAlarini hesapla ----
        hdrSize = 0x400  # basliklar (DOS stub + PE + sec tablosu)
        rva = SEC_ALIGN
        placements = []
        for name, raw, vsize, chars in self.sections:
            placements.append([name, raw, vsize, chars, rva, 0])
            rva = align(rva + max(vsize, len(raw)), SEC_ALIGN)
        imgSize = align(rva, SEC_ALIGN)
        # ---- dosya yerlesimleri ----
        fileOff = hdrSize
        for p in placements:
            p[5] = fileOff
            fileOff = align(fileOff + len(p[1]), FILE_ALIGN)
        fileSize = fileOff
        buf = bytearray(fileSize)

        # ---- DOS ----
        struct.pack_into('<H', buf, 0, 0x5A4D)
        struct.pack_into('<I', buf, 0x3C, 0x200)
        stub = (b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21"
                b"This program cannot be run in DOS mode.\r\r\n$")
        buf[0x40:0x40+len(stub)] = stub
        peOff = 0x200
        if self.rich:
            buf[0x80:0x80+len(self.rich)] = self.rich

        # ---- NT headers ----
        struct.pack_into('<I', buf, peOff, 0x00004550)
        struct.pack_into('<HHIIIHH', buf, peOff+4,
            (0x8664 if is64 else 0x014C), nsec, self.timeStamp,
            0, 0, optSize, self.fileChars | (0x2000 if self.isDll else 0))
        o = peOff + 24
        struct.pack_into('<HBB', buf, o, 0x20B if is64 else 0x10B, *self.linker)
        codeSize = sum(max(p[2], len(p[1])) for p in placements if p[3] & 0x20000000)
        initData = fileSize - hdrSize
        if is64:
            struct.pack_into('<III', buf, o+4, codeSize, initData, 0)
            struct.pack_into('<II', buf, o+16, self.epRva, 0x1000)
            struct.pack_into('<Q', buf, o+24, self.base)
            struct.pack_into('<II', buf, o+32, SEC_ALIGN, FILE_ALIGN)
            struct.pack_into('<HHHH', buf, o+40, 6, 0, 0, 0)   # OS/image versions
            struct.pack_into('<HH', buf, o+48, 6, 0)            # subsystem versions
            struct.pack_into('<I', buf, o+52, 0)                # Win32VersionValue
            struct.pack_into('<I', buf, o+56, imgSize)          # SizeOfImage
            struct.pack_into('<I', buf, o+60, hdrSize)          # SizeOfHeaders
            struct.pack_into('<I', buf, o+64, 0)                # CheckSum
            struct.pack_into('<H', buf, o+68, self.subsystem)
            struct.pack_into('<H', buf, o+70, self.dllChars)
            struct.pack_into('<QQQQ', buf, o+72, 0x100000, 0x1000, 0x100000, 0x10000)  # stacks/heaps
            struct.pack_into('<I', buf, o+104, 0)               # LoaderFlags
            struct.pack_into('<I', buf, o+108, 16)              # NumberOfRvaAndSizes
            dd = o + 112
        else:
            struct.pack_into('<III', buf, o+4, codeSize, initData, 0)
            struct.pack_into('<II', buf, o+16, self.epRva, 0x1000)
            struct.pack_into('<I', buf, o+28, self.base)
            struct.pack_into('<II', buf, o+32, SEC_ALIGN, FILE_ALIGN)
            struct.pack_into('<HHHH', buf, o+40, 6, 0, 0, 0)
            struct.pack_into('<HH', buf, o+48, 6, 0)
            struct.pack_into('<I', buf, o+52, 0)
            struct.pack_into('<I', buf, o+56, imgSize)
            struct.pack_into('<I', buf, o+60, hdrSize)
            struct.pack_into('<I', buf, o+64, 0)                # CheckSum
            struct.pack_into('<H', buf, o+68, self.subsystem)
            struct.pack_into('<H', buf, o+70, self.dllChars)
            struct.pack_into('<IIII', buf, o+72, 0x100000, 0x1000, 0x100000, 0x10000)  # stacks/heaps (DWORD)
            struct.pack_into('<I', buf, o+88, 0)                # LoaderFlags
            struct.pack_into('<I', buf, o+92, 16)               # NumberOfRvaAndSizes
            dd = o + 96
        for idx, (r, s) in self.dirs.items():
            struct.pack_into('<II', buf, dd + idx*8, r, s)
        # ---- section tablosu ----
        secTab = dd + 16*8
        for i, (name, raw, vsize, chars, srva, soff) in enumerate(placements):
            so = secTab + i*40
            buf[so:so+8] = name.encode().ljust(8, b'\x00')[:8]
            struct.pack_into('<IIII', buf, so+8, vsize, srva, len(raw), soff)
            struct.pack_into('<I', buf, so+36, chars)
        # ---- bolum verileri ----
        for name, raw, vsize, chars, srva, soff in placements:
            buf[soff:soff+len(raw)] = raw
        # ---- strings ----
        for off, s in self.strings:
            if off + len(s) <= fileSize: buf[off:off+len(s)] = s
        return bytes(buf), placements, self.base

    # ---- yardimcilar ----
    def rva_of(self, placements, filePos):
        """dosya offset -> RVA (yazarken cagrilmali, yerlesimlerden)"""
        # build cagrilmadan once kullanilamaz; alternatif olarak rva parametresi kullanin
        raise NotImplementedError

def make_import_rva_section(builder, placements_hint=None):
    """Import tablosu uretir (dosya icerigi + RVA hesabi) - kullanici build oncesi cagirir"""
    pass

# ============================================================================
#  Fixture uretim fonksiyonlari
# ============================================================================

def rich_header_msvc(build_no=29915):
    entries = [(0x00F4, build_no, 42), (0x00F3, build_no, 7), (0x00F1, build_no, 1)]
    key = 0x9E5C0001
    words = [0x536E6144, 0, 0, 0]
    for pid, bld, cnt in entries:
        words.append((pid << 16) | (bld & 0xFFFF)); words.append(cnt)
    blob = b"".join(struct.pack("<I", w ^ key) for w in words)
    return blob + struct.pack("<II", 0x68636952, key)

def std_code_x64(extra=b""):
    # MSVC tarzi giris: homeparams + cookie
    code = (b"\x48\x89\x5c\x24\x08"      # mov [rsp+8],rbx
            b"\x48\x89\x74\x24\x10"      # mov [rsp+10h],rsi
            b"\x57"                      # push rdi
            b"\x65\x48\x8b\x04\x25\x58\x00\x00\x00"  # mov rax,gs:[58h] TLS!
            b"\x48\x83\xec\x20"          # sub rsp,20h
            + extra +
            b"\x33\xc0"                  # xor eax,eax
            b"\xc3")                     # ret
    return code.ljust(0x400, b"\x00")

def std_code_x86(extra=b""):
    code = (b"\x55\x8b\xec"              # push ebp; mov ebp,esp
            b"\x64\xa1\x2c\x00\x00\x00"  # mov eax,fs:[2Ch] TLS!
            b"\x33\xc0\xc3")
    return code.ljust(0x400, b"\x00")

def rdata_with_dirs(is64, tlsRvaInSec=None):
    """rdata icerigi olustur; donus (bytes, icinde offsetler)"""
    # basit: yeterince bosluk
    return bytearray(0x800)

# --- ortak: import tablosu yaratma (kernel32) ---
def build_imports(is64, base, secRva, kernel_funcs=("ExitProcess", "GetCurrentThread")):
    """import tablosu verisi: RVA'li (secRva icinde yerlesir). donus (bytes, iatRva, oftRva, nfuncs)"""
    PS = 8 if is64 else 4
    funcs = [f.encode()+b"\x00" for f in kernel_funcs]
    dllname = b"KERNEL32.dll\x00"
    offName = 20
    offOFT = offName + len(dllname)
    offIAT = offOFT + PS*(len(funcs)+1)
    hintAreaStart = offIAT + PS*(len(funcs)+1) + 16   # dosya ici offset (secRva'ya gore)
    total = hintAreaStart + sum(2 + len(f) for f in funcs) + 16
    buf = bytearray(total)
    # hint/name ofsetleri
    hintOffs = []
    fo = hintAreaStart
    for f in funcs:
        hintOffs.append(fo)
        fo += 2 + len(f)
    for i, f in enumerate(funcs):
        struct.pack_into('<Q' if is64 else '<I', buf, offOFT + i*PS, secRva + hintOffs[i])
        struct.pack_into('<Q' if is64 else '<I', buf, offIAT + i*PS, secRva + hintOffs[i])
    struct.pack_into('<I', buf, offName, secRva + offName)
    struct.pack_into('<IIII', buf, 0, secRva + offOFT, 0, secRva + offName, secRva + offIAT)
    for i, f in enumerate(funcs):
        struct.pack_into('<H', buf, hintOffs[i], 0)
        buf[hintOffs[i]+2 : hintOffs[i]+2+len(f)] = f
    return bytes(buf), secRva + offIAT, secRva + offOFT, len(funcs)

def add_import_dir(builder, is64, secName=".rdata"):
    """builder'a import bolumu ekler; dirs[1] set edilir; donus (rdataSecIndex, iatRva)"""
    # bolum boyutunu importlar icin ayir
    n = 4
    PS = 8 if is64 else 4
    size = 0x400
    data = bytearray(size)
    return data, size

def make_tls_dir(is64, base, startRva=None, endRva=None, indexRva=None,
                 callbacks=None, zeroFill=0, chars=0):
    """IMAGE_TLS_DIRECTORY uretir. callbacks: VA listesi (None=NULL-only dizi)"""
    SS = 8 if is64 else 4
    PACK = '<QQQQII' if is64 else '<IIIIII'
    if callbacks is None: callbacks = [0]
    return struct.pack(PACK, startRva or 0, endRva or 0, indexRva or 0, callbacks or 0, zeroFill, chars)

# ============================================================================
#  ORNEK 1: MSVC VS2019 /MT TLS (2 callback: __scrt + __xl_a)
# ============================================================================
def fx_msvc_tls(out):
    is64 = True
    b = PEBuilder(is64)
    b.rich = rich_header_msvc()
    # .text
    text = std_code_x64()
    # .rdata: TLS dir + callback dizisi + import
    rdata = bytearray(0x800)
    # import tablosu ilk bolgeye
    imp, iatRva, _, _ = None, None, None, None
    # yerlesim: rdata RVA'yi sonradan biliriz; once build edip RVA'yi alacagiz (iki asamali)
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x20, chars=0x42000040)
    buf, pl, base = b.build()
    # yerlesimleri al
    secp = {p[0].decode() if isinstance(p[0], bytes) else p[0]: p for p in pl}
    rd = secp[".rdata"]
    rdRva, rdOff = rd[4], rd[5]
    tx = secp[".text"]
    txRva = tx[4]
    # TLS yapi + diziyi rdata'nin 0x500-0x700 bolgesine yaz
    tlsDirRva = rdRva + 0x500
    arrRva    = rdRva + 0x560
    idxRva    = rdRva + 0x5A0
    rawRva    = rdRva + 0x5C0
    cb1 = base + txRva + 0x10
    cb2 = base + txRva + 0x20
    PACK = '<QQQQII' if is64 else '<IIIIII'
    SS = 8 if is64 else 4
    tlsDir = struct.pack(PACK, base+rawRva, base+rawRva+8, base+idxRva, base+arrRva, 8, 0)
    arr = struct.pack('<Q', cb1) + struct.pack('<Q', cb2) + struct.pack('<Q', 0)
    # import tablosu
    impData, iatRva, oftRva, nf = build_imports(is64, base, rdRva)
    rdata2 = bytearray(rdata)
    rdata2[0:len(impData)] = impData
    rdata2[0x500:0x500+len(tlsDir)] = tlsDir
    rdata2[0x560:0x560+len(arr)] = arr
    # MSVC strings
    strs = b"Microsoft (R) Incremental Linker\x00api-ms-win-crt-runtime-l1-1-0.dll\x00ucrtbase.dll\x00vcruntime140.dll\x00"
    rdata2[0x600:0x600+len(strs)] = strs
    # reloc tablosu (TLS dizi slotlarina fixup): blok rdata sayfasi
    reloc = bytearray()
    pageRva = rdRva & ~0xFFF
    entries = [(0xA, arrRva & 0xFFF), (0xA, (arrRva+8) & 0xFFF), (0xA, (arrRva+16) & 0xFFF), (0, 0)]
    size = 8 + 2*len(entries)
    reloc += struct.pack('<II', pageRva, size)
    for t, o in entries: reloc += struct.pack('<H', (t<<12)|o)
    b2 = PEBuilder(is64)
    b2.rich = rich_header_msvc()
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rdata2), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", bytes(reloc).ljust(0x100, b"\x00"), chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)          # import
    b2.dirs[5] = (secp_final_reloc_rva := None) if False else (None, 0)
    buf2, pl2, base2 = None, None, None
    # reloc RVA'yi bilmek icin: .reloc 4. bolum, RVA = rdRva + 0x1000 ( tahmin)
    # guvenli yol: build onceki yerlesimle ayni olacaktir
    b3 = PEBuilder(is64)
    b3.rich = rich_header_msvc()
    b3.addSection(".text", text, chars=0x60500020)
    b3.addSection(".rdata", bytes(rdata2), chars=0x40100040)
    b3.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b3.addSection(".reloc", bytes(reloc).ljust(0x100, b"\x00"), chars=0x42000040)
    buf3, pl3, base3 = b3.build()
    pl3map = {p[0]: p for p in pl3}
    relocRva = pl3map[".reloc"][4]
    dataRva = pl3map[".data"][4]
    # dirs yaz: import, reloc, TLS
    b4 = PEBuilder(is64)
    b4.rich = rich_header_msvc()
    b4.addSection(".text", text, chars=0x60500020)
    b4.addSection(".rdata", bytes(rdata2), chars=0x40100040)
    b4.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b4.addSection(".reloc", bytes(reloc).ljust(0x100, b"\x00"), chars=0x42000040)
    b4.dirs[1] = (rdRva, 0x50)
    b4.dirs[5] = (relocRva, 0x100)
    b4.dirs[9] = (tlsDirRva, 40)
    buf4, pl4, base4 = b4.build()
    # Debug: RSDS pdb path
    pdb = b"RSDS" + b"\x11"*16 + struct.pack('<I', 1) + b"C:\\src\\mvp\\out\\app.pdb\x00"
    # .rdata sonuna debug yapisini koy (0x700)
    rdata2[0x700:0x700+len(pdb)] = pdb
    b4buf, pl4b, _ = b4.build()
    # son: debug dizini icin 7. dizin
    dbgRva = rdRva + 0x700
    b4.dirs[6] = (dbgRva, len(pdb))
    bufF, plF, baseF = b4.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 2: MSVC /MT minimal (dizi sadece NULL) - E01 "bos dizi"
# ============================================================================
def fx_msvc_tls_empty(out):
    b = PEBuilder(True)
    b.rich = rich_header_msvc()
    text = std_code_x64()
    rdata = bytearray(0x800)
    impData, iatRva, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    strs = b"Microsoft (R) Incremental Linker\x00"
    rdata[0x600:0x600+len(strs)] = strs
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500
    arrRva = rdRva + 0x560
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, 0, 0, base+rdRva+0x5A0, base+arrRva, 0, 0)
    arr = struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir; rr[0x560:0x560+8] = arr
    b2 = PEBuilder(True)
    b2.rich = rich_header_msvc()
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 3: MSVC + /INCREMENTAL (.textbss + E9 stub) + TLS
# ============================================================================
def fx_msvc_incremental(out):
    b = PEBuilder(True)
    b.rich = rich_header_msvc()
    # .textbss ilk bolum (raw yok)
    b.addSection(".textbss", b"", vsize=0x1000, chars=0xE0500020)
    text = b"\xe9" + struct.pack('<i', 0x30) + b"\x90"*0x30 + std_code_x64()[:0x300]
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x3000)
    rdata[0:len(impData)] = impData
    rdata[0x600:0x600+34] = b"Microsoft (R) Incremental Linker\x00"
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500; arrRva = rdRva + 0x560
    cb = base + plm[".text"][4] + 0x40
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, base+arrRva, 8, 0)
    arr = struct.pack('<Q', cb) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir; rr[0x560:0x560+16] = arr
    b2 = PEBuilder(True)
    b2.rich = rich_header_msvc()
    b2.addSection(".textbss", b"", vsize=0x1000, chars=0xE0500020)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 4: obfuskator RVA/VA karisikligi (callbacks RVA yazilmis) - S03
# ============================================================================
def fx_rva_as_rva(out):
    b = PEBuilder(True)
    b.rich = rich_header_msvc()
    text = std_code_x64()
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    rdata[0x600:0x600+34] = b"Microsoft (R) Incremental Linker\x00"
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500; arrRva = rdRva + 0x560
    cb1 = plm[".text"][4] + 0x10   # RVA olarak yaz
    cb2 = plm[".text"][4] + 0x20
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, arrRva, 8, 0)  # arrRva ham!
    arr = struct.pack('<Q', cb1) + struct.pack('<Q', cb2) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir; rr[0x560:0x560+24] = arr
    b2 = PEBuilder(True)
    b2.rich = rich_header_msvc()
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 5: VA goruntu disinda (obfuskator) - S14/E05
# ============================================================================
def fx_va_outside(out):
    b = PEBuilder(True)
    b.rich = rich_header_msvc()
    text = std_code_x64()
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    rdata[0x600:0x600+34] = b"Microsoft (R) Incremental Linker\x00"
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, 0x9000000000000000, 0x9000000000000008, base+rdRva+0x5A0, 0xBEEF000000000000, 8, 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir
    b2 = PEBuilder(True)
    b2.rich = rich_header_msvc()
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 6: Delphi (Borland) - .tls bolumu + SysInit yerlesimi
# ============================================================================
def fx_delphi_tls(out):
    b = PEBuilder(True)
    text = std_code_x64()
    itext = b"Embarcadero Delphi for Win64 compiler version 37.0\x00Borland\x00SysInit.pas\x00System.pas\x00IsMultiThread\x00"
    itext = itext.ljust(0x400, b"\x00")
    tlsSec = bytearray(0x200)
    tlsSec[0x80:0x80+8] = b"TlsStart\x00"[:8]
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".itext", itext, chars=0x40400040)
    b.addSection(".tls", bytes(tlsSec), chars=0xC0400040)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]; tlsRva = plm[".tls"][4]
    tlsDirRva = rdRva + 0x500; arrRva = rdRva + 0x560
    cb1 = base + tlsRva + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+tlsRva, base+tlsRva+0x100, base+rdRva+0x5A0, base+arrRva, 0, 0)
    arr = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir; rr[0x560:0x560+16] = arr
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".itext", itext, chars=0x40400040)
    b2.addSection(".tls", bytes(tlsSec), chars=0xC0400040)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 7: FPC - 1 callback
# ============================================================================
def fx_fpc_tls(out):
    b = PEBuilder(True)
    text = std_code_x64()
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    rdata[0x600:0x600+40] = b"Free Pascal Compiler version 3.2.2\x00FPC\x00"
    tlsSec = bytes(bytearray(0x100))
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".tls", tlsSec, chars=0xC0400040)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500; arrRva = rdRva + 0x560
    cb1 = base + plm[".text"][4] + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+plm[".tls"][4], base+plm[".tls"][4]+0x80, base+rdRva+0x5A0, base+arrRva, 0, 0)
    arr = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir; rr[0x560:0x560+16] = arr
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".tls", tlsSec, chars=0xC0400040)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 8: Go - dizin var, 0 callback
# ============================================================================
def fx_go_tls(out):
    b = PEBuilder(True)
    text = std_code_x64()
    rdata = bytearray(0x900)
    rdata[0x600:0x660] = b"go.buildid = aa/BB-CC\x00go1.24.1\x00runtime.tls_g\x00runtime\x00"
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500; arrRva = rdRva + 0x560
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, base+arrRva, 0, 0)
    arr = struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir; rr[0x560:0x560+8] = arr
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 9: Rust - 1 callback
# ============================================================================
def fx_rust_tls(out):
    b = PEBuilder(True)
    text = std_code_x64()
    rdata = bytearray(0x900)
    rdata[0x600:0x680] = b"rustc version 1.83.0 (90b35a623)\x00library\\std\x00.cargo\\registry\x00"
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500; arrRva = rdRva + 0x560
    cb1 = base + plm[".text"][4] + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, base+arrRva, 0, 0)
    arr = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir; rr[0x560:0x560+16] = arr
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 10: VMProtect - .vmp0/.vmp1, callbacks .vmp1 icinde, yuksek entropi
# ============================================================================
def fx_vmprotect_tls(out):
    b = PEBuilder(True)
    text = std_code_x64()
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000, ("LoadLibraryA", "GetProcAddress", "ExitProcess"))
    rdata[0:len(impData)] = impData
    rdata[0x600:0x640] = b"VMProtect 3.8.4\x00.vmp\x00"
    # yuksek entropili vmp verisi
    import random
    random.seed(1234)
    vmp1 = bytes(random.getrandbits(8) for _ in range(0x800))
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".vmp0", b"\x00"*0x10, vsize=0x1000, chars=0xE0500080)
    b.addSection(".vmp1", vmp1, chars=0xE0500020)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500
    vmp1Rva = plm[".vmp1"][4]
    arrRva = vmp1Rva + 0x100
    cb1 = base + vmp1Rva + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, base+arrRva, 0, 0)
    arr = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir
    # dizi .vmp1 icine yazilir
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".vmp0", b"\x00"*0x10, vsize=0x1000, chars=0xE0500080)
    vmp1b = bytearray(vmp1)
    vmp1b[0x100:0x100+16] = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    b2.addSection(".vmp1", bytes(vmp1b), chars=0xE0500020)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 11: Themida 3.x - TLS dizin KESIK (Size=0) + random bolum adlari
# ============================================================================
def fx_themida_size0(out):
    b = PEBuilder(True)
    text = std_code_x64()
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000, ("LoadLibraryA", "GetProcAddress"))
    rdata[0:len(impData)] = impData
    import random
    random.seed(99)
    them = bytes(random.getrandbits(8) for _ in range(0x900))
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".tza0", b"\x00"*0x10, vsize=0x1000, chars=0xE0500080)
    b.addSection(".tza1", them, chars=0xE0500020)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500
    nsp1Rva = plm[".tza1"][4]
    arrRva = nsp1Rva + 0x100
    cb1 = base + nsp1Rva + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, base+arrRva, 0, 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".nsp0", b"\x00"*0x10, vsize=0x1000, chars=0xE0500080)
    themB = bytearray(them)
    themB[0x100:0x100+16] = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    b2.addSection(".nsp1", bytes(themB), chars=0xE0500020)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 0)     # SIZE=0!
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 12: UPX - UPX0/UPX1 + callbacks UPX1 icinde
# ============================================================================
def fx_upx_tls(out):
    b = PEBuilder(True)
    text = std_code_x64()
    import random
    random.seed(7)
    upx1 = bytes(random.getrandbits(8) for _ in range(0x800))
    upx1 = upx1[:0x100] + b"UPX!UPX!$Info: This file is packed with the UPX\x00UPX!\x00" + upx1[0x140:]
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x4000, ("LoadLibraryA", "GetProcAddress", "VirtualProtect"))
    rdata[0:len(impData)] = impData
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection("UPX0", b"", vsize=0x2000, chars=0xE0500080)
    b.addSection("UPX1", upx1, chars=0xE0500020)
    b.addSection("UPX2", bytes(bytearray(0x100)), chars=0xC0300040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]
    tlsDirRva = rdRva + 0x500
    upx1Rva = plm["UPX1"][4]
    arrRva = upx1Rva + 0x200
    cb1 = base + upx1Rva + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+upx1Rva, base+upx1Rva+0x400, base+rdRva+0x5A0, base+arrRva, 0, 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir
    upx1b = bytearray(upx1)
    upx1b[0x200:0x200+16] = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection("UPX0", b"", vsize=0x2000, chars=0xE0500080)
    b2.addSection("UPX1", bytes(upx1b), chars=0xE0500020)
    b2.addSection("UPX2", bytes(bytearray(0x100)), chars=0xC0300040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 13: tuzak decoy - tum callback'ler 'ret' (C3)
# ============================================================================
def fx_decoy_tls(out):
    b = PEBuilder(True)
    b.rich = rich_header_msvc()
    # text'te sadece ret'ler
    text = b"\xc3"*0x40 + std_code_x64()[:0x300]
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    rdata[0x600:0x600+34] = b"Microsoft (R) Incremental Linker\x00"
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500; arrRva = rdRva + 0x560
    cb1 = base + plm[".text"][4]
    cb2 = base + plm[".text"][4] + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, base+arrRva, 0, 0)
    arr = struct.pack('<Q', cb1) + struct.pack('<Q', cb2) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir; rr[0x560:0x560+24] = arr
    b2 = PEBuilder(True)
    b2.rich = rich_header_msvc()
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 14: gizli TLS - dizin YOK, .tls bolumu + dizi + TEB erisimi VAR
# ============================================================================
def fx_hidden_tls(out):
    b = PEBuilder(True)
    text = std_code_x64()   # icinde gs:[58h] erisimi var
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    tlsSec = bytearray(0x200)
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".tls", bytes(tlsSec), chars=0xC0400040)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]; tlsRva = plm[".tls"][4]
    arrRva = tlsRva + 0x100
    cb1 = base + plm[".text"][4] + 0x10
    tlsb = bytearray(tlsSec)
    tlsb[0x100:0x100+16] = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".tls", bytes(tlsb), chars=0xC0400040)
    b2.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    # dirs[9] YOK!
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 15: header boslugunda TLS yapisi - S16
# ============================================================================
def fx_header_slack(out):
    b = PEBuilder(True)
    text = std_code_x64()
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    rdata[0x600:0x600+34] = b"Microsoft (R) Incremental Linker\x00"
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    # TLS yapisini header bolgesine koy: RVA 0x100 (bolumlerin alti, header alani)
    tlsDirRva = 0x100
    arrRva = rdRva + 0x560
    cb1 = base + plm[".text"][4] + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, base+arrRva, 0, 0)
    arr = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x560:0x560+16] = arr
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    # TLS yapisini dosyada RVA 0x100'e yaz (header slack)
    fb = bytearray(bufF)
    fb[0x100:0x100+40] = tlsDir
    open(out, "wb").write(bytes(fb))
    return out

# ============================================================================
#  ORNEK 16: 40 callback (S15)
# ============================================================================
def fx_many_callbacks(out):
    b = PEBuilder(True)
    text = std_code_x64()
    rdata = bytearray(0xA00)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    rdata[0x800:0x800+34] = b"Microsoft (R) Incremental Linker\x00"
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500; arrRva = rdRva + 0x600
    cbBase = base + plm[".text"][4] + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x8C0, base+rdRva+0x8C8, base+rdRva+0x5A0, base+arrRva, 0, 0)
    arr = b"".join(struct.pack('<Q', cbBase + i*0x10) for i in range(40)) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir; rr[0x600:0x600+len(arr)] = arr
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 17: PE32 (x86) sentetik TLS - 2 callback
# ============================================================================
def fx_pe32_tls(out):
    b = PEBuilder(False)
    text = std_code_x86()
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(False, 0x400000, 0x2000)
    rdata[0:len(impData)] = impData
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500; arrRva = rdRva + 0x560
    cb1 = base + plm[".text"][4] + 0x10
    cb2 = base + plm[".text"][4] + 0x20
    PACK = '<IIIIII'
    tlsDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, base+arrRva, 8, 0)
    arr = struct.pack('<I', cb1) + struct.pack('<I', cb2) + struct.pack('<I', 0)
    rr = bytearray(rdata); rr[0x500:0x500+24] = tlsDir; rr[0x560:0x560+12] = arr
    b2 = PEBuilder(False)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 24)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 18: kirli yapi (StartRaw > EndRaw) - E08
# ============================================================================
def fx_dirty_struct(out):
    b = PEBuilder(True)
    b.rich = rich_header_msvc()
    text = std_code_x64()
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    rdata[0x600:0x600+34] = b"Microsoft (R) Incremental Linker\x00"
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500; arrRva = rdRva + 0x560
    cb1 = base + plm[".text"][4] + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x900, base+rdRva+0x700, base+rdRva+0x5A0, base+arrRva, 0, 0)  # start>end!
    arr = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir; rr[0x560:0x560+16] = arr
    b2 = PEBuilder(True)
    b2.rich = rich_header_msvc()
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 19: Enigma (.enigma1/.enigma2)
# ============================================================================
def fx_enigma_tls(out):
    b = PEBuilder(True)
    text = std_code_x64()
    import random
    random.seed(5)
    enig1 = bytes(random.getrandbits(8) for _ in range(0x600))
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000, ("LoadLibraryA", "GetProcAddress", "VirtualAlloc"))
    rdata[0:len(impData)] = impData
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".enigma1", enig1, chars=0xE0500020)
    b.addSection(".enigma2", b"\x00"*0x100, chars=0xC0300040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]; enig1Rva = plm[".enigma1"][4]
    tlsDirRva = rdRva + 0x500; arrRva = enig1Rva + 0x100
    cb1 = base + enig1Rva + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, base+arrRva, 0, 0)
    arr = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir
    enig1b = bytearray(enig1)
    enig1b[0x100:0x100+16] = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".enigma1", bytes(enig1b), chars=0xE0500020)
    b2.addSection(".enigma2", b"\x00"*0x100, chars=0xC0300040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 20: ASPack (.aspack/.adata)
# ============================================================================
def fx_aspack_tls(out):
    b = PEBuilder(True)
    text = std_code_x64()
    import random
    random.seed(11)
    asp = bytes(random.getrandbits(8) for _ in range(0x600))
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000, ("LoadLibraryA", "GetProcAddress"))
    rdata[0:len(impData)] = impData
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".aspack", asp, chars=0xE0500020)
    b.addSection(".adata", b"\x00"*0x100, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]; aspRva = plm[".aspack"][4]
    tlsDirRva = rdRva + 0x500; arrRva = aspRva + 0x100
    cb1 = base + aspRva + 0x10
    PACK = '<QQQQII'
    tlsDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, base+arrRva, 0, 0)
    arr = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    rr = bytearray(rdata); rr[0x500:0x500+40] = tlsDir
    aspb = bytearray(asp)
    aspb[0x100:0x100+16] = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    b2 = PEBuilder(True)
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".aspack", bytes(aspb), chars=0xE0500020)
    b2.addSection(".adata", b"\x00"*0x100, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 21: VB6 - negatif TLS
# ============================================================================
def fx_vb6_notls(out):
    b = PEBuilder(True)
    # VB6: TLS erisimi YOK (runtime DLL yonetiyor)
    text = (b"\x55\x8b\xec\x68\x00\x00\x00\x00\xe8\x00\x00\x00\x00"
            b"\x33\xc0\x5d\xc3").ljust(0x400, b"\x00")
    rdata = bytearray(0x800)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    rdata[0x600:0x680] = b"MSVBVM60.DLL\x00VB5!Project1\x00This program was compiled with Visual Basic\x00"
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    bufF, _, _ = b.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  ORNEK 22: cift dizin (S17) - sahte + gercek
# ============================================================================
def fx_double_dir(out):
    b = PEBuilder(True)
    b.rich = rich_header_msvc()
    text = std_code_x64()
    rdata = bytearray(0xA00)
    impData, _, _, _ = build_imports(True, 0x140000000, 0x2000)
    rdata[0:len(impData)] = impData
    rdata[0x900:0x900+34] = b"Microsoft (R) Incremental Linker\x00"
    b.addSection(".text", text, chars=0x60500020)
    b.addSection(".rdata", bytes(rdata), chars=0x40100040)
    b.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    buf, pl, base = b.build()
    plm = {p[0]: p for p in pl}
    rdRva = plm[".rdata"][4]; relRva = plm[".reloc"][4]
    tlsDirRva = rdRva + 0x500; arrRva = rdRva + 0x560       # sahte: bos dizi
    tlsDir2Rva = rdRva + 0x800; arrRva2 = rdRva + 0x860     # gercek: 1 callback
    cb1 = base + plm[".text"][4] + 0x10
    PACK = '<QQQQII'
    fakeDir = struct.pack(PACK, base+rdRva+0x5C0, base+rdRva+0x5C8, base+rdRva+0x5A0, base+arrRva, 0, 0)
    realDir = struct.pack(PACK, base+rdRva+0x8C0, base+rdRva+0x8C8, base+rdRva+0x8A0, base+arrRva2, 0, 0)
    arr1 = struct.pack('<Q', 0)
    arr2 = struct.pack('<Q', cb1) + struct.pack('<Q', 0)
    rr = bytearray(rdata)
    rr[0x500:0x500+40] = fakeDir; rr[0x560:0x560+8] = arr1
    rr[0x800:0x800+40] = realDir; rr[0x860:0x860+16] = arr2
    b2 = PEBuilder(True)
    b2.rich = rich_header_msvc()
    b2.addSection(".text", text, chars=0x60500020)
    b2.addSection(".rdata", bytes(rr), chars=0x40100040)
    b2.addSection(".data", bytes(bytearray(0x200)), vsize=0x400, chars=0xC0300040)
    b2.addSection(".reloc", b"\x00"*0x40, chars=0x42000040)
    b2.dirs[1] = (rdRva, 0x50)
    b2.dirs[5] = (relRva, 0x40)
    b2.dirs[9] = (tlsDirRva, 40)   # sahteye isaret ediyor
    bufF, _, _ = b2.build()
    open(out, "wb").write(bufF)
    return out

# ============================================================================
#  MAIN
# ============================================================================
def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    cases = [
        ("fx01_msvc_tls_basic.exe",    fx_msvc_tls),
        ("fx02_msvc_tls_empty.exe",    fx_msvc_tls_empty),
        ("fx03_msvc_incremental.exe",  fx_msvc_incremental),
        ("fx04_rva_as_rva.exe",        fx_rva_as_rva),
        ("fx05_va_outside.exe",        fx_va_outside),
        ("fx06_delphi_tls.exe",        fx_delphi_tls),
        ("fx07_fpc_tls.exe",           fx_fpc_tls),
        ("fx08_go_tls.exe",            fx_go_tls),
        ("fx09_rust_tls.exe",          fx_rust_tls),
        ("fx10_vmprotect_tls.exe",     fx_vmprotect_tls),
        ("fx11_themida_size0.exe",     fx_themida_size0),
        ("fx12_upx_tls.exe",           fx_upx_tls),
        ("fx13_decoy_ret.exe",         fx_decoy_tls),
        ("fx14_hidden_tls.exe",        fx_hidden_tls),
        ("fx15_header_slack.exe",      fx_header_slack),
        ("fx16_many_callbacks.exe",    fx_many_callbacks),
        ("fx17_pe32_tls.exe",          fx_pe32_tls),
        ("fx18_dirty_struct.exe",      fx_dirty_struct),
        ("fx19_enigma_tls.exe",        fx_enigma_tls),
        ("fx20_aspack_tls.exe",        fx_aspack_tls),
        ("fx21_vb6_notls.exe",         fx_vb6_notls),
        ("fx22_double_dir.exe",        fx_double_dir),
    ]
    for name, fn in cases:
        path = fn(os.path.join(outdir, name))
        sz = os.path.getsize(path)
        print(f"  OK {name} ({sz} bayt)")
    print(f"\n{len(cases)} fixture uretildi -> {outdir}")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "samples/fixtures")
