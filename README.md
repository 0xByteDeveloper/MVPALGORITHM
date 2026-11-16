# MVPALGORITHM

**Evrensel TLS Callback Tespit Motoru — PeDetect + i4MConsoleLoader birleşimi**

> God-tier C++17 PE analiz aracı: bir Windows PE dosyasının (exe/dll, x64/x86)
> **TLS callback'lerini HANGİ derleyiciyle, HANGİ ayarlarla, HANGİ packer'la
> sarmalanmış olursa olsun** bulur; aynı zamanda derleyici/toolchain, build
> ayarları, calling convention ve packer tespiti yapar; Windows'ta dosyayı
> **hiç çalıştırmadan** belleğe map edip doğrular.

- **56 algoritma**, 5 kategori: `S` (statik dosya), `C` (derleyici-özel düzen), `P` (packer-özel davranış), `M` (bellek/map), `E` (anti-analysis)
- **27 otomatik test senaryosu — %100 geçen** test süiti (gerçek mingw derlemeleri + 22 sentetik düzen)
- Sıfır bağımlılık: saf C++17 + WinAPI (Linux test CLI'ı saf stdlib)

---

## Neden klasik tespit yetmez?

Klasik araçlar `DataDirectory[9] → AddressOfCallBacks → NULL'a kadar oku` yolunu izler.
Bu yol şuralarda **kırlar** ve MVPALGORITHM her biri için ayrı algoritma kurar:

| Senaryo | Klasik araç | MVPALGORITHM |
|---|---|---|
| Packer dizini kırpmış (`Size=0`) — **Themida** tarzı | kaçar | `S02`: yapıyı RVA'dan okur |
| Dizin tamamen silinmiş | kaçar | `S04/S05/S08/S09/S10/S06`: bölüm + kod + reloc kanıtlarıyla gizli TLS'i bulur (`E04`) |
| Callback'ler NULL arkasında (zig/lld `.CRT$XL*` sıralama hatası ya da kasıtlı gizleme) | 0 görür | `E06`: NULL-anomali + geçerli-exec işaretçi **kurtarma** (loader görünümü ayrı raporlanır) |
| Dizide RVA yazılmış (VA beklenirken) | çöker/yanlış | `S03`: RVA-fallback |
| Sahte dizi + gerçek dizi ikinci yapıda | 0 görür | `S17`: çift-yapı taraması, gerçek diziyi devralır |
| Yapı header boşluğunda | bulamaz | `S16` |
| Tüm callback'ler `ret` (decoy) | "N callback" der | `S11/S12`: gövde bayt sınıfı → decoy kararı |
| Callback BSS-benzeri bölgede (dinamik/decrypt'li) | yanlış pozitif | `S18/E02`: "çalışma anında üretilir" kararı |
| Görüntü-dışı VA (özel loader/injector) | yanlış | `S14/E05/P12` |
| 40+ callback zinciri | sınırı yok sanır | `S15` alarmı |

Tam matrisler: **[docs/report.html](docs/report.html)** — derleyici ve packer başarı tabloları.

---

## Özellikler

### 1) Evrensel TLS tespiti (56 algoritma — `src/tls/`)
- Statik çekirdek: `S01–S18` — dizin çözümü, kesik dizin, RVA/VA karışıklığı,
  adlı-bölüm ve ham işaretçi taraması, **relocation geri-izleme**, ham-veri aralığı,
  `.tls` bölüm imzası, EP/genel kod içinde `gs:[58h]`/`fs:[2Ch]` TEB erişimi,
  gövde-bayt doğrulama, sayı eşiği, çift dizin, header-boşluğu.
- Derleyici düzenleri: `C01–C12` — MSVC `__xl_a..__xl_z` + `__tls_index`
  (VS2013→VS2022, /INCREMENTAL, /clr mixed, /GS), MinGW `&__xl_a+1` NULL-dummy
  hilesi, llvm-mingw/clang-cl, **zig/lld `.CRT$XL*` sıralama tuzağı**,
  Delphi/Rad Studio/C++Builder SysInit `.tls`, FPC, VB5/6, .NET/C++/CLI, Go, Rust, MASM.
- Packer düzenleri: `P01–P12` — Themida/WinLicense (kesik dizin + rastgele
  yüksek-entropili bölümler), VMProtect (.vmp'ye taşınan dizi), UPX, Enigma,
  ASPack, MPRESS, PECompact, Obsidium, genel packer, PE-Armor/StarForce,
  .NET obfuskatörleri, özel loader.
- Anti-analysis: `E01–E08` — decoy, dinamik callback, sarmalanmış callback
  (ent>7.0), gizli TLS, genişletilmiş VA denetimi, NULL-anomali + kurtarma,
  EP→TLS thunk, yapı tutarlılığı.
- Bellek (Windows, PEManualMapper ile): `M01–M06` — mapped dizi gezinme,
  reloc-düzeltme doğrulama, `PAGE_*` koruma bağlamı, dump-diff, hafif
  disassembly sınıfı, **OS loader TLS slot simülasyonu (kod çalıştırılmaz)**.

### 2) Derleyici / toolchain tespiti (`src/detect/CompilerDetect.cpp`)
MSVC (Rich header `DanS/Rich` XOR çözümü + comp.id → VS sürümü, linker sürümü,
CRT importları), Clang/llvm-mingw/clang-cl, MinGW-w64 GCC, Delphi/C++Builder,
FPC, VB5/6, .NET (COM+ dizini + ILONLY), Go, Rust, Intel C++, Python
(PyInstaller/Nuitka), AutoIt, NSIS, Inno Setup; dil tespiti (C/C++/Pascal/Go/IL...).

### 3) Build ayarı tespiti
`/GS` stack cookie, `/guard:cf` CFG, DEP/ASLR/HighEntropyVA/NO_SEH, `/Oy` FPO,
`/hotpatch`, `/homeparams`, `/INCREMENTAL` (.textbss + E9 stub), `/RTC1` (debug),
C++ EH modeli (/EHsc, Itanium), `.pdata` unwind, RTTI (`.?AV` / `_ZTS`),
`/MD` vs `/MT` (debug DLL'ler ayrıca), debug info (RSDS/NB10 PDB yolu, DWARF),
fonksiyon hizalaması, calling convention (dekorlu isim + `ret N` gövde analizi).

### 4) Packer tespiti (`src/detect/PackerDetect.cpp`)
25+ aile imza DB'si (bölüm + dize + import kanıtları): UPX, MPRESS, ASPack,
Themida/WinLicense, VMProtect, Enigma, PECompact, Obsidium, PE-Armor, StarForce,
MoleBox, PEBundle, Neolite, Shrinker, Mew, FSG, Petite, Safengine, EXECryptor,
PELock, NsPack, JiaJia, ZProtect, Code Virtualizer, Denuvo + genel
yüksek-entropi/iskelet-import sezgisi + overlay şüphesi.

### 5) i4MConsoleLoader entegrasyonu (`src/loader/PEManualMapper.h`)
Windows'un *dosya → process belleği* dönüşümünün 8 aşamalı birebir emülasyonu
(header doğrulama, VirtualAlloc tercih-edilen-base, header kopyalama,
section map, base relocation, IAT snap, ImageBase güncelleme, PAGE_* korumaları)
+ **TLS callback raporu — kod çalıştırılmaz**. CLI: `--map --dump out.bin`,
GUI: "Map + TLS" düğmesi. M01–M06 algoritmaları mapped görüntüde yeniden doğrular.

---

## Derleme

### Gereksinim
- Linux: `g++` (C++17). Windows hedefleri için **mingw-w64** ya da **zig cc**.
- Windows: MSYS2/WinLibs mingw-w64 (ya da zig).

```bash
./build.sh linux            # Linux test CLI -> build/mvp_cli
./build.sh win              # Windows x64+x86 (mingw varsa onu, yoksa zig'i kullanir)
./build.sh win zig          # zig cc ile zorla (x64+x86 CLI+GUI)
./build.sh all              # linux + win
```

Windows'ta yerel derleme: `build_windows.bat` (mingw-w64 PATH'te olmalı).

Çıktılar: `build/MVPALGORITHM_{CLI,GUI}_{x64,x86}.exe`

> Not: GUI x64 + x86 derlenir (Win32, saf WinAPI, ImGui/D3D bağımlılığı YOK);
> CLI `-static` derlenir, hedef sistemde ek CRT gerektirmez.

### Testler
```bash
python3 tests/make_fixtures.py samples/fixtures   # 22 sentetik düzen üretir
python3 tests/run_tests.py                        # 27 senaryoyu koşar -> REPORT.md
```
Gerçek mingw örnekleri `samples/out/` içindedir (zig cc ile derlendi;
`tls_test.c`, `tls_cpp.cpp`, `tls_dll.c`, `no_tls.c` kaynakları `samples/src/`).

---

## Kullanım

```
MVPALGORITHM_CLI_x64.exe dosya.exe              # tam metin rapor (TR+EN)
MVPALGORITHM_CLI_x64.exe dosya.dll --json       # makine-okunur JSON
MVPALGORITHM_CLI_x64.exe dosya.exe --tls-only   # yalnızca TLS bölümü
MVPALGORITHM_CLI_x64.exe dosya.exe --map        # (Windows) bellek map + M01-M06
MVPALGORITHM_CLI_x64.exe dosya.exe --map --dump mapped.bin
MVPALGORITHM_CLI_x64.exe dosya.exe --html rapor.html
MVPALGORITHM_CLI_x64.exe --algos                # 56 algoritma tablosu
```

GUI: dosya seç / pencereye sürükle → **Analiz Et** → **Map + TLS (M01-M06)**.

Örnek çıktı (sentetik MSVC düzeni):
```
TLS detected          : YES
Verdict (TR)          : TLS bulundu (dizin RVA 0x2500, boyut 0x28) | callback(loader): 2 | guven: 100% | MSVC duzeni
Callbacks (loader view) : 2
  [S01] TLS_DIRECTORY_PARSE        : (100%) Standart TLS dizini: RVA 0x2500 ...
  [S06] RELOC_TABLE_BACKTRACE      : (90%)  Relocation tablosu callback dizi slotlarindan 2 tanesini duzeltiyor ...
  [S09] ENTRY_TLS_ACCESS_SCAN      : (70%)  Giris noktasinda TLS dizisi erisimi (gs:[0x58]) ...
  [C01] MSVC_XL_ARRAY              : (90%)  MSVC yerlesimi: __xl_a..__xl_z ...
  [C02] MSVC_TLS_INDEX             : (85%)  __tls_index adresi goruntu icinde ...
```

---

## Proje yapısı

```
MVPALGORITHM/
├── build.sh / build_windows.bat     # Linux + Windows derleme (mingw veya zig)
├── src/
│   ├── pe/PeFile.* pe_defs.h        # PE32/PE32+ parser (Rich, TLS, load config, kaynaklar)
│   ├── tls/
│   │   ├── TlsEngine.h/.cpp         # 56-algoritma tablosu + orkestrator + kararı
│   │   ├── TlsInternal.h            # dahili arayüz (yardımcılar + grup imzaları)
│   │   ├── TlsAlgoStatic.cpp        # S01-S18 + E01-E08
│   │   ├── TlsAlgoCompiler.cpp      # C01-C12 (MSVC/MinGW/LLVM/Delphi/FPC/Go/Rust/...)
│   │   ├── TlsAlgoPacker.cpp        # P01-P12 (Themida/VMProtect/UPX/Enigma/...)
│   │   └── TlsAlgoMemory.cpp        # M01-M06 (mapped, Windows)
│   ├── detect/
│   │   ├── CompilerDetect.cpp       # derleyici + build ayarı + calling convention
│   │   └── PackerDetect.cpp         # 25+ packer imza DB
│   ├── loader/PEManualMapper.h      # i4M Windows loader emülasyonu (kod çalıştırmaz)
│   ├── core/Analysis.h Reporter.* StringIndex.h
│   ├── cli/main.cpp                 # CLI (--json/--tls-only/--map/--dump/--html/--algos)
│   ├── gui/gui_main.cpp             # Win32 GUI (drag&drop, ListView, Map+TLS düğmesi)
│   └── util/hash.cpp                # MD5/SHA1/SHA256/CRC32 (bağımsız)
├── samples/
│   ├── src/                         # TLS'li gerçek örnek kaynakları (C/C++/DLL)
│   ├── out/                         # zig cc ile derlenmiş gerçek örnekler
│   └── fixtures/                    # 22 sentetik düzen (tests/make_fixtures.py)
├── tests/
│   ├── make_fixtures.py             # sentetik PE üretici (MSVC/Delphi/packer düzenleri)
│   └── run_tests.py                 # 27 senaryo -> REPORT.md
├── docs/
│   ├── report.html                  # ALGORİTMA + DERLEYİCİ + PACKER MATRİSLERİ (dashboard)
│   └── ALGORITHMS.md                # algoritma referansı
└── bin/                             # (CI çıktıları)
```

---

## Güven modeli

- Her algoritma **kanıt + güven yüzdesi** üretir; nihai karar (TLS var/yok/gizli/
  tuzak/sarmalanmış) kanıt birleşiminden çıkar, tek bir sezgiye dayanmaz.
- **Loader görünümü** (Windows'un gerçekten çağıracağı) ile **analiz kurtarması**
  (E06/S17 ile geri kazanılan) ayrı alanlardır: `callback_count` vs
  `recovered_callback_count`.
- M algoritmaları yalnızca Windows'ta çalışır ve **hiçbir koşulda kod
  çalıştırmaz** (EP/DllMain/TLS callback'ler; "sadece map et" seçimi).
- Yüzdeler 27 senaryoluk test süiti + bilinen gerçek dünyada düzenlerden
  türetilmiş sezgisel güvenlerdir; garantili imza eşlemesi değildir.

## Lisans

Eğitim amaçlı analiz aracı. Referans araçlardan (DIE/ExeinfoPe) farklı, sıfırdan
saf C++17 uygulamasıdır; dış bağımlılık yoktur. Kötü amaçlı yazılım geliştirmede
kullanım dışındaysa serbestçe kullanılabilir.
