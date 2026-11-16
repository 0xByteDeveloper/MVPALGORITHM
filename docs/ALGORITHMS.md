# MVPALGORITHM — 56 TLS Tespit Algoritması (Referans)

Kategori kodları: **S** statik dosya · **C** derleyici-özel · **P** packer-özel · **M** bellek (map) · **E** anti-analysis

> Bu doküman motor tablosunun (`src/tls/TlsEngine.cpp` → `kAlgorithms[]`) birebir
> insan-okunur referansıdır. Her algoritma `Finding` üretir: `id`, `name`,
> `category`, `fired`, `confidence` (0–100), `detail` (TR).

## S — Statik Dosya (S01–S18)

| ID | Ad | Tetiklenme koşulu | Güven |
|----|----|----|----|
| S01 | TLS_DIRECTORY_PARSE | DataDirectory[9] RVA+Size dolu, yapı okundu, dizi NULL-sonlu | 100 |
| S02 | TLS_DIR_SIZE_ZERO | RVA dolu, Size=0 → yapı RVA'dan elle okundu | 85 |
| S03 | RVA_AS_VA_FALLBACK | AddressOfCallBacks VA-yorumu görüntü dışı; `<sizeOfImage` → RVA yorumu | 75 |
| S04 | CALLBACK_ARRAY_SCAN_NAMED | .tls/.rdata/.data/.idata/.vmp/.enigma içinde exec-hedefli NULL-sonlu dizi | 55 |
| S05 | RAW_POINTER_ARRAY_SCAN | tüm görüntü taraması (S04 başarısızsa) | 45 |
| S06 | RELOC_TABLE_BACKTRACE | BASE RELOC girdileri dizi slotlarına HIGHLOW/DIR64 fixup | 90 (85 gizli modda) |
| S07 | TLS_RAWDATA_RANGE | StartRaw/EndRaw aynı bölümde çözülüyor | 60 |
| S08 | TLS_SECTION_HEADER_SCAN | `.tls` bölümü VAR ama dizin BOS → gizli TLS | 80 |
| S09 | ENTRY_TLS_ACCESS_SCAN | EP ilk 512 bayt: `gs:[58h]` (x64: `65 48 8B 04 25 58 00 00 00`) / `fs:[2Ch]` (x86: `64 A1 2C 00 00 00`) | 70 |
| S10 | GLOBAL_TLS_ACCESS_SCAN | exec bölümlerde ≥3 TEB-TLS erişimi VEYA TlsAlloc/GetValue/SetValue importu | 65/45 |
| S11 | CALLBACK_PROLOG_VALIDATION | callback gövdesi PK_DATA (veri-benzeri baytlar) | 60 |
| S12 | DECOY_CALLBACK_DETECTION | TÜM callback'ler `C3/C2` gövdesi → decoy | 85 |
| S13 | TLS_DIR_OVERLAP_CHECK | TLS yapısı başka dizinle çakışıyor | 80 |
| S14 | TLS_VA_OUT_OF_IMAGE | AddressOfCallBacks harita dışı ve RVA-fallback başarısız | 80 |
| S15 | CALLBACK_COUNT_LIMIT | callbackCount > 32 | 65 |
| S16 | TLS_IN_HEADER_SLACK | yapı hiçbir bölüme düşmüyor | 70 |
| S17 | DOUBLE_TLS_DIRECTORY | ikinci TLS-benzeri yapı, geçerli dizi | 60/75 (kurtarma) |
| S18 | CALLBACK_IN_NONEXEC_SECTION | callback hedefi EXEC'siz bölümde | 70 |

## C — Derleyici-özel (C01–C12)

| ID | Ad | Kanıt imzaları |
|----|----|----|
| C01 | MSVC_XL_ARRAY | Rich header / vcruntime140 / msvcp140 / msvcrXX / "Microsoft (R)" dizeleri + dizin .rdata |
| C02 | MSVC_TLS_INDEX | AddressOfIndex görüntü içi + MSVC imzası |
| C03 | MINGW_TLS | "GCC: (" / libgcc / libstdc++ / libwinpthread / .gcc_except; upstream düzeni: `.CRT$XLA __xl_a=0`, `_tls_used{..., (&__xl_a+1)}` |
| C04 | LLVM_MINGW_TLS | "clang version" / "llvm-mingw" / "clang-cl" |
| C05 | DELPHI_TLS | .itext / Borland / CodeGear / Embarcadero / borlndmm.dll |
| C06 | FPC_TLS | "Free Pascal" / fpccrt |
| C07 | VB6_TLS | MSVBVM50/60 importu ya da "vb5!" dizesi (negatif tespit: dizin YOK = tipik) |
| C08 | DOTNET_MIXED_TLS | COM+ dizini (DD[14]) + ILONLY alanı; mixed=0 ise TLS VAR |
| C09 | GO_TLS | "go1.x" / "go.buildid" / .gopclntab |
| C10 | RUST_TLS | "rustc" / "cargo" |
| C11 | BORLAND_BCB_TLS | borlndmm / "turbo" |
| C12 | MASM_ASM_TLS | header-slack yapı / .tls-isimli bölüm dizinsiz + callback bulundu |

## P — Packer-özel (P01–P12)

| ID | Ad | Anahtar desen |
|----|----|----|
| P01 | THEMIDA_TLS | .themida/.winlice imzası; VEYA rastgele adlı ent>7.6 bölümler; VEYA Size=0 + sarmalanmış callback |
| P02 | VMPROTECT_TLS | .vmp* bölümleri; dizi .vmp içinde mi? |
| P03 | UPX_TLS | UPX0/UPX1/UPX2 + "UPX!" ; callback UPX1'e yönelir |
| P04 | ENIGMA_TLS | .enigma1/.enigma2 |
| P05 | ASPACK_TLS | .aspack/.adata |
| P06 | MPRESS_TLS | MPRESS1/MPRESS2 |
| P07 | PECOMPACT_TLS | .pec1/.pec2 |
| P08 | OBSIDIUM_TLS | .obsid* / "obsidium" |
| P09 | GENERIC_PACKED_TLS | tüm exec bölümler ent>7.4 + iskelet import + overlay; TLS sarmalanmış bölgede |
| P10 | PEARMOR_STARFORCE_TLS | .armor/.sf* + ticari koruma dizeleri |
| P11 | NET_OBFUSCATOR_TLS | COM dizini + confuser/netreactor/smartassembly dizeleri |
| P12 | CUSTOM_LOADER_TLS | dizin BOS ama dizi bulundu (dizin-dışı TLS) / VA harita dışı |

## M — Bellek (M01–M06, yalnız Windows, `#ifdef _WIN32`)

| ID | Ad | Girdi |
|----|----|----|
| M01 | MAPPED_TLS_WALK | mapped base + dizi VA (+delta) → bellekte yeniden sayım |
| M02 | RELOC_FIXUP_VERIFY | dosya görünümü vs mapped slot değerleri (fileV+delta==memV) |
| M03 | SECTION_PROTECTION_CONTEXT | VirtualQuery → PAGE_* sınıfı (RX/RWX/R) |
| M04 | DUMP_RESCAN_DIFF | dosya/mapped dizi fark sayısı |
| M05 | CALLBACK_PROLOG_DISASM_LITE | mapped gövde baytları sınıflandırma |
| M06 | TLS_SLOT_SIMULATION | LdrpProcessTlsData akışı raporu (ÇALIŞTIRMADAN) |

## E — Anti-Analysis (E01–E08)

| ID | Ad | Karar |
|----|----|----|
| E01 | FAKE_TLS_DETECTION | dizin VAR + dizi tamamen sıfır → bilgi (40); yasal /MT de böyle yapar, decoy DEĞİL |
| E02 | TLS_AFTER_EP_DATA | callback ham-verisiz bölgede → dinamik TLS (75) |
| E03 | TLS_CALLBACK_SELFMOD | callback bölümü ent>7.0 → sarmalanmış (70) |
| E04 | TLS_HIDDEN_NO_DIRECTORY | dizin bos + kanıt var → dizin temizlenmiş (80) |
| E05 | TLS_VA_OUT_OF_IMAGE_XT | ≥2 yapı alanı harita dışı (60) |
| E06 | TLS_COUNT_ANOMALY | slot[0] NULL + arkada geçerli-exec işaretçiler → KURTARMA (90); NULL-sonrası dolu slot → tuzak (55) |
| E07 | TLS_THUNK_EP | EP ilk komut jmp TLS ±0x400 bölgesine (75) |
| E08 | TLS_SELF_CHECK | StartRaw>EndRaw / index harita dışı → kirli yapı (65) |

## Karar mantığı (analyzeStatic)

```
tlsDetected   = directoryPresent || hiddenTls || callbackCount > 0
decoySuspected = E01 veya S12 fired
confidence    = dizin varsa 100 (−10 Size=0, −5 RVA-fallback, −5 header-slack)
                | gizli TLS ise 55 + min(35, 10×callback)
                | yoksa 0
layoutFamily  = C01..C12 kanıtlarının en güçlüsü (yoksa CompilerDetect ailesi)
```

`callback_count` = Windows loader'ın gerçekten okuyacağı sayı (NULL'a kadar).
`recovered_callback_count` = E06/S17 ile analist için geri kazanılan (loader ÇALIŞTIRMAZ).
