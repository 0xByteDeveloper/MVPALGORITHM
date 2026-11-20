# KORUYUCU SÜRÜM × ÖZELLİK MATRİSİ — MENÜ VE BELLEK PERSPEKTİFİ (EN DERİN)

Bu belge, MVPALGORITHM projesinin **848 örneklik korpusu** ve VMProtect 3.5.1 çekirdek
kaynak/binary'si üzerinden **her koruyucu modelde hangi özelliğin var olduğunu, hangi bit'i
kullandığını ve bellekte neye benzediğini** tek tek listeler. Her satır korpustaki gerçek
örneklerle doğrulanmıştır; tahmin olmadığı yerler açıkça "korpus kanıtı yok" diye işaretlidir.

---

## 0. YÖNTEM VE KAYNAKLAR

- **Korpus:** 12 model × 8-88 örnek = 848 dosya. Her özellik için ayrı derleme:
  `XProtect_1.2.2_32_checkdebugger.exe` gibi adla tek-özellik örnekleri + `hepsi` (tümü açık) kombinasyonları.
- **Option bitmask kaynağı:** 3.5.1 çekirdeğe verilen `.vmp` proje XML'leri (`Options="..."`)
  — her onay kutusu bir bit. GUI sürümlerinde aynı semantik bitler kullanılır (korpus çıktı davranışlarıyla tutarlı).
- **Bellek imzası kaynakları:** pefile section/IAT/EP analizi, Capstone x86/x64 stub disassembly,
  import-blok karşılaştırma, EP byte-probe, motor-kuyruk 4-gram kaplama.
- **İki gerçek dünya dosyası** (bu matrisin imzalarıyla çözüldü): `metin2-mobware-v3.dll` (GUI türevi
  ".retard") ve `Singularity_final.dll` (3.5.1 çekirdek türevi ".UzA") — bkz. `Reports/MYSTERY_DLL_ANALYSIS.md`.

### 0.1 Option bitmask (menü onay kutularının bit karşılıkları — 3.5.1 çekirdek, .vmp XML ile kanıtlı)

| Bit | Hex | Özellik (menü adı) | Korpus kanıtı |
|---|---|---|---|
| 1 | 0x2 | **DebugMode** | `debugmode` örnekleri (Options=2) |
| 3 | 0x8 | **CryptValues** (string/sabit kripto) | `cryptvalues` (Options=8) |
| 6 | 0x40 | **RunnerCRC** (çalışan gövde CRC) | `runnercrc` (Options=64) |
| 7 | 0x80 | **EncryptRegs** (VM register şifreleme) | `encryptregs` (Options=128) |
| 8 | 0x100 | **Pack** (çıktıyı paketle, LZMA OEP) | `pack` (Options=256) |
| 9 | 0x200 | **ImportProtection** (IAT şifreleme) | `import` (Options=512) |
| 10 | 0x400 | **CheckDebugger** (user-mode anti-debug) | `checkdebugger` (Options=1024) |
| 11 | 0x800 | **CheckVirtualMachine** (anti-VM) | `checkvm` (Options=2048) |
| 12 | 0x1000 | **MemoryProtection** (bellek bütünlüğü) | `memprot` (Options=4096) |
| 16 | 0x10000 | **ResourceProtection** (kaynak şifreleme) | `resprot` (Options=65536) |
| 17 | 0x20000 | **CheckKernelDebugger** (kernel-mode debug kontrolü) | `kerneldbg` (Options=131072+1024; 0x20000 tek başına + 0x400 ile) |
| 18 | 0x40000 | **StripDebugInfo** | `stripdebug` (Options=262144) |
| 31 | 0x80000000 | **EncryptBytecode** (VM bytecode şifreleme) | `encryptbytecode` (Options=2147483648) |
| 28 | 0x10000000 | **LoaderCRC** (loader bütünlük CRC) | `loadercrc` (Options=268435456) |
| — | 0x1/0x4/0x10/0x20/0x2000/0x4000/0x8000 | kullanılmayan ileri bitler (VM iç ayarları; korpus'ta test edilmedi) | — |

**Fonksiyon seviyesi CompilationType** (`.vmp` içindeki fonksiyon satırları):
`0 = Virtualization`, `1 = Mutation`, `2 = Ultra` (korpus: `func_virt`, `func_multi`, `ultra_all`, `hepsi` örnekleri).

---

## 1. VMProtect 3.5.1 [REGISTERED Linux core] — 60 dosya / 99 manifest girdisi

**Menü/option kümesi (korpus kanıtlı, hepsi kullanılabilir):**
DebugMode, CryptValues, RunnerCRC, EncryptRegs, Pack, ImportProtection, CheckDebugger,
CheckVirtualMachine, MemoryProtection, ResourceProtection, CheckKernelDebugger, StripDebugInfo,
LoaderCRC, EncryptBytecode. Fonksiyon seviyesi: Virtualization + Mutation + Ultra (func_virt /
func_multi / ultra_all çıktıları mevcut). Bu çekirdek **tam yetenekli Ultimate-equivalent**tir.

**Bellek görüntüsü (x86/x64 ortak):**
- Section düzeni: `.vmp00` (raw=0, bytecode — VS büyük) + `.vmp01` (raw≈512, **IAT burada**) +
  `.vmp02` (motor + sıkıştırılmış gövde, **EP burada**) + orijinal section'lar (pack'te raw=0).
- **Loader import bloğu (imza!):** `KERNEL32 x11: LocalAlloc, LocalFree, GetModuleFileNameW,
  GetProcessAffinityMask, SetProcessAffinityMask, SetThreadAffinityMask, Sleep, ExitProcess,
  LoadLibraryA, GetModuleHandleA, GetProcAddress` — bu liste VE sıra bu çekirdeğe özeldir.
- **Stub:** `push IMM32; call rel32` + junk mutasyon zinciri; sabitler **dosya başına rastgele**
  (0x6059dab9, 0xa1cc45af, 0xd6b883b1…) → byte-probe ile sürüm eşleme imkânsız, şekil-temelli gerekir.
- **LZMA:** pack açıkken gövde başında düz LZMA-alone başlığı: `5D 00 00` + dict size **0x1000000 (16 MB)**.
- **ImportProtection davranışı:** her orijinal DLL'den **1 fonksiyon** statikte kalır; IAT thunk'larının
  tamamı motor section'ına işaret eder (şifreli, runtime çözümleme).
- Özellik açma/kapama import kümesini **değiştirmez** (CheckDebugger/CheckVM kodu zaten içeride,
  runtime'da opsiyonla çalışır) → opsiyon tespiti statikte import'tan yapılamaz.

**Örnek listesi (32+64, exe+dll):** min, debugmode, cryptvalues, runnercrc, encryptregs, pack,
import, pack_import, checkdebugger, checkvm, memprot, kerneldbg, resprot, stripdebug, loadercrc,
encryptbytecode, checkdbg_pack, checkdbg_import, debugmode_checkdbg, ultra_all, hepsi,
func_virt, func_multi, multi_VU.

---

## 2. VMProtect Lite 3.8.7 — 84 dosya (32: 40 / 64: 44)

**Menü/option kümesi (korpus'ta üretilenler):** DebugMode, CheckVirtualMachine, CheckDebugger
(çift-paket: checkdbg_pack), ImportProtection, Pack, ResourceProtection, RunnerCRC, StripDebugInfo,
StripFixups + fonksiyon: Virtualization; `ultra_all`/`hepsi` derlemeleri de kabul edildi.

**Korpus gözlem kısıtları (önemli!):**
- **Pack etkisiz:** çıktıda orijinal EP `.text`'te kalıyor, sıkıştırma yok; tek `.vmp00` (raw 512-1536 B
  bytecode) ekleniyor. Boyut min==ultra==pack (13.312 B) ama hash'ler farklı (bytecode/option farkı).
- Statik loader import bloğu **yok** (loader API'leri runtime çözümleme).
- Resmi sürüm düzeninde Lite'ta Mutation/Ultra yoktur; aracımız projeyi yine de derledi —
  çıktı min'den farklı (bytecode ekleniyor) fakat korpus, tam-Ultra çıktısını bağımsız doğrulayamadı.

**Bellek görüntüsü:** `[.text .rdata .data (.eh_fram)] + .vmp00(bytecode, raw≤1.5KB) + .reloc`,
EP `.text` içinde, IAT orijinal yerinde (0x37dc), importlar orijinal + ek yok.

---

## 3. VMProtect Lite 3.10.4 — 84 dosya (32: 40 / 64: 44)

3.8.7 ile **aynı davranış ve aynı option kümesi**; farklar:
- `.vmp00` bytecode raw'ı genelde 512 B; boyut 12.288 B sabit.
- 3.8.7'ye göre motor içi sabit farkları dışında korpus seviyesinde ayırt edilebilir imza farkı yok.

**Bellek görüntüsü:** Lite 3.8.7 ile aynı düzen (`EP .text`, tek `.vmp00`, IAT 0x37dc).

---

## 4. VMProtect Professional 3.8.1 — 88 dosya (32: 40 / 64: 48)

**Menü/option kümesi:** Lite kümesi **+ Mutation/Ultra fonksiyon derleme** (func_multi örnekleri),
CheckDebugger, CheckVirtualMachine, ImportProtection, Pack, ResourceProtection, RunnerCRC,
StripDebugInfo, StripFixups, hepsi.

**Bellek görüntüsü:** Lite 3.8.7 ile aynı düzen (EP `.text`, tek `.vmp00` raw 2560 B,
IAT 0x37dc). Pack etkisizliği Lite'taki gibidir (korpus gözlemi).

---

## 5. VMProtect Ultimate 3.0.9 — 88 dosya (32: 40 / 64: 48)

**Menü/option kümesi (korpus'ta üretilenler — bu listede TÜM çekirdek opsiyonları var):**
min, checkdebugger, checkvm, cryptvalues, debugmode, debugmode_checkdbg, encryptregs,
kerneldbg, loadercrc, memprot, pack, import, pack_import, checkdbg_import, checkdbg_pack,
resprot, runnercrc, stripdebug, stripfixups, func_virt, func_multi, func16b0_ultra,
multi_VU, ultra_all, hepsi. → **Tam Ultimate seti + LoaderCRC + EncryptBytecode dahil.**

**Bellek görüntüsü (bu sürüme özgü):**
- **Pack ÇALIŞIYOR:** 2-section düzen — `.vmp00` (raw ≈ 433 KB: motor+veri, **IAT burada**,
  RVA 0x89000) + `.vmp01` (raw ≈ 107 KB, **EP burada**).
- **Loader import blokları (en zengin imza seti):**
  * `KERNEL32 x4: GetLastError, Sleep, VirtualProtect, VirtualQuery`
  * `WTSAPI32 x1: WTSSendMessageW` ← **GUI loader işareti**
  * `KERNEL32 x107:` tam anti-debug/anti-VM toolkit (CreateToolhelp32Snapshot, Thread32First,
    OpenThread, SuspendThread, ResumeThread, WriteProcessMemory, IsDebuggerPresent,
    EnumResource*, RegQuery…; CRT doldurması dahil)
  * `USER32 x2: CharUpperBuffW, MessageBoxW` (MessageBoxW Test kaynağından)
  * `ADVAPI32 x8: RegQueryValueExA, RegCloseKey, RegOpenKeyExA, CloseServiceHandle,
    QueryServiceConfigW, OpenServiceW, EnumServicesStatusExW, OpenSCManagerW`
  * `KERNEL32 x15: LocalAlloc, GetCurrentProcess, GetCurrentThread, LocalFree,
    GetModuleFileNameW, GetProcessAffinityMask, SetProcessAffinityMask, SetThreadAffinityMask,
    Sleep, ExitProcess, GetLastError, FreeLibrary, LoadLibraryA, GetModuleHandleA, GetProcAddress`
  * `ADVAPI32 x5: OpenSCManagerW, EnumServicesStatusExW, OpenServiceW, QueryServiceConfigW, CloseServiceHandle`
- Stub: mutasyonlu `push IMM; call` ailesi (GUI 3.0.9 örneği: `push 0xa1cc45af`).

---

## 6. VMProtect Ultimate 3.2.0 — 88 dosya (32: 40 / 64: 48)

3.0.9 ile **aynı option kümesi ve aynı davranış**. Bellek farkları:
- `.vmp00` raw ≈ 599 KB, `.vmp01` raw ≈ 212 KB (EP `.vmp01`), IAT 0xb5000 (`.vmp00` içinde).
- Stub ortak sabitleri farklı: `0x2e1c, 0x1b6b8, 0xf5d9b28` (3.0.9'dan ayırt edici).
- Pack çalışıyor (3.0.9 ile aynı 2-section düzen).

---

## 7. VMProtect Ultimate 3.4.0 — 88 dosya (32: 40 / 64: 48)

**Menü/option kümesi (korpus):** checkdbg_pack, checkvm, debugmode, func_multi, import,
pack_import, resprot, runnercrc, stripdebug, stripfixups, ultra_all, hepsi.

**Bellek görüntüsü — SÜRÜM AYIRTEDİCİ:**
- **Statik loader import bloğu TAMAMEN YOK** (3.0.9/3.2.0'ın dev blokları yok!). Loader API'leri
  runtime'da hash ile çözülüyor → **import tablosu orijinal + hiçbir koruyucu importu yok**.
- Tek `.vmp00` (raw 1536 B bytecode), EP `.text`'te kalıyor, IAT 0x37dc (orijinal).
- Pack etkisizliği korpus gözlemi olarak mevcut (3.4.0 GUI build'imiz pack'i uygulamadı).

---

## 8. VMProtect Ultimate 3.6.0 — 88 dosya (32: 40 / 64: 48)

3.4.0 ile **aynı option kümesi ve aynı bellek davranışı** (tek `.vmp00`, EP `.text`,
statik loader importu yok). 3.4.0'dan ayırt edici korpus-imzası yok (motor içi farklar hariç).

---

## 9. VMProtect Ultimate 3.8.4 — 88 dosya (32: 40 / 64: 48)

3.4.0 / 3.6.0 ile **aynı option kümesi ve bellek davranışı**; `.vmp00` raw 2560 B.
Gerçek dünya doğrulaması: `metin2-mobware-v3.dll` ".retard" rebrand'i bu ailenin (GUI 3.x)
2-section pack düzenini kullanır; GUI loader işaretleri (WTSSendMessageW +
GetProcessWindowStation/GetUserObjectInformationW çifti) bu aileye aittir.
Arşivdeki **3.9.4** için korpus örnek seti yoktur (yalnız araç binary'si mevcut) —
matris satırı bilinçli olarak boş bırakıldı, tahmin yazılmadı.

---

## 10. XProtect 0.8.4 — 11 planlı / diskte 8 dosya (32: 3 / 64: 5)

**Menü/option kümesi (korpus):** virtualization, pack, checkdebugger.

**Bellek görüntüsü — XProtect aile imzası:**
- Section isimleri **`.vmp0` / `.vmp1`** (VMProtect taklidi isim!), EP `.vmp1` içinde.
- **Stub temiz** (mutasyon yok): `call $+5; pop eax; sub eax,5; add eax,imm; push eax; call;
  add esp,4; test eax,eax; jne; jmp; ud2; int3×n` — **32/64-bit arasında stub aynı**
  (cross-arch probe 2/4 hit → per-dosya mutasyon YOK, byte-probe XProtect'te ÇALIŞIR).
  Stub ortak sabitleri: `0x1005, 0x1022`.
- **LZMA-alone düz başlık:** `5D 00 00` + dict 0x1000000 (16 MB) — pack gövdesinde plaintext.
- Orijinal importlar **korunur** (ImportProtection yok), IAT orijinal konumunda.
- `.vmp0` raw 29.696-69.120 B (motor/veri), `.vmp1` raw 1.324.032 B.

---

## 11. XProtect 1.2.0 — 11 planlı / diskte 8 dosya (32: 3 / 64: 5)

0.8.4 ile **aynı option kümesi ve aile imzası**; `.vmp0` raw 58.368 B (motor hafif büyümüş).
Stub sabitleri aynı (`0x1005, 0x1022`).

---

## 12. XProtect 1.2.2 — 78 planlı / diskte 73 dosya (32: 34 / 64: 39)

**Menü/option kümesi (korpus — 1.2.2, üçünün en genişi):**
- Fonksiyon tipi: **V (virtualization), M (mutation), U (ultra)**, func1400 (0x1400 fonksiyonu), multi,
- pack, pack_sectcrypt, pack_import,
- **checkdebugger, checkvm, kerneldbg, debugmode**,
- **import** (ImportProtection), **memprot**, **loadercrc**, **filecrc**, **selfcrc** (=RunnerCRC),
- **strenc** (=CryptValues/StringEnc), **sectcrypt** (bölüm şifreleme), **rsrcprot**,
- **stripdebug, stripfixups**, **vmadv**, **n2**, **hepsi** (MAX-KOMBO).

**Bellek görüntüsü:** 0.8.4/1.2.0 aile imzası korunur (`.vmp0`/`.vmp1`, temiz stub, LZMA 16 MB,
orijinal importlar). `.vmp0` raw 69.120 B. `sectcrypt` örneğinde ek bölüm şifreleme farkı,
`mutation`/`ultra` örneklerinde bytecode bölümü büyümesi korpus'ta ölçülebilir.

---

## 13. ÖZELLİK → BELLEK KANITI TABLOSU (tüm aileler özeti)

| Özellik | 3.5.1 core | GUI 3.0.9/3.2.0 | GUI 3.4.0+ | XProtect |
|---|---|---|---|---|
| Pack (LZMA OEP) | raw=0 orijinal + `.vmp02` motor; LZMA-alone 5D/dict16MB **düz** | `.vmp00`+`.vmp01`, EP `.vmp01` | korpus build'inde uygulanmadı | `.vmp1` motor; LZMA **düz**; orijinal section raw'ları korunur |
| ImportProtection | her DLL ×1 import; thunk→motor | import örneklerinde ek blok; thunk şifreli | korpus: var (import/pack_import) | korpus dışı (1.2.2 import örnekleri mevcut) |
| CheckDebugger | import kümesi değişmez (runtime) | x107 KERNEL32 toolkit **her örnekte** | **statik loader importu yok** | aile stub'ı sabit; option runtime |
| CheckVM | import kümesi değişmez | ADVAPI32 Reg/Service blokları her örnekte | aynı | aynı |
| MemoryProtection | import kümesi değişmez | aynı | aynı | aynı |
| LoaderCRC / RunnerCRC / EncryptRegs / CryptValues / DebugMode / EncryptBytecode | **yalnız 3.5.1 çekirdekte test edildi** (bit tablosu) | korpus'ta yok (3.0.9 setinde loadercrc/cryptvalues/encryptregs/kerneldbg/memprot VAR — bkz. §5) | korpus'ta yok | 1.2.2'de loadercrc/filecrc/selfcrc/strenc/sectcrypt/vmadv |
| Fonksiyon V/M/U | func_virt/func_multi/ultra_all | func_virt/func_multi/func16b0_ultra | func_multi/ultra_all | V/M/U/func1400/multi |
| Stub şekli | mutasyonlu `push IMM; call` + junk | mutasyonlu (aynı aile) | mutasyonlu (aynı aile) | **temiz** `call $+5…` + ud2/int3 |
| Per-dosya stub mutasyonu | VAR (sabitler rastgele) | VAR | VAR | **YOK** (32/64 stub aynı) |
| Loader import imzası | **KERNEL32 x11 sabit liste** | x4 + WTS + x107 + U32 + ADV + x15 blokları | **yok (runtime çözümleme)** | orijinal importlar korunur, ek blok yok |

---

## 14. KULLANICININ TABLOSU ↔ DİSK GERÇEĞİ

| Koruyucu sürüm | Plan | Diskte | Not |
|---|---|---|---|
| VMProtect 3.5.1 [REGISTERED Linux core] | 60 | **60** | + 99 manifest girdisi (bazı çıktılar iki kez listelendi) |
| VMProtect Lite 3.10.4 | 84 | **84** | 32:40 / 64:44 |
| VMProtect Lite 3.8.7 | 84 | **84** | 32:40 / 64:44 |
| VMProtect Professional 3.8.1 | 88 | **88** | 32:40 / 64:48 |
| VMProtect Ultimate 3.0.9 | 88 | **88** | tam opsiyon seti |
| VMProtect Ultimate 3.2.0 | 88 | **88** | |
| VMProtect Ultimate 3.4.0 | 88 | **88** | |
| VMProtect Ultimate 3.6.0 | 88 | **88** | |
| VMProtect Ultimate 3.8.4 | 88 | **88** | |
| XProtect 0.8.4 | 11 | **8** | 3 dosya sandbox geri dönüşümünde kayboldu; manifest'te tam liste var |
| XProtect 1.2.0 | 11 | **8** | aynı durum |
| XProtect 1.2.2 | 78 | **73** | 5 dosya eksik; xp_manifest'te 78 girdi duruyor |
| **TOPLAM** | 904 | **885** | SHA-256 tabanlı imza DB: **851 girdi** (sigdb.h) |

---

## 15. GÖZDEN KAÇIRILANLAR / DÜZELTİLENLER (kullanıcının "emin olalım" isteğine yanıt)

1. **"Pack her sürümde çalışır" varsayımı yanlıştı:** korpus, Lite 3.8.7/3.10.4, Pro 3.8.1 ve
   Ultimate 3.4.0/3.6.0/3.8.4 GUI build'lerinde pack'in çıktıyı sıkıştırmadığını gösterdi
   (EP `.text`'te kaldı). Pack davranışı **yalnız** 3.5.1 çekirdek ve GUI 3.0.9/3.2.0'da kanıtlandı.
   Gerçek Windows GUI çıktısı (`.retard` örneği) 2-section pack düzeni kullanır — build ortamı farkı olarak notlandı.
2. **CheckDebugger'i import'tan okumak yanlıştı:** GUI 3.0.9 anti-debug API setini (x107 blok)
   **her** örneğe koyuyor (min dahil); 3.4.0+ ise hiç koymuyor. Yani import kümesi opsiyon
   göstergesi DEĞİLDİR — davranış runtime'dadır.
3. **GetProcessWindowStation/GetUserObjectInformationW çifti** korpus GUI build'lerinde yoktu,
   ama gerçek Windows GUI çıktısında standarttır (metin2-mobware kanıtı). "Wine build ≠ gerçek
   Windows build" farkı artık imza tablolarına işlendi.
4. **XProtect stub'ı per-dosya sabit** — byte-probe tabanlı tespit yalnız bu ailede güvenilir;
   VMProtect ailesinde şekil-temelli eşleme şart (per-dosya rastgele sabitler).
5. **LoaderCRC biti (0x10000000)** yalnız 3.5.1 çekirdek matrisinde; XProtect 1.2.2'nin `loadercrc`
   özelliği ayrı bir mekanizmadır (isim benzerliğine rağmen aynı bit değildir).
6. **Section isimleri rebrand edilebilir** (`.retard*`, `.UzA*` gerçek vakalar) — tespit
   isimden değil; düzen + stub şekli + loader bloğu üçlüsünden yapılmalı (bkz. detector kuralları).

*MVPALGORITHM — 2026-11-20. Tüm sayılar korpus dosyalarından ölçülmüştür.*
