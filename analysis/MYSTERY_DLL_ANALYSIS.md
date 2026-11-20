# GİZEMLİ İKİ DLL — DERİN STATİK ANALİZ RAPORU

**Dosyalar:** `metin2-mobware-v3.dll` ve `Singularity_final.dll` (MVPALGORITHM deposundan)
**Analiz yöntemi:** PE yapısı + Capstone x86-32 derinlemesine disassembly + 848 örneklik korpus ile
byte-probe / motor-kuyruk 4-gram / import-blok / section-düzen / stub-şekli karşılaştırması.
Analiz **tamamen statiktir** — 32-bit örnekler çalıştırılmadı (i4MConsoleLoader ilkesine uygun).

---

## 1. KIMLIK ÖZETİ

| Alan | metin2-mobware-v3.dll | Singularity_final.dll |
|---|---|---|
| Boyut | 7.016.448 bayt | 7.280.640 bayt |
| SHA-256 | `60e54e0bdec01c4f58fefd56a462a72b6b50e79ecdc7f3c6f5280fca77e1aadd` | `b978bcb6d8760106c5f2ff3bfedb555801a8a14d5cb310ad7a3a281959ace050` |
| Tür | PE32 (x86) DLL, ImageBase 0x10000000 | PE32 (x86) DLL, ImageBase 0x10000000, Subsystem=3 (console) |
| PE zaman damgası | 0x670E7A35 → **2024-10-15 14:20:37 UTC** | 0x66CE465C → **2024-08-27 21:34:20 UTC** |
| EP RVA | 0x0078777D → `.retard1` içinde (fileOff 0x237B7D) | 0x005408D3 → `.UzA2` içinde (fileOff 0x3B4D3) |
| Korumacı ailesi | **VMProtect GUI 3.x türevi** (".retard" rebrand) | **VMProtect 3.5.1 çekirdek türevi** (".UzA" rebrand) |
| XProtect mi? | **HAYIR** (stub şekli birebir farklı) | **HAYIR** (stub şekli birebir farklı) |

İkisinde de `VMProtect`, `XProtect`, `.vmp` düz metin marker'ı **yok** — section isimleri
rebrand edilmiş (`.retard0/.retard1`, `.UzA0/.UzA1/.UzA2`), bu yüzden isim-temelli taramalar
bu dosyaları ıskalar. Tespit; section düzeni, loader import bloğu, stub şekli ve IAT davranışı
ile yapıldı.

---

## 2. metin2-mobware-v3.dll — BULGULAR

### 2.1 Section düzeni (paketlenmiş çıkış)

| Section | VA | VirtualSize | RawSize | Açıklama |
|---|---|---|---|---|
| `.text` | 0x00101000 | 0x109A21 (1.08 MB) | **0** | orijinal kod — içeriği pakete alınmış |
| `.rdata` | 0x0010B000 | 0x27642 | **0** | orijinal salt-okunur veri — pakete alınmış |
| `.data` | 0x00133000 | 0x20734 | **0** | orijinal veri — pakete alınmış |
| `.retard0` | 0x00154000 | **0x3FBE0D (4.19 MB)** | **0** | VM **bytecode** alanı (çalışma anında doldurulur) |
| `.retard1` | 0x00550000 | 0x6B0320 | 0x6B0400 (ent 7.97) | **motor + LZMA-sıkıştırılmış gövde + stub; EP ve IAT burada** |
| `.reloc` | 0x00C01000 | 0x5CC | 0x600 | küçültülmüş relocation (paketleyici yeniden kurdu) |
| `.rsrc` | 0x00C02000 | 0xE9 | 0x200 | kaynak bölümü korunmuş (kriptolu DEĞİL → ResourceProtection kapalı) |

- **Pack (LZMA OEP) = AÇIK.** Tüm orijinal section'ların RawSize'ı 0; EP `.retard1` içindeki
  açma stub'ına bakıyor; gövde sıkıştırılmış (ent 7.97).
- **Sanallaştırma ağır.** `.retard0` bytecode alanı, orijinal `.text`'in **~3.9 katı** (4.19 MB
  bytecode / 1.08 MB kod). Çok sayıda fonksiyon Virtualization/Ultra ile işlenmiş.
- Overlay yok, TLS callback yok, Debug directory **0** (debug bilgisi strip).

### 2.2 Import tablosu — ImportProtection = AÇIK

Gerçek bir cheat DLL'i yüzlerce import içerirken burada **her orijinal DLL'den yalnız 1 fonksiyon**
kalmış + koruyucunun loader bloğu eklenmiş (15 DLL girdisi):

```
d3d11.dll            x1  D3D11CreateDeviceAndSwapChain        (orijinal, tekil tutulmuş)
SHLWAPI.dll          x1  PathStripPathA
KERNEL32.dll         x1  GlobalFree
USER32.dll           x1  GetWindowLongA
GDI32.dll            x1  GetDeviceCaps
SHELL32.dll          x1  Shell_NotifyIconA
d3dx11_43.dll        x1  D3DX11CreateShaderResourceViewFromFileA
IMM32.dll            x1  ImmAssociateContextEx
D3DCOMPILER_43.dll   x1  D3DCompile
dwmapi.dll           x1  DwmExtendFrameIntoClientArea
WTSAPI32.dll         x1  WTSSendMessageW                      (koruyucu loader işareti)
KERNEL32.dll         x1  VirtualQuery                         (koruyucu loader işareti)
USER32.dll           x1  GetProcessWindowStation              (koruyucu loader işareti)
KERNEL32.dll        x12  LocalAlloc, LocalFree, GetModuleFileNameW, GetProcessAffinityMask,
                          SetProcessAffinityMask, SetThreadAffinityMask, Sleep, ExitProcess,
                          FreeLibrary, LoadLibraryA, GetModuleHandleA, GetProcAddress   (loader)
USER32.dll           x2  GetProcessWindowStation, GetUserObjectInformationW            (loader)
```

**IAT kanıtı:** IAT RVA 0x5CD000 (42 slot). Tüm geçerli thunk'lar `.retard1` içine işaret ediyor
(0x005537B8 … 0x00BDE632 aralığı) — **IAT şifreli, gerçek adresler çalışma anında çözülüyor.**
Bu, ImportProtection'ın kesin kanıtıdır.

### 2.3 EP stub şekli — VMProtect mutasyon ailesi

```
push     0xd6b883b1        ; dosyaya özel rastgele anahtar
call     rel32             ; stub şifre çözücü
dec      eax / rol ecx / cmp cx,dx / xor ebx,ecx / add esi,ecx / jmp ...   ; junk zincir
syscall / daa / div byte ptr [esi+0x46] / lahf / push es ...               ; mutasyon junk'ı
```

`push IMM32; call rel32` + junk-komut zinciri = **VMProtect 3.x packer stub'ı**.
Korpus doğrulaması: 3.5.1 çekirdek stub'ı `push 0x6059dab9; call`, GUI 3.0.9 stub'ı
`push 0xa1cc45af; call` — aynı şekil, **dosya başına farklı sabit** (stub dosya başına
mutasyonlu/anahtarlı; bu yüzden byte-probe ile sürüm eşlemesi imkânsızdır, şekil-temelli eşleme gerekir).

### 2.4 Hangi sürüm / hangi araç?

Kanıtlar:
1. **2-section GUI paket düzeni** (`.retard0` raw=0 bytecode + `.retard1` tam motor) — gerçek
   Windows VMProtect GUI 3.x çıktısı düzeni. 3.5.1 çekirdek 3-section düzeni üretir
   (aşağıda Singularity'de görülecek) — yani bu dosya 3.5.1 çekirdeğinden **çıkmadı**.
2. **WTSAPI32 WTSSendMessageW** importu — GUI VMProtect loader'ının standart işareti
   (korpus GUI 3.0.9'da tüm örneklerde var, 3.5.1 çekirdekte hiç yok).
3. **USER32 GetProcessWindowStation + GetUserObjectInformationW çifti** — 848 örneklik
   korpusun **hiçbir** örneğinde yok; gerçek Windows VMProtect GUI imzasıdır.
4. Loader bloğu KERNEL32 x12 = 3.5.1 çekirdek bloğunun (x11) **+ FreeLibrary** hâli — GUI ailesiyle uyumlu.
5. Zaman damgası 2024-10-15 — güncel GUI çağının (3.8.x/3.9.x) çıktısına uygun.

**Sonuç:** `metin2-mobware-v3.dll`, **gerçek Windows VMProtect GUI 3.x türevi bir araçla**
(".retard" rebrand'i) paketlenmiştir. Kesin alt sürüm numarası (3.0.9–3.9.4 arası) stub'lar
dosya başına mutasyonlu ve gövde şifreli olduğu için **statik olarak kanıtlanamaz**;
yukarıdaki 5 kanıt GUI ailesini kesinleştirir.

### 2.5 Özellik kararı (menü/bit karşılıkları)

| Özellik | Durum | Kanıt |
|---|---|---|
| Pack (LZMA OEP) — bit 0x100 | **AÇIK** | orijinal section raw'ları 0; EP sıkıştırılmış motor içinde |
| ImportProtection — bit 0x200 | **AÇIK** | her DLL 1 import + 42/42 thunk → `.retard1` |
| Virtualization (fonksiyon) | **AÇIK (ağır)** | `.retard0` = 4.19 MB bytecode (3.9× kod) |
| Ultra/Mutation (fonksiyon) | **AÇIK (yüksek olasılık)** | bytecode oranı; kesin tip ayrımı statik yapılamaz |
| ResourceProtection — bit 0x10000 | Kapalı | `.rsrc` düz (ent 2.52), içerik korunmuş |
| StripDebugInfo — bit 0x40000 | Açık görünümlü | Debug directory 0 (kaynakta da olmayabilir) |
| CheckDebugger / CheckVM / MemProt / LoaderCRC / RunnerCRC | **Statik ayrıştırılamaz** | GUI loader bu API'leri opsiyondan bağımsız içerir; kontrol kodu şifreli |
| Licensing / Watermark | Bulgu yok | lisans bloğu / filigran imzası saptanmadı |

---

## 3. Singularity_final.dll — BULGULAR

### 3.1 Section düzeni — 3.5.1 çekirdek düzeniyle birebir

| Section | VA | VirtualSize | RawSize | Açıklama |
|---|---|---|---|---|
| `.text` | 0x00101000 | 0x84F64 (543 KB) | **0** | orijinal kod — pakete alınmış |
| `.rdata` | 0x00086000 | 0xD29C8 | **0** | — |
| `.data` | 0x00159000 | 0x5C23C | **0** | — |
| `.UzA0` | 0x001B6000 | **0x34E883 (3.46 MB)** | **0** | VM **bytecode** alanı |
| `.UzA1` | 0x00505000 | 0x764 | 0x800 (ent 0.52) | **IAT bölümü** (IAT RVA 0x505000, 0xC8 = 50 slot) |
| `.UzA2` | 0x00506000 | 0x6F01B0 | 0x6F0200 (ent 7.98) | **motor + sıkıştırılmış gövde; EP burada** |
| `.reloc` | 0x00BF7000 | 0x658 | 0x800 | küçültülmüş reloc |
| `.rsrc` | 0x00BF8000 | 0x1D5 | 0x200 | düz kaynak (ResourceProtection kapalı) |

Bu **3-section düzeni** (boş bytecode + küçük IAT bölümü + motor) bizim derlediğimiz
**VMProtect 3.5.1 Linux çekirdeğinin** (`.vmp00` raw=0 + `.vmp01` raw=512 IAT + `.vmp02` motor)
düzeninin **birebir kopyasıdır** — isimler değiştirilmiş, yapı aynı.

### 3.2 Import tablosu — ImportProtection = AÇIK ve çekirdek bloğu birebir

```
d3dx9_43.dll, USER32, SHELL32, ole32, IMM32, MSVCP140, VCRUNTIME140,
api-ms-win-crt-* (10 DLL)  →  her biri x1 fonksiyon (orijinal, tekil tutulmuş)
KERNEL32.dll  x1  MultiByteToWideChar        (loader işareti)
KERNEL32.dll  x1  GetSystemTimeAsFileTime    (loader işareti)
USER32.dll    x1  CharUpperBuffW             (loader işareti — 3.5.1 çekirdeğinde de var)
KERNEL32.dll x11  LocalAlloc, LocalFree, GetModuleFileNameW, GetProcessAffinityMask,
                  SetProcessAffinityMask, SetThreadAffinityMask, Sleep, ExitProcess,
                  LoadLibraryA, GetModuleHandleA, GetProcAddress        ← LOADER BLOĞU
```

**Kritik eşleşme:** Bu KERNEL32 x11 bloğu, 3.5.1 çekirdeğimizin `pack`/`import` çıktılarındaki
loader bloğuyla **aynı 11 fonksiyon, aynı sıra**. Ayrıca "her orijinal DLL'den 1 import"
deseni, korpus `VMProtect_3.5.1_32_import.exe` çıktısıyla birebir aynıdır.

**IAT kanıtı:** 50 slotun tümü `.UzA2` motoruna işaret ediyor (0x0051226A … 0x00BCCBBC) —
şifreli thunk'lar, ImportProtection kesin.

### 3.3 EP stub — aynı mutasyon ailesi

`push IMM; call rel32` + junk zincir (0x10b2/0x10b9/0x10d0/0x1115 gibi küçük RVA sabitleriyle
sıçramalı mutasyon blokları). 3.5.1 çekirdek stub şekliyle aynı aile; dosyaya özel sabitler.

### 3.4 Hangi sürüm?

**Sonuç:** `Singularity_final.dll`, **VMProtect 3.5.1 çekirdeği türevi bir araçla** (".UzA"
rebrand'i) paketlenmiştir. Kanıtlar:
1. 3-section düzeni birebir (boş bytecode + IAT bölümü + motor),
2. KERNEL32 x11 loader bloğu birebir (fonksiyon listesi VE sıra),
3. "1 fonksiyon/DLL" ImportProtection deseni birebir,
4. stub mutasyon ailesi birebir,
5. 3.5.1 çekirdek düz LZMA-alone başlığı (5D + 16 MB dict) korpusunda görünürken bu dosyada
   görünmemesi → gövde blob'u **ek olarak şifrelenmiş** (rebrand'in eklediği katman).

### 3.5 Özellik kararı

| Özellik | Durum | Kanıt |
|---|---|---|
| Pack — bit 0x100 | **AÇIK** | orijinal section raw'ları 0; gövde `.UzA2`'de (ent 7.98) |
| ImportProtection — bit 0x200 | **AÇIK** | 17 DLL × 1 import + 50/50 thunk → `.UzA2` |
| Virtualization (fonksiyon) | **AÇIK (ağır)** | `.UzA0` = 3.46 MB bytecode (6.4× kod!) |
| Ultra/Mutation | AÇIK (yüksek olasılık) | bytecode oranı 6.4× |
| ResourceProtection | Kapalı | `.rsrc` düz |
| CheckDebugger / CheckVM / MemProt / LoaderCRC / RunnerCRC / EncryptBytecode | Statik ayrıştırılamaz | 3.5.1 çekirdeğinde bu opsiyonlar import kümesini değiştirmiyor (korpus'ta min==checkvm import farkı yok); kontrol kodu şifreli |

---

## 4. ÇAPRAZ DOĞRULAMA — ESKİ ÖRNEK `metin2clientx_vmp.exe`

Kullanıcının ilk örnekleri arasında verdiği `metin2clientx_vmp.exe` (3.97 MB), yeni iki DLL'in
**tersine**, **XProtect ailesiyle** paketlenmiştir:

- Section isimleri `.vmp0`/`.vmp1` (rebrand yok),
- EP stub'ı XProtect'in **temiz** stub'ı: `call $+5; pop eax; sub eax,5; add eax,imm; push eax;
  call; add esp,4; test eax,eax; jne; jmp; ud2; int3...` — korpus XProtect 0.8.4 / 1.2.0 /
  1.2.2 32-bit pack örnekleriyle **byte-level birebir** (probe 1/3 hit, üç sürümde de),
- Orijinal importlar **tamamen korunmuş** (KERNEL32 x207, USER32 x57, python27 x68…) —
  ImportProtection kapalı davranış,
- Orijinal section içerikleri dosyada duruyor + `.vmp0`/`.vmp1` motor eklenmiş.

Yani üç örnek üç farklı üretici ailesine ait:

```
metin2clientx_vmp.exe   →  XProtect ailesi (temiz stub, .vmp0/.vmp1, importlar açıkta)
metin2-mobware-v3.dll   →  VMProtect GUI 3.x türevi ".retard" (mutasyonlu stub, .retard0/1)
Singularity_final.dll   →  VMProtect 3.5.1 çekirdek türevi ".UzA" (mutasyonlu stub, .UzA0/1/2)
```

## 5. DETEKTÖR İÇİN YENİ KURAL ÖNERİLERİ (bu iki dosyadan öğrenilenler)

1. **Section isimleri güvenilmez.** `.vmp*` dışında isimler (`.retard*`, `.UzA*` ve gelecekteki
   herhangi bir rebrand) için düzen-temelli sınıflandırma gerekir:
   * `boş(raw=0)+bytecode(VS büyük) | engine(raw>>0, EP+IAT)` → 2-section GUI pack düzeni
   * `boş(bytecode) | küçük IAT bölümü | engine(EP)` → 3-section çekirdek düzeni
2. **Stub şekli iki aile ayırır:** `call $+5; pop; sub; add; push; call; test; jne` + int3 dolgu
   → XProtect ailesi. `push IMM32; call rel32` + junk mutasyon zinciri → VMProtect ailesi
   (3.5.1 çekirdek VE GUI).
3. **Loader import bloğu çekirdek imzasıdır:** KERNEL32 x11 (LocalAlloc…GetProcAddress,
   o sıra ile) = 3.5.1 çekirdek ailesi. WTSSendMessageW + GetProcessWindowStation/
   GetUserObjectInformationW çifti = gerçek GUI VMProtect ailesi.
4. **Bytecode/engine oranı** (>2×) ağır sanallaştırma göstergesi; komut sayısı değil oran kullanılmalı.
5. Per-dosya mutasyon nedeniyle **byte-probe sadece XProtect'te** çalışır (stub dosyalar arası
   sabit); VMProtect ailesinde şekil-temelli eşleme kullanılmalı.

*Rapor: MVPALGORITHM analizi — 2026-11-20.*
