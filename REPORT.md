# MVPALGORITHM - Test Raporu

**Tarih**: 2026-11-16 12:23  
**Test sayisi**: 27  
**Gecen**: 27  
**Kalan**: 0

## Ozet

**Basari orani: 100.0%** (27/27)

| Test | TLS | CB | Sonuc | Not |
|---|---|---|---|---|
| mingw_tls_x64.exe | True | 0 | PASS | zig/lld .CRT$XL* siralama hatasi: loader 0, kurtarilan 3 |
| mingw_tls_cpp_x64.exe | True | 0 | PASS | C++ ornegi: 2 callback kurtarildi |
| mingw_tls_dll.dll | True | 1 | PASS | DLL: reloc ile duzeltilmis dizi (S06) |
| mingw_tls_x86.exe | True | 3 | PASS | x86 PE32: 3 gercek callback |
| mingw_notls_x64.exe | True | 2 | PASS | kullanici TLS'i yok ama mingw CRT kendi callback'lerini kurar |
| fx01_msvc_tls_basic.exe | True | 2 | PASS | MSVC VS2019 /MT duzeni |
| fx02_msvc_tls_empty.exe | True | 0 | PASS | MSVC bos dizi (yalnizca TLS data) |
| fx03_msvc_incremental.exe | True | 1 | PASS | /INCREMENTAL + TLS |
| fx04_rva_as_rva.exe | True | 2 | PASS | RVA/VA karisikligi -> S03 kurtarma |
| fx05_va_outside.exe | True | 0 | PASS | goruntu-disi VA (obfuskator) |
| fx06_delphi_tls.exe | True | 1 | PASS | Delphi/Rad Studio duzeni |
| fx07_fpc_tls.exe | True | 1 | PASS | Free Pascal duzeni |
| fx08_go_tls.exe | True | 0 | PASS | Go: dizin var, 0 callback |
| fx09_rust_tls.exe | True | 1 | PASS | Rust duzeni |
| fx10_vmprotect_tls.exe | True | 1 | PASS | VMProtect: callback .vmp1 icinde, yuksek entropi [packer: VMProtect] |
| fx11_themida_size0.exe | True | 1 | PASS | Themida 3.x tarzi: Size=0 kesik dizin + sarmalanmis callback -> P01 [packer: NsPack] |
| fx12_upx_tls.exe | True | 1 | PASS | UPX: callback UPX1 icinde [packer: UPX] |
| fx13_decoy_ret.exe | True | 2 | PASS | tuzak: tum callback'ler 'ret' |
| fx14_hidden_tls.exe | True | 1 | PASS | gizli TLS: dizin silinmis, dizi + TEB erisimi kalinti ile kurtarildi |
| fx15_header_slack.exe | True | 1 | PASS | TLS yapisi header boslugunda |
| fx16_many_callbacks.exe | True | 40 | PASS | 40 callback: S15 esik alarmi |
| fx17_pe32_tls.exe | True | 2 | PASS | PE32 (x86) sentetik |
| fx18_dirty_struct.exe | True | 1 | PASS | kirli yapi: StartRaw > EndRaw |
| fx19_enigma_tls.exe | True | 1 | PASS | Enigma: callback .enigma1 icinde [packer: Enigma Protector] |
| fx20_aspack_tls.exe | True | 1 | PASS | ASPack: callback .aspack icinde [packer: ASPack] |
| fx21_vb6_notls.exe | False | 0 | PASS | VB6: negatif tespit (runtime DLL TLS'i) |
| fx22_double_dir.exe | True | 1 | PASS | cift dizin: sahte dizi bos, gercek dizide 1 callback (kurtarildi) |

## Kapsam

- Gercek mingw derlemeleri: 5 (zig cc, x64/x86/DLL/C++/TLS'siz)
- Sentetik fixture'lar: 22 (MSVC/Delphi/FPC/Go/Rust/VB6 + VMProtect/Themida/UPX/Enigma/ASPack varyasyonlari)
- Toplam: 27 otomatik senaryo, 56 algoritma motoru

---

# v1.1 HOTFIX — Windows "sessiz ölüm" düzeltmesi (2026-11-16)

Kullanıcı raporu: `MVPALGORITHM_CLI_x86.exe <dosya> --map --dump C:\out.bin` komutu
Windows'ta **hiçbir konsol çıktısı vermiyor**, dump dosyası oluşmuyor.
Kök neden analizi (gerçek metin2client.exe + metin2clientx_vmp.exe ile Wine/qemu
ortamında repro edildi) **3 ayrı kritik hata** buldu; hepsi düzeltildi.

## Kök neden 1: SizeOfStackReserve = 0x400 (1 KB!) — en ölümcül

Zig `x86-windows-gnu` hedefi PE header'da `SizeOfStackReserve=0x400`,
`SizeOfStackCommit=0x0` üretiyor. 1 KB stack ile Windows CRT başlangıcı
anında çöküyor → **program hiçbir şey yazdırmadan ölüyor** (Linux'ta 8 MB
stack olduğu için g++ derlemesi aynı kodu sorunsuz çalıştırıyordu).

**Düzeltme:**
- `build.sh`: tüm Windows derlemelerine `-Wl,--stack,16777216` (16 MB).
- `fix_pe_headers`: derleme sonrası **tüm** exe'lerde stack reserve ≥16 MB,
  commit ≥256 KB, subsystem (CLI=3, GUI=2) zorla doğrulanıyor.

## Kök neden 2: tlsVerdictTr snprintf format/argüman uyuşmazlığı

`tlsVerdictTr()` içinde 8 dönüştürücü + 9 argüman vardı: `%.0f` char* alıyor,
`%s` double (confidence) alıyordu → Windows x86 cdecl'de %s, double'ın bit
desenini işaretçi sanıp `strlen(garbage)` → **TLS içeren her dosyada crash**.
(Linux x86-64 SysV'de double xmm0'dan okunduğu için yanlışlıkla çalışıyordu —
bu yüzden Linux testleri geçiyordu ama Windows ölüyordu.)

**Düzeltme:** format `...%d%s%s | guven: %.0f%% | %s` yapıldı, std::string
geçicisi çağrı öncesinde değişkene alındı. `-Wformat=2` ile tüm proje
denetlendi (artık 0 uyarı).

## Kök neden 3: std::ifstream bloklanması + korumalı dosyalarda sınır denetimi

- Zig/clang statik derlemesinde libstdc++ `ifstream` Wine/qemu (ve bazı
  sistemlerde) sonsuz bloklanabiliyor → "analiz başladı ama hiç bitmiyor".
  **Düzeltme:** Windows'ta dosya yükleme Win32 `CreateFileA/ReadFile` ile
  yapılıyor (locale/mutex/codecvt yolu yok); diğer platformlarda ifstream.
- `PEManualMapper`: bozuk/korumalı data directory'ler (metin2 örneği:
  `IMPORT RVA=0x190 size=0x4C5000`, `TLS RVA=0x18 size=0x40CC30` — alanlar
  karışmış) için: import descriptor yürüyüşü sınırlı + Name RVA doğrulamalı,
  DLL adları `SafeReadCStr` ile 260 baytta okunuyor, TLS yapısı okuması
  sınır denetimli, callback dizisi taraması 4096 üst sınırlı, section
  kopyalama `SizeOfImage`'e kırpılıyor, relocation boyutu kırpılıyor.

## Ek iyileştirmeler

- **Çıkış garantisi:** `setvbuf(_IONBF)` (tampon yok), banner anında yazılır,
  statik rapor `--map`'ten **önce** basılır; `SetUnhandledExceptionFilter`
  ile erişim ihlali olursa `[CRASH] exception 0x...` yazıp 3 ile çıkar —
  **artık hiçbir koşulda sessiz ölüm yok**.
- **Packer tespiti skorlu hale geldi:** bölüm kanıtı (3) > import (2) > dize (1).
  Önceki ilk-vuran-kazanır mantığında metin2clientx_vmp.exe "MPRESS" çıkıyordu
  (Deco**mpress** dizesi yanlış pozitif); artık VMProtect çıkıyor (bölüm kanıtı).
  MPRESS dize imzası `mpress` → `mpress1;mpress2` daraltıldı.

## Wine/qemu uçtan uca doğrulama (gerçek dosyalarla)

| Komut | Dosya | Sonuç |
|---|---|---|
| `mvp.exe <dosya> --map --dump C:\out.bin` | metin2client.exe (5.0 MB, temiz) | exit 0, tam rapor, 19 DLL import çözümü, M04+M06, **dump 5.5 MB** |
| `mvp.exe <dosya> --map --dump C:\out2.bin` | metin2clientx_vmp.exe (3.8 MB, VMProtect) | exit 0, tam rapor, `.vmp0/.vmp1` RWX korumalı, **dump 7.1 MB** |
| `mvp.exe <dosya>` | her iki dosya | exit 0, 156 satır tam metin rapor |
| `mvp.exe <dosya> --tls-only` | her iki dosya | exit 0, TLS bölümü |
| `mvp.exe --algos` | — | exit 0, 56 algoritma tablosu |
| `mvp.exe <dosya> --html C:\rapor.html` | vmp dosyası | exit 0, HTML rapor yazıldı |

Tüm Windows exe'leri (x86/x64, CLI/GUI) v1.1 ile yeniden derlendi; PE header
doğrulaması: stackReserve=16384 KB, commit=256 KB, subsystem doğru.
