# MVPALGORITHM - Test Raporu

**Tarih**: 2026-11-16 12:16  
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
