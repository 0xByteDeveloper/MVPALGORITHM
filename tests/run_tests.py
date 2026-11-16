#!/usr/bin/env python3
# ============================================================================
# MVPALGORITHM - otomatik test paketi
#   * sentetik fixture'lar + gercek mingw ornekleri uzerinde motoru kosar
#   * beklenen tespitleri dogrular, REPORT.md uretir
# Kullanim: python3 tests/run_tests.py [--cli build/mvp_cli]
# ============================================================================
import json, os, subprocess, sys, glob, datetime

CLI = "build/mvp_cli"
FIXDIR = "samples/fixtures"
SAMPLEDIR = "samples/out"

# ---- beklenen sonuc tablosu -------------------------------------------------
# (dosya, beklenenler dict: tls_detected, min_cb, cb_exact, hidden, packer, algos_basari[i], compiler_contains)
CASES = [
    # --- gercek mingw derlemeleri (zig cc) ---
    ("mingw_tls_x64.exe",  {"tls": True,  "cb": 0, "recovered": 3, "algos": ["S01", "S07", "E06"], "note": "zig/lld .CRT$XL* siralama hatasi: loader 0, kurtarilan 3"}),
    ("mingw_tls_cpp_x64.exe", {"tls": True, "cb": 0, "recovered": 2, "algos": ["S01", "E06"], "note": "C++ ornegi: 2 callback kurtarildi"}),
    ("mingw_tls_dll.dll",  {"tls": True,  "cb": 1, "recovered": 0, "algos": ["S01", "S06"], "note": "DLL: reloc ile duzeltilmis dizi (S06)"}),
    ("mingw_tls_x86.exe",  {"tls": True,  "cb": 3, "recovered": 0, "algos": ["S01", "S06"], "note": "x86 PE32: 3 gercek callback"}),
    ("mingw_notls_x64.exe",{"tls": True,  "cb": 2, "recovered": 0, "algos": ["S01"], "note": "kullanici TLS'i yok ama mingw CRT kendi callback'lerini kurar"}),
    # --- sentetik MSVC/Delphi/... ---
    ("fx01_msvc_tls_basic.exe", {"tls": True, "cb": 2, "recovered": 0, "algos": ["S01", "S06", "S09", "C01", "C02"], "packer": None, "note": "MSVC VS2019 /MT duzeni"}),
    ("fx02_msvc_tls_empty.exe", {"tls": True, "cb": 0, "recovered": 0, "algos": ["S01", "E01", "C01"], "note": "MSVC bos dizi (yalnizca TLS data)"}),
    ("fx03_msvc_incremental.exe", {"tls": True, "cb": 1, "recovered": 0, "algos": ["S01", "C01"], "note": "/INCREMENTAL + TLS"}),
    ("fx04_rva_as_rva.exe",  {"tls": True, "cb": 2, "recovered": 0, "algos": ["S03"], "note": "RVA/VA karisikligi -> S03 kurtarma"}),
    ("fx05_va_outside.exe",  {"tls": True, "cb": 0, "recovered": 0, "algos": ["S14", "E05"], "note": "goruntu-disi VA (obfuskator)"}),
    ("fx06_delphi_tls.exe",  {"tls": True, "cb": 1, "recovered": 0, "algos": ["S01", "C05"], "note": "Delphi/Rad Studio duzeni"}),
    ("fx07_fpc_tls.exe",     {"tls": True, "cb": 1, "recovered": 0, "algos": ["S01", "C06"], "note": "Free Pascal duzeni"}),
    ("fx08_go_tls.exe",      {"tls": True, "cb": 0, "recovered": 0, "algos": ["S01", "C09"], "note": "Go: dizin var, 0 callback"}),
    ("fx09_rust_tls.exe",    {"tls": True, "cb": 1, "recovered": 0, "algos": ["S01", "C10"], "note": "Rust duzeni"}),
    ("fx10_vmprotect_tls.exe", {"tls": True, "cb": 1, "recovered": 0, "algos": ["S01", "E03", "P02"], "packer": "VMProtect", "note": "VMProtect: callback .vmp1 icinde, yuksek entropi"}),
    ("fx11_themida_size0.exe", {"tls": True, "cb": 1, "recovered": 0, "algos": ["S02", "E03", "P01"], "note": "Themida 3.x tarzi: Size=0 kesik dizin + sarmalanmis callback -> P01"}),
    ("fx12_upx_tls.exe",     {"tls": True, "cb": 1, "recovered": 0, "algos": ["S01", "P03"], "packer": "UPX", "note": "UPX: callback UPX1 icinde"}),
    ("fx13_decoy_ret.exe",   {"tls": True, "cb": 2, "recovered": 0, "algos": ["S12"], "decoy": True, "note": "tuzak: tum callback'ler 'ret'"}),
    ("fx14_hidden_tls.exe",  {"tls": True, "hidden": True, "cb": 1, "recovered": 0, "algos": ["S04", "S08", "S09", "E04"], "note": "gizli TLS: dizin silinmis, dizi + TEB erisimi kalinti ile kurtarildi"}),
    ("fx15_header_slack.exe",{"tls": True, "cb": 1, "recovered": 0, "algos": ["S16"], "note": "TLS yapisi header boslugunda"}),
    ("fx16_many_callbacks.exe", {"tls": True, "cb": 40, "recovered": 0, "algos": ["S15"], "note": "40 callback: S15 esik alarmi"}),
    ("fx17_pe32_tls.exe",    {"tls": True, "cb": 2, "recovered": 0, "algos": ["S01", "S09"], "note": "PE32 (x86) sentetik"}),
    ("fx18_dirty_struct.exe",{"tls": True, "cb": 1, "recovered": 0, "algos": ["E08"], "note": "kirli yapi: StartRaw > EndRaw"}),
    ("fx19_enigma_tls.exe",  {"tls": True, "cb": 1, "recovered": 0, "algos": ["S01", "E03", "P04"], "packer": "Enigma Protector", "note": "Enigma: callback .enigma1 icinde"}),
    ("fx20_aspack_tls.exe",  {"tls": True, "cb": 1, "recovered": 0, "algos": ["S01", "E03", "P05"], "packer": "ASPack", "note": "ASPack: callback .aspack icinde"}),
    ("fx21_vb6_notls.exe",   {"tls": False, "hidden": False, "cb": 0, "recovered": 0, "algos": ["C07"], "note": "VB6: negatif tespit (runtime DLL TLS'i)"}),
    ("fx22_double_dir.exe",  {"tls": True, "cb": 1, "recovered": 1, "algos": ["S17"], "note": "cift dizin: sahte dizi bos, gercek dizide 1 callback (kurtarildi)"}),
]

def run_cli(path):
    r = subprocess.run([CLI, path, "--json"], capture_output=True, text=True)
    if r.returncode != 0:
        return None, r.stderr
    try:
        return json.loads(r.stdout), None
    except Exception as e:
        return None, str(e)

def main():
    global CLI
    args = sys.argv[1:]
    if "--cli" in args:
        CLI = args[args.index("--cli") + 1]

    passed = failed = 0
    rows = []
    fails_detail = []

    def check(name, path, exp):
        nonlocal passed, failed
        d, err = run_cli(path)
        if d is None:
            failed += 1
            rows.append((name, "-", "-", "HATA", err or "cli calisma hatasi"))
            fails_detail.append(f"{name}: CLI hatasi: {err}")
            return
        tls = d.get("tls", {})
        problems = []
        # tls varlik
        if "tls" in exp and exp["tls"] != tls.get("detected"):
            problems.append(f"tls={tls.get('detected')} beklenen={exp['tls']}")
        if "hidden" in exp and exp["hidden"] != tls.get("hidden_tls"):
            problems.append(f"hidden={tls.get('hidden_tls')} beklenen={exp['hidden']}")
        # callback sayisi
        if "cb" in exp:
            if tls.get("callback_count") != exp["cb"]:
                problems.append(f"cb={tls.get('callback_count')} beklenen={exp['cb']}")
        if "recovered" in exp:
            if tls.get("recovered_callback_count") != exp["recovered"]:
                problems.append(f"recovered={tls.get('recovered_callback_count')} beklenen={exp['recovered']}")
        # decoy
        if "decoy" in exp:
            if not tls.get("decoy_suspected"):
                problems.append("decoy_suspected=false")
        # packer
        if "packer" in exp and exp["packer"]:
            pk = d.get("packer", {}).get("name", "")
            if pk != exp["packer"]:
                problems.append(f"packer={pk!r} beklenen={exp['packer']!r}")
        # algoritmalar
        fired_ids = set()
        for f in tls.get("findings", []):
            if f.get("fired") or f.get("confidence", 0) >= 30:
                fired_ids.add(f["id"])
        for a in exp.get("algos", []):
            if a not in fired_ids:
                problems.append(f"algoritma tetiklenmedi: {a}")
        # compiler
        comp = d.get("compiler", {}).get("family", "")
        if comp == "":
            problems.append("compiler family bos")

        if problems:
            failed += 1
            rows.append((name, tls.get("detected"), tls.get("callback_count"),
                         "FAIL", "; ".join(problems)))
            fails_detail.append(f"{name}: " + "; ".join(problems))
        else:
            passed += 1
            pk = d.get("packer", {}).get("name", "")
            rows.append((name, tls.get("detected"), tls.get("callback_count"),
                         "PASS", exp.get("note", "") + (f" [packer: {pk}]" if pk else "")))

    print(f"MVPALGORITHM test paketi (CLI: {CLI})")
    print("=" * 70)
    for name, exp in CASES:
        p1 = os.path.join(SAMPLEDIR, name)
        p2 = os.path.join(FIXDIR, name)
        path = p1 if os.path.exists(p1) else p2
        if not os.path.exists(path):
            failed += 1
            rows.append((name, "-", "-", "YOK", "dosya bulunamadi"))
            fails_detail.append(f"{name}: dosya bulunamadi")
            continue
        check(name, path, exp)

    # ---- rapor uret ----
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    md = []
    md.append("# MVPALGORITHM - Test Raporu\n")
    md.append(f"**Tarih**: {now}  \n**Test sayisi**: {passed + failed}  \n**Gecen**: {passed}  \n**Kalan**: {failed}\n")
    md.append("## Ozet\n")
    rate = 100.0 * passed / max(1, passed + failed)
    md.append(f"**Basari orani: {rate:.1f}%** ({passed}/{passed + failed})\n")
    md.append("| Test | TLS | CB | Sonuc | Not |")
    md.append("|---|---|---|---|---|")
    for name, tls, cb, res, note in rows:
        md.append(f"| {name} | {tls} | {cb} | {'PASS' if res=='PASS' else '**'+res+'**'} | {note} |")
    if fails_detail:
        md.append("\n## Kalan Testler\n")
        for f_ in fails_detail:
            md.append(f"- {f_}")
    md.append("\n## Kapsam\n")
    md.append("- Gercek mingw derlemeleri: 5 (zig cc, x64/x86/DLL/C++/TLS'siz)")
    md.append("- Sentetik fixture'lar: 22 (MSVC/Delphi/FPC/Go/Rust/VB6 + VMProtect/Themida/UPX/Enigma/ASPack varyasyonlari)")
    md.append(f"- Toplam: {passed + failed} otomatik senaryo, 56 algoritma motoru\n")
    with open("REPORT.md", "w", encoding="utf-8") as fp:
        fp.write("\n".join(md))
    print(f"\nGecen: {passed}/{passed + failed} ({rate:.1f}%)")
    for f_ in fails_detail:
        print("  FAIL:", f_)
    print("\nRapor: REPORT.md")
    return 0 if failed == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
