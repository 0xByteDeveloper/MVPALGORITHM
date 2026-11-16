// ============================================================================
// PeDetect MVP - Win32 GUI (ExeinfoPe tarzi, saf WinAPI, bamsiz)
//   * Dosya sec / surukle-birak (drag&drop)
//   * Ozet ListView + tam metin rapor Edit
//   * Rapor kaydet (txt) + JSON kopyala
//   Derleme: x86_64/i686-w64-mingw32-g++ -O2 -municode -mwindows -static
// ============================================================================
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <string>
#include <vector>
#include <memory>

#include "../core/Analysis.h"
#include "../core/Reporter.h"
#ifdef _WIN32
#include "../loader/PEManualMapper.h"
#endif

// ---------------------------------------------------------------- sabitler --
static const wchar_t APP_TITLE[] = L"MVPALGORITHM v1.0 - PE Analyzer + TLS Callback Engine";
enum {
    IDC_PATH      = 101,
    IDC_BROWSE    = 102,
    IDC_ANALYZE   = 103,
    IDC_MAP       = 109,
    IDC_SAVE      = 104,
    IDC_COPYJSON  = 105,
    IDC_LIST      = 106,
    IDC_REPORT    = 107,
    IDC_STATUSBAR = 108,
    MENU_OPEN     = 201,
    MENU_SAVE     = 202,
    MENU_EXIT     = 203,
    MENU_ANALYZE  = 204,
    MENU_JSON     = 205,
    MENU_ABOUT    = 206
};

// ---------------------------------------------------------------- global --
static HWND g_hMain = nullptr, g_hPath = nullptr, g_hList = nullptr,
            g_hReport = nullptr, g_hStatus = nullptr;
static HFONT g_hMono = nullptr, g_hUi = nullptr;
static pedetect::AnalysisResult g_result;
static bool g_hasResult = false;

// ------------------------------------------------------------ yardimcilar --
static std::wstring utf8ToUtf16(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring w(n > 0 ? n : 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, &w[0], n);
    if (!w.empty() && w.back() == L'\0') w.pop_back();
    return w;
}
static std::string utf16ToUtf8(const std::wstring& w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string s(n > 0 ? n : 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, &s[0], n, nullptr, nullptr);
    if (!s.empty() && s.back() == '\0') s.pop_back();
    return s;
}
static std::wstring getEditText(HWND h) {
    int len = GetWindowTextLengthW(h);
    std::wstring w(len + 1, L'\0');
    GetWindowTextW(h, &w[0], len + 1);
    w.resize(len);
    return w;
}

// ---------------------------------------------------------------- analiz --
static void addRow(const wchar_t* a, const wchar_t* b) {
    LVITEMW it = {0};
    it.mask = LVIF_TEXT;
    it.iItem = ListView_GetItemCount(g_hList);
    it.pszText = const_cast<LPWSTR>(a);
    int idx = ListView_InsertItem(g_hList, &it);
    ListView_SetItemText(g_hList, idx, 1, const_cast<LPWSTR>(b));
}

static void renderResult() {
    ListView_DeleteAllItems(g_hList);
    SetWindowTextA(g_hReport, "");
    if (!g_hasResult) return;

    const pedetect::AnalysisResult& r = g_result;
    if (!r.ok) {
        addRow(L"HATA", utf8ToUtf16(r.error).c_str());
        SetWindowTextA(g_hReport, "PE imzasi gecersiz / dosya okunamadi.");
        return;
    }

    // ozet satirlari (ExeinfoPe tarzi yukaridan asagi)
    addRow(L"Compiler / Derleyici", utf8ToUtf16(r.compiler.family).c_str());
    addRow(L"Product", utf8ToUtf16(r.compiler.product).c_str());
    if (!r.compiler.version.empty())
        addRow(L"Version", utf8ToUtf16(r.compiler.version).c_str());
    wchar_t buf[128];
    swprintf(buf, 128, L"%.0f%%", r.compiler.confidence);
    addRow(L"Confidence", buf);
    std::wstring langs;
    for (size_t i = 0; i < r.languages.size(); ++i) {
        if (i) langs += L", ";
        langs += utf8ToUtf16(r.languages[i]);
    }
    addRow(L"Language(s)", langs.c_str());
    swprintf(buf, 128, L"%s", r.pe.isPE32Plus ? L"PE32+ (64-bit)" : L"PE32 (32-bit)");
    addRow(L"Format", buf);
    addRow(L"Machine", utf8ToUtf16(r.pe.machineName).c_str());
    addRow(L"Subsystem", utf8ToUtf16(r.pe.subsystemName).c_str());
    addRow(L"Type", (r.pe.characteristics & 0x2000) ? L"DLL" : L"EXE");
    addRow(L"Linker", utf8ToUtf16(std::to_string(r.pe.linkerMajor) + "." +
                                  std::to_string(r.pe.linkerMinor)).c_str());
    if (r.pe.hasRich)
        addRow(L"Rich header", utf8ToUtf16(std::to_string(r.pe.richEntries.size()) + " comp.id entry").c_str());
    addRow(L"CallConv overall", utf8ToUtf16(r.convOverall).c_str());

    // ozellikler
    for (const auto& f : r.features) {
        std::wstring label = utf8ToUtf16(f.label);
        std::wstring val = utf8ToUtf16(f.value);
        std::wstring row = label;
        addRow(row.c_str(), val.c_str());
    }
    if (r.packer.packed)
        addRow(L"Packer", utf8ToUtf16(r.packer.name + " - " + r.packer.detail).c_str());
    addRow(L"MD5", utf8ToUtf16(r.md5).c_str());
    addRow(L"SHA-256", utf8ToUtf16(r.sha256.substr(0, 32) + "...").c_str());

    // tam rapor
    std::string report = pedetect::makeTextReport(r);
    SetWindowTextW(g_hReport, utf8ToUtf16(report).c_str());

    // durum cubugu
    std::wstring st = utf8ToUtf16(r.fileName) + L"  |  " + utf8ToUtf16(r.compiler.family) +
                      L"  |  Conv: " + utf8ToUtf16(r.convOverall.substr(0, 60));
    SendMessageW(g_hStatus, SB_SETTEXTW, 0, (LPARAM)st.c_str());
}

static bool analyzeCurrentPath() {
    std::wstring path = getEditText(g_hPath);
    if (path.empty()) {
        MessageBoxW(g_hMain, L"Once bir dosya secin (Browse) ya da pencereye surukleyin.",
                    APP_TITLE, MB_ICONINFORMATION);
        return false;
    }
    if (!PathFileExistsW(path.c_str())) {
        MessageBoxW(g_hMain, L"Dosya bulunamadi!", APP_TITLE, MB_ICONERROR);
        return false;
    }
    pedetect::AnalysisResult r;
    bool ok = pedetect::runAnalysis(utf16ToUtf8(path), r);
    g_result = std::move(r);
    g_hasResult = true;
    (void)ok;
    renderResult();
    return g_result.ok;
}

#ifdef _WIN32
// ---- i4M entegrasyonu: bellege map et + M algoritmalari (calistirma YOK) ----
static void mapCurrent() {
    std::wstring path = getEditText(g_hPath);
    if (path.empty()) {
        MessageBoxW(g_hMain, L"Once bir dosya secin (Browse) ya da pencereye surukleyin.",
                    APP_TITLE, MB_ICONINFORMATION);
        return;
    }
    if (!g_hasResult) { analyzeCurrentPath(); }
    if (!g_hasResult) return;

    PEManualMapper mapper;
    auto res = mapper.MapFile(path.c_str());
    std::string rep;
    rep += "\r\n\r\n===== PEManualMapper (WINDOWS LOADER EMULASYONU) =====\r\n";
    if (res.success) {
        for (auto& l : res.log) { rep += l; rep += "\r\n"; }
        // M algoritmalari
        tls::analyzeMapped(g_result.pe, g_result.tls, res.base, res.preferredBase,
                           res.delta, res.wasRelocated, (uint32_t)res.imageSize, g_result.tls);
        rep += "\r\n===== M ALGORITMALARI (BELLEK DOGRULAMA) =====\r\n";
        for (const auto& fnd : g_result.tls.findings) {
            if (fnd.fired && fnd.algoId.size() && fnd.algoId[0] == 'M') {
                char line[1200];
                snprintf(line, sizeof(line), "[%s] %s (%.0f%%): %s\r\n",
                         fnd.algoId.c_str(), fnd.algoName.c_str(), fnd.confidence, fnd.detail.c_str());
                rep += line;
            }
        }
        PEManualMapper::Unmap(res);
    } else {
        rep += "Map basarisiz: " + res.error + "\r\n";
    }
    // rapora ekle
    int len = GetWindowTextLengthA(g_hReport);
    SendMessageA(g_hReport, EM_SETSEL, len, len);
    SendMessageA(g_hReport, EM_REPLACESEL, FALSE, (LPARAM)rep.c_str());
    // ozet listeye de ekle
    wchar_t buf[128];
    swprintf(buf, 128, L"%d adet (M01-M06 calisti)", (int)g_result.tls.firedCount);
    addRow(L"Map + TLS M-result", buf);
}
#endif

static void saveReport() {
    if (!g_hasResult) { MessageBoxW(g_hMain, L"Analiz edilmis dosya yok.", APP_TITLE, MB_ICONINFORMATION); return; }
    wchar_t fn[MAX_PATH] = L"pedetect_rapor.txt";
    OPENFILENAMEW ofn = {0};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hMain;
    ofn.lpstrFilter = L"Metin raporu (*.txt)\0*.txt\0JSON (*.json)\0*.json\0Tum dosyalar\0*.*\0";
    ofn.lpstrFile = fn;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;
    if (!GetSaveFileNameW(&ofn)) return;
    std::string content = pedetect::makeTextReport(g_result);
    std::wstring wf(fn);
    if (wf.size() > 5 && (wf.substr(wf.size() - 5) == L".json"))
        content = pedetect::makeJsonReport(g_result);
    HANDLE h = CreateFileW(fn, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { MessageBoxW(g_hMain, L"Yazilamadi!", APP_TITLE, MB_ICONERROR); return; }
    DWORD written = 0;
    // UTF-8 BOM
    const unsigned char bom[3] = {0xEF, 0xBB, 0xBF};
    WriteFile(h, bom, 3, &written, nullptr);
    WriteFile(h, content.data(), (DWORD)content.size(), &written, nullptr);
    CloseHandle(h);
    MessageBoxW(g_hMain, L"Rapor kaydedildi.", APP_TITLE, MB_ICONINFORMATION);
}

static void copyJson() {
    if (!g_hasResult) { MessageBoxW(g_hMain, L"Analiz edilmis dosya yok.", APP_TITLE, MB_ICONINFORMATION); return; }
    std::string json = pedetect::makeJsonReport(g_result);
    std::wstring w = utf8ToUtf16(json);
    if (!OpenClipboard(g_hMain)) return;
    EmptyClipboard();
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, (w.size() + 1) * sizeof(wchar_t));
    if (h) {
        wchar_t* p = (wchar_t*)GlobalLock(h);
        memcpy(p, w.c_str(), (w.size() + 1) * sizeof(wchar_t));
        GlobalUnlock(h);
        SetClipboardData(CF_UNICODETEXT, h);
    }
    CloseClipboard();
    MessageBoxW(g_hMain, L"JSON rapor panoya kopyalandi.", APP_TITLE, MB_ICONINFORMATION);
}

static void browseAndAnalyze() {
    wchar_t fn[MAX_PATH] = L"";
    OPENFILENAMEW ofn = {0};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hMain;
    ofn.lpstrFilter = L"PE dosyalari (*.exe;*.dll;*.sys;*.scr;*.cpl;*.ocx)\0*.exe;*.dll;*.sys;*.scr;*.cpl;*.ocx\0Tum dosyalar\0*.*\0";
    ofn.lpstrFile = fn;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST;
    if (GetOpenFileNameW(&ofn)) {
        SetWindowTextW(g_hPath, fn);
        analyzeCurrentPath();
    }
}

// ---------------------------------------------------------------- layout --
static BOOL CALLBACK setDefaultFont(HWND h, LPARAM) {
    if (SendMessageW(h, WM_GETFONT, 0, 0) == 0)
        SendMessageW(h, WM_SETFONT, (WPARAM)g_hUi, TRUE);
    return TRUE;
}

static void createControls(HWND hwnd) {
    g_hUi = CreateFontW(-15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                        0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    g_hMono = CreateFontW(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                          0, 0, CLEARTYPE_QUALITY, 0, L"Consolas");
    HFONT hUiBold = CreateFontW(-15, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET,
                                0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");

    CreateWindowExW(0, L"STATIC", L"Dosya yolu / File path:", WS_CHILD | WS_VISIBLE,
                    12, 14, 140, 20, hwnd, nullptr, nullptr, nullptr);
    g_hPath = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                              150, 12, 460, 24, hwnd, (HMENU)IDC_PATH, nullptr, nullptr);
    auto mkBtn = [&](int id, const wchar_t* txt, int x, int y, int w, int h) {
        HWND b = CreateWindowExW(0, L"BUTTON", txt, WS_CHILD | WS_VISIBLE,
                                 x, y, w, h, hwnd, (HMENU)(INT_PTR)id, nullptr, nullptr);
        SendMessageW(b, WM_SETFONT, (WPARAM)g_hUi, TRUE);
        return b;
    };
    mkBtn(IDC_BROWSE, L"Gozat...", 622, 11, 90, 26);
    mkBtn(IDC_ANALYZE, L"Analiz Et", 720, 11, 110, 26);
    mkBtn(IDC_MAP, L"Map + TLS (M01-M06)", 622, 44, 208, 26);
    mkBtn(IDC_SAVE, L"Raporu Kaydet", 12, 44, 130, 26);
    mkBtn(IDC_COPYJSON, L"JSON Kopyala", 148, 44, 130, 26);

    HWND lblList = CreateWindowExW(0, L"STATIC", L"OZET (summary) - sol: alan / sag: deger",
                                   WS_CHILD | WS_VISIBLE, 12, 82, 320, 18, hwnd,
                                   nullptr, nullptr, nullptr);
    SendMessageW(lblList, WM_SETFONT, (WPARAM)hUiBold, TRUE);

    g_hList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE |
                              LVS_REPORT | LVS_SINGLESEL, 12, 102, 420, 430, hwnd,
                              (HMENU)IDC_LIST, nullptr, nullptr);
    ListView_SetExtendedListViewStyle(g_hList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
    LVCOLUMNW col = {0};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.cx = 170; col.pszText = (LPWSTR)L"Alan";
    ListView_InsertColumn(g_hList, 0, &col);
    col.cx = 240; col.pszText = (LPWSTR)L"Değer";
    ListView_InsertColumn(g_hList, 1, &col);

    HWND lblRep = CreateWindowExW(0, L"STATIC", L"TAM RAPOR (full report, TR+EN)",
                                  WS_CHILD | WS_VISIBLE, 448, 82, 320, 18, hwnd,
                                  nullptr, nullptr, nullptr);
    SendMessageW(lblRep, WM_SETFONT, (WPARAM)hUiBold, TRUE);

    g_hReport = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL |
                                ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                                448, 102, 382, 430, hwnd, (HMENU)IDC_REPORT, nullptr, nullptr);

    g_hStatus = CreateWindowExW(0, STATUSCLASSNAMEW, L"Hazir - dosya surukleyip birakin",
                                WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                                0, 0, 0, 0, hwnd, (HMENU)IDC_STATUSBAR, nullptr, nullptr);

    // fontlar
    SendMessageW(g_hPath, WM_SETFONT, (WPARAM)g_hUi, TRUE);
    SendMessageW(g_hList, WM_SETFONT, (WPARAM)g_hUi, TRUE);
    SendMessageW(g_hReport, WM_SETFONT, (WPARAM)g_hMono, TRUE);
    SendMessageW(g_hStatus, WM_SETFONT, (WPARAM)g_hUi, TRUE);
    EnumChildWindows(hwnd, setDefaultFont, 0);

    DragAcceptFiles(hwnd, TRUE);
    (void)mkBtn;
}

static void layoutControls(HWND hwnd) {
    RECT rc; GetClientRect(hwnd, &rc);
    int w = rc.right, h = rc.bottom;
    MoveWindow(g_hList, 12, 102, (w - 48) * 45 / 100, h - 140, TRUE);
    MoveWindow(g_hReport, 24 + (w - 48) * 45 / 100, 102, (w - 48) * 55 / 100 + 12, h - 140, TRUE);
    MoveWindow(g_hStatus, 0, 0, w, h, TRUE); // statusbar kendini ayarlar
    SendMessageW(g_hStatus, WM_SIZE, 0, MAKELPARAM(w, h));
}

static void buildMenu(HWND hwnd) {
    HMENU menu = CreateMenu();
    HMENU file = CreatePopupMenu();
    AppendMenuW(file, MF_STRING, MENU_OPEN, L"&Dosya Ac...\tCtrl+O");
    AppendMenuW(file, MF_STRING, MENU_SAVE, L"&Raporu Kaydet...\tCtrl+S");
    AppendMenuW(file, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(file, MF_STRING, MENU_EXIT, L"Cikis\tAlt+F4");
    HMENU ana = CreatePopupMenu();
    AppendMenuW(ana, MF_STRING, MENU_ANALYZE, L"&Analiz Et\tF5");
    AppendMenuW(ana, MF_STRING, MENU_JSON, L"JSON &Kopyala\tCtrl+J");
    HMENU help = CreatePopupMenu();
    AppendMenuW(help, MF_STRING, MENU_ABOUT, L"&Hakkinda");
    AppendMenuW(menu, MF_POPUP, (UINT_PTR)file, L"&Dosya");
    AppendMenuW(menu, MF_POPUP, (UINT_PTR)ana, L"&Analiz");
    AppendMenuW(menu, MF_POPUP, (UINT_PTR)help, L"&Yardim");
    SetMenu(hwnd, menu);
}

// ---------------------------------------------------------------- wndproc --
static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            createControls(hwnd);
            buildMenu(hwnd);
            return 0;
        case WM_SIZE:
            layoutControls(hwnd);
            return 0;
        case WM_DROPFILES: {
            HDROP drop = (HDROP)wp;
            wchar_t fn[MAX_PATH] = L"";
            if (DragQueryFileW(drop, 0, fn, MAX_PATH)) {
                SetWindowTextW(g_hPath, fn);
                analyzeCurrentPath();
            }
            DragFinish(drop);
            return 0;
        }
        case WM_COMMAND: {
            int id = LOWORD(wp);
            if (id == IDC_BROWSE || id == MENU_OPEN) browseAndAnalyze();
            else if (id == IDC_ANALYZE || id == MENU_ANALYZE) analyzeCurrentPath();
#ifdef _WIN32
            else if (id == IDC_MAP) mapCurrent();
#endif
            else if (id == IDC_SAVE || id == MENU_SAVE) saveReport();
            else if (id == IDC_COPYJSON || id == MENU_JSON) copyJson();
            else if (id == MENU_EXIT) PostQuitMessage(0);
            else if (id == MENU_ABOUT)
                MessageBoxW(hwnd,
                    L"MVPALGORITHM v1.0\nPeDetect + i4MConsoleLoader birlesimi\n56-algoritma TLS callback tespit motoru\n"
                    L"PE analiz araci (ExeinfoPe / Detect It Easy tarzi)\n\n"
                    L"Tespitler:\n"
                    L"  * Derleyici/toolchain (MSVC Rich header, MinGW, Clang,\n"
                    L"    Delphi, Free Pascal, VB, .NET, Go, Rust, Intel...)\n"
                    L"  * Calling convention (cdecl/stdcall/fastcall/thiscall/x64)\n"
                    L"    - dekorlu isim + ret/retN govde bayt analizi\n"
                    L"  * Disassembly yapisini etkileyen ayarlar:\n"
                    L"    FPO, /GS, EH modeli, DEP, ASLR, CFG, hotpatch,\n"
                    L"    homeparams, RTC, CRT baglama, hizalama, RTTI...\n"
                    L"  * Packer/entropy, hash'ler, kaynaklar, overlay\n\n"
                    L"Tam C++17, bamsiz, tek motor (GUI + CLI ayni cekirdek).",
                    APP_TITLE, MB_ICONINFORMATION);
            break;
        }
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORSTATIC: {
            HDC dc = (HDC)wp;
            SetBkColor(dc, RGB(255, 255, 255));
            SetTextColor(dc, RGB(20, 20, 30));
            return (LRESULT)GetStockObject(WHITE_BRUSH);
        }
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// zig/clang (-municode'suz) WinMain ister; MSVC/mingw -municode wWinMain ister.
#ifdef UNICODE
int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR, int nCmdShow) {
#else
int WINAPI WinMain(HINSTANCE hInst, HINSTANCE, LPSTR, int nCmdShow) {
#endif
    INITCOMMONCONTROLSEX icc = {sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES | ICC_BAR_CLASSES};
    InitCommonControlsEx(&icc);

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    wc.lpszClassName = L"PeDetectMVPWnd";
    RegisterClassW(&wc);

    g_hMain = CreateWindowExW(0, wc.lpszClassName, APP_TITLE,
                              WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                              880, 620, nullptr, nullptr, hInst, nullptr);
    ShowWindow(g_hMain, nCmdShow);
    UpdateWindow(g_hMain);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
