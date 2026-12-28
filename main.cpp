#define UNICODE
#define _UNICODE
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <string>
#include <vector>
#include <unordered_set>
#include <fstream>
#include <filesystem>
#include <thread>
#include <atomic>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "gdi32.lib")

namespace fs = std::filesystem;

enum {
    ID_BTN_FOLDER = 101, ID_BTN_FILE, ID_BTN_STOP, ID_BTN_QUAR,
    ID_PROGRESS, ID_LIST, ID_STATUS, ID_CURFILE,
    WM_UPD = WM_USER + 1, WM_DONE, WM_ALERT
};

HWND hWndMain, hProg, hList, hStat, hCur, hBtnFld, hBtnFil, hBtnStp, hBtnQrn;
HFONT hFntTitle, hFntBold, hFntNorm;
HBRUSH hBrHead, hBrBg;
std::unordered_set<std::string> g_db;
std::vector<fs::path> g_threats;
std::atomic<bool> g_busy(false), g_stop(false);

std::string sha256_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return "";
    HCRYPTPROV prov = 0; HCRYPTHASH hash = 0;
    if (!CryptAcquireContext(&prov, 0, 0, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return "";
    if (!CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) { CryptReleaseContext(prov, 0); return ""; }
    char buf[16384];
    while (f.read(buf, sizeof(buf)) || f.gcount() > 0)
        CryptHashData(hash, (BYTE*)buf, (DWORD)f.gcount(), 0);
    BYTE raw[32]; DWORD len = 32; std::string out;
    if (CryptGetHashParam(hash, HP_HASHVAL, raw, &len, 0)) {
        const char hex[] = "0123456789abcdef";
        for (DWORD i = 0; i < len; ++i) { out += hex[raw[i] >> 4]; out += hex[raw[i] & 15]; }
    }
    CryptDestroyHash(hash); CryptReleaseContext(prov, 0);
    return out;
}

void log_msg(const std::wstring& s) {
    int i = (int)SendMessageW(hList, LB_ADDSTRING, 0, (LPARAM)s.c_str());
    SendMessageW(hList, LB_SETTOPINDEX, i, 0);
}

void worker(fs::path target, bool dir) {
    g_threats.clear();
    size_t cnt = 0;
    auto check = [&](const fs::path& p) {
        if (g_stop) return;
        cnt++;
        PostMessageW(hWndMain, WM_UPD, cnt, (LPARAM)new std::wstring(L"Проверка: " + p.filename().wstring()));
        std::string h = sha256_file(p);
        if (!h.empty() && g_db.count(h)) {
            g_threats.push_back(p);
            PostMessageW(hWndMain, WM_ALERT, 0, (LPARAM)new std::wstring(L"[УГРОЗА] " + p.wstring()));
        }
    };
    if (dir) {
        for (const auto& e : fs::recursive_directory_iterator(target, fs::directory_options::skip_permission_denied)) {
            if (g_stop) break;
            if (e.is_regular_file()) check(e.path());
        }
    } else check(target);
    PostMessageW(hWndMain, WM_DONE, cnt, g_threats.size());
}

void run_scan(const fs::path& p, bool dir) {
    if (p.empty() || !fs::exists(p)) return;
    g_busy = true; g_stop = false;
    EnableWindow(hBtnFld, FALSE); EnableWindow(hBtnFil, FALSE);
    EnableWindow(hBtnQrn, FALSE); EnableWindow(hBtnStp, TRUE);
    SendMessageW(hList, LB_RESETCONTENT, 0, 0);
    log_msg(L"Сканирование: " + p.wstring());
    SetWindowTextW(hStat, L"Статус: Идет проверка...");
    SendMessageW(hProg, PBM_SETMARQUEE, TRUE, 30);
    std::thread(worker, p, dir).detach();
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT m, WPARAM wp, LPARAM lp) {
    if (m == WM_CREATE) {
        hBrHead = CreateSolidBrush(RGB(46, 125, 50));
        hBrBg = CreateSolidBrush(RGB(245, 247, 246));
        hFntTitle = CreateFontW(22, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        hFntBold = CreateFontW(16, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        hFntNorm = CreateFontW(15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");

        std::wstring st = L"Защита активна  |  База сигнатур: " + std::to_wstring(g_db.size()) + L" записей";
        hStat = CreateWindowW(L"STATIC", st.c_str(), WS_VISIBLE | WS_CHILD, 20, 75, 640, 22, hwnd, (HMENU)ID_STATUS, 0, 0);
        hBtnFld = CreateWindowW(L"BUTTON", L"Выбрать папку...", WS_VISIBLE | WS_CHILD, 20, 110, 165, 36, hwnd, (HMENU)ID_BTN_FOLDER, 0, 0);
        hBtnFil = CreateWindowW(L"BUTTON", L"Проверить файл...", WS_VISIBLE | WS_CHILD, 195, 110, 165, 36, hwnd, (HMENU)ID_BTN_FILE, 0, 0);
        hBtnStp = CreateWindowW(L"BUTTON", L"Остановить", WS_VISIBLE | WS_CHILD | WS_DISABLED, 370, 110, 120, 36, hwnd, (HMENU)ID_BTN_STOP, 0, 0);
        hBtnQrn = CreateWindowW(L"BUTTON", L"В карантин", WS_VISIBLE | WS_CHILD | WS_DISABLED, 500, 110, 160, 36, hwnd, (HMENU)ID_BTN_QUAR, 0, 0);
        hCur = CreateWindowW(L"STATIC", L"Ожидание выбора объекта", WS_VISIBLE | WS_CHILD | SS_PATHELLIPSIS, 20, 160, 640, 20, hwnd, (HMENU)ID_CURFILE, 0, 0);
        hProg = CreateWindowW(PROGRESS_CLASSW, 0, WS_VISIBLE | WS_CHILD | PBS_MARQUEE, 20, 185, 640, 18, hwnd, (HMENU)ID_PROGRESS, 0, 0);
        hList = CreateWindowW(L"LISTBOX", 0, WS_VISIBLE | WS_CHILD | WS_BORDER | WS_VSCROLL, 20, 215, 640, 210, hwnd, (HMENU)ID_LIST, 0, 0);

        SendMessageW(hStat, WM_SETFONT, (WPARAM)hFntBold, 1);
        SendMessageW(hBtnFld, WM_SETFONT, (WPARAM)hFntBold, 1);
        SendMessageW(hBtnFil, WM_SETFONT, (WPARAM)hFntNorm, 1);
        SendMessageW(hBtnStp, WM_SETFONT, (WPARAM)hFntNorm, 1);
        SendMessageW(hBtnQrn, WM_SETFONT, (WPARAM)hFntBold, 1);
        SendMessageW(hCur, WM_SETFONT, (WPARAM)hFntNorm, 1);
        SendMessageW(hList, WM_SETFONT, (WPARAM)hFntNorm, 1);
        log_msg(L"Mamkin Defender v4.0 готов. Нажмите «Выбрать папку...» для проверки.");
    } else if (m == WM_PAINT) {
        PAINTSTRUCT ps; HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc = { 0, 0, 700, 60 }; FillRect(hdc, &rc, hBrHead);
        SetBkMode(hdc, TRANSPARENT); SetTextColor(hdc, RGB(255, 255, 255));
        SelectObject(hdc, hFntTitle);
        TextOutW(hdc, 20, 17, L"MAMKIN DEFENDER  |  Антивирусный сканер v4.0", 44);
        EndPaint(hwnd, &ps);
    } else if (m == WM_CTLCOLORSTATIC) {
        SetBkColor((HDC)wp, RGB(245, 247, 246));
        return (INT_PTR)hBrBg;
    } else if (m == WM_COMMAND) {
        int id = LOWORD(wp);
        if (id == ID_BTN_FOLDER && !g_busy) {
            BROWSEINFOW bi = { hwnd, 0, 0, L"Выберите папку или диск:", BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_NONEWFOLDERBUTTON };
            if (LPITEMIDLIST pidl = SHBrowseForFolderW(&bi)) {
                wchar_t path[MAX_PATH];
                if (SHGetPathFromIDListW(pidl, path)) run_scan(path, true);
                CoTaskMemFree(pidl);
            }
        } else if (id == ID_BTN_FILE && !g_busy) {
            wchar_t fn[MAX_PATH] = { 0 };
            OPENFILENAMEW ofn = { sizeof(ofn), hwnd, 0, L"Все файлы (*.*)\0*.*\0", 0, 0, 0, fn, MAX_PATH, 0, 0, 0, 0, OFN_FILEMUSTEXIST };
            if (GetOpenFileNameW(&ofn)) run_scan(fn, false);
        } else if (id == ID_BTN_STOP && g_busy) {
            g_stop = true;
        } else if (id == ID_BTN_QUAR && !g_threats.empty()) {
            std::error_code ec; fs::create_directories("Quarantine", ec);
            size_t mv = 0;
            for (const auto& t : g_threats) {
                fs::rename(t, fs::path("Quarantine") / (t.filename().wstring() + L".quar"), ec);
                if (!ec) { mv++; log_msg(L"[КАРАНТИН] " + t.filename().wstring()); }
            }
            g_threats.clear(); EnableWindow(hBtnQrn, FALSE);
            MessageBoxW(hwnd, (L"Перемещено в карантин: " + std::to_wstring(mv)).c_str(), L"Mamkin Defender", MB_OK | MB_ICONINFORMATION);
        }
    } else if (m == WM_UPD) {
        auto* s = (std::wstring*)lp; SetWindowTextW(hCur, s->c_str()); delete s;
    } else if (m == WM_ALERT) {
        auto* s = (std::wstring*)lp; log_msg(*s); delete s;
    } else if (m == WM_DONE) {
        g_busy = false;
        SendMessageW(hProg, PBM_SETMARQUEE, FALSE, 0); SendMessageW(hProg, PBM_SETPOS, 0, 0);
        EnableWindow(hBtnFld, TRUE); EnableWindow(hBtnFil, TRUE); EnableWindow(hBtnStp, FALSE);
        if (!g_threats.empty()) EnableWindow(hBtnQrn, TRUE);
        std::wstring sum = L"Готово. Проверено: " + std::to_wstring(wp) + L" | Угроз: " + std::to_wstring(lp);
        SetWindowTextW(hStat, sum.c_str()); SetWindowTextW(hCur, L"Сканирование завершено.");
        log_msg(sum);
        if (lp > 0) MessageBoxW(hwnd, L"Обнаружены угрозы! Нажмите «В карантин».", L"Mamkin Defender", MB_OK | MB_ICONWARNING);
    } else if (m == WM_DESTROY) {
        PostQuitMessage(0);
    } else return DefWindowProcW(hwnd, m, wp, lp);
    return 0;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int show) {
    CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    INITCOMMONCONTROLSEX ic = { sizeof(ic), ICC_PROGRESS_CLASS }; InitCommonControlsEx(&ic);
    g_db.insert("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");
    std::ifstream dbFile("bases.db"); std::string line;
    while (std::getline(dbFile, line)) if (line.size() == 64) g_db.insert(line);

    WNDCLASSW wc = { 0, WndProc, 0, 0, hInst, LoadIcon(0, IDI_SHIELD), LoadCursor(0, IDC_ARROW), CreateSolidBrush(RGB(245, 247, 246)), 0, L"MDGUI" };
    RegisterClassW(&wc);
    hWndMain = CreateWindowW(L"MDGUI", L"Mamkin Defender v4.0", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, CW_USEDEFAULT, CW_USEDEFAULT, 695, 480, 0, 0, hInst, 0);
    ShowWindow(hWndMain, show);
    MSG msg;
    while (GetMessageW(&msg, 0, 0, 0)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    CoUninitialize();
    return 0;
}
