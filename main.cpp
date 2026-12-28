#define UNICODE
#define _UNICODE
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <string>
#include <vector>
#include <unordered_set>
#include <fstream>
#include <filesystem>
#include <thread>
#include <atomic>
#include <cmath>
#include <cstdlib>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "wintrust.lib")

namespace fs = std::filesystem;

enum {
    ID_BTN_FAST = 101, ID_BTN_DEEP, ID_BTN_FOLDER, ID_BTN_FILE, ID_BTN_STOP, ID_BTN_QUAR, ID_BTN_FULL,
    ID_PROGRESS, ID_LIST, ID_STATUS, ID_CURFILE,
    WM_UPD = WM_USER + 1, WM_DONE, WM_ALERT
};

enum ScanMode { MODE_FAST, MODE_DEEP, MODE_CUSTOM_DIR, MODE_CUSTOM_FILE };
struct Rule { std::string pat; int score; std::wstring tag; };
struct Verdict { bool bad = false; int score = 0; std::wstring name; };

HWND hWndMain, hProg, hList, hStat, hCur, hBtnFast, hBtnDeep, hBtnFld, hBtnFil, hBtnStp, hBtnQrn, hBtnFull;
HFONT hFntTitle, hFntSub, hFntBold, hFntNorm;
HBRUSH hBrHead, hBrBg, hBrList;
std::unordered_set<std::string> g_db;
std::vector<fs::path> g_threats;
std::atomic<bool> g_busy(false), g_stop(false);
fs::path g_selfExe, g_quarDir;
bool g_isFullscreen = false;
WINDOWPLACEMENT g_wpPrev = { sizeof(g_wpPrev) };

const std::vector<Rule> g_rules = {
    {"CreateRemoteThread", 60, L"ProcessInjection"}, {"WriteProcessMemory", 50, L"MemoryPatch"},
    {"VirtualAllocEx", 45, L"RemoteAlloc"}, {"NtUnmapViewOfSection", 70, L"ProcessHollowing"},
    {"SetWindowsHookEx", 55, L"Keylogger"}, {"GetAsyncKeyState", 35, L"KeySpy"},
    {"URLDownloadToFile", 50, L"Downloader"}, {"WinHttpOpen", 25, L"NetAgent"},
    {"ShellExecute", 25, L"ExecLauncher"}, {"CreateProcess", 20, L"ProcSpawn"},
    {"RegSetValueEx", 30, L"RegistryMod"}, {"CurrentVersion\\Run", 55, L"Persistence"},
    {"IsDebuggerPresent", 30, L"AntiDebug"}, {"vssadmin", 65, L"ShadowDelete"},
    {"powershell", 35, L"ScriptHost"}, {"PyInstaller", 45, L"PackedPython"},
    {"MEI\014\013\012\013\012", 55, L"PyInstallerOverlay"}, {"UPX0", 45, L"UPXPacked"},
    {"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR", 100, L"EICAR-Test-File"}
};

void show_splash_screen(HINSTANCE hInst) {
    WNDCLASSW swc = { 0 };
    swc.lpfnWndProc = DefWindowProcW;
    swc.hInstance = hInst;
    swc.hbrBackground = CreateSolidBrush(RGB(18, 22, 26));
    swc.lpszClassName = L"MDSplash";
    RegisterClassW(&swc);

    int sw = 480, sh = 240;
    int sx = (GetSystemMetrics(SM_CXSCREEN) - sw) / 2;
    int sy = (GetSystemMetrics(SM_CYSCREEN) - sh) / 2;

    HWND hSplash = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"MDSplash", L"", WS_POPUP | WS_BORDER,
        sx, sy, sw, sh, NULL, NULL, hInst, NULL);
    HWND hBar = CreateWindowW(PROGRESS_CLASSW, NULL, WS_VISIBLE | WS_CHILD, 35, 175, sw - 70, 14, hSplash, NULL, hInst, NULL);
    SendMessageW(hBar, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

    HFONT fBig = CreateFontW(26, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    HFONT fSm = CreateFontW(15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    HBRUSH brTop = CreateSolidBrush(RGB(13, 115, 102));

    ShowWindow(hSplash, SW_SHOW);
    UpdateWindow(hSplash);

    const wchar_t* stages[] = {
        L"Инициализация ядра ThreatSense v8.0...",
        L"Загрузка сигнатурной базы SHA-256...",
        L"Подключение модуля проверки цифровых подписей...",
        L"Подготовка эвристического анализатора PE..."
    };

    for (int step = 0; step <= 100; step += 5) {
        SendMessageW(hBar, PBM_SETPOS, step, 0);
        HDC hdc = GetDC(hSplash);
        RECT rcTop = { 0, 0, sw, 68 }; FillRect(hdc, &rcTop, brTop);
        RECT rcMid = { 1, 70, sw - 1, 165 };
        HBRUSH brBg = CreateSolidBrush(RGB(18, 22, 26)); FillRect(hdc, &rcMid, brBg); DeleteObject(brBg);

        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(255, 255, 255)); SelectObject(hdc, fBig);
        TextOutW(hdc, 35, 20, L"MAMKIN DEFENDER v8.0", 20);

        SetTextColor(hdc, RGB(140, 230, 205)); SelectObject(hdc, fSm);
        const wchar_t* msg = stages[step / 26];
        TextOutW(hdc, 35, 115, msg, (int)wcslen(msg));
        ReleaseDC(hSplash, hdc);
        Sleep(45);
    }

    DeleteObject(fBig); DeleteObject(fSm); DeleteObject(brTop);
    DestroyWindow(hSplash);
}

void toggle_fullscreen(HWND hwnd) {
    DWORD style = GetWindowLongW(hwnd, GWL_STYLE);
    if (!g_isFullscreen) {
        MONITORINFO mi = { sizeof(mi) };
        if (GetWindowPlacement(hwnd, &g_wpPrev) && GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY), &mi)) {
            SetWindowLongW(hwnd, GWL_STYLE, style & ~WS_OVERLAPPEDWINDOW);
            SetWindowPos(hwnd, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top,
                mi.rcMonitor.right - mi.rcMonitor.left, mi.rcMonitor.bottom - mi.rcMonitor.top,
                SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
            g_isFullscreen = true;
            SetWindowTextW(hBtnFull, L"Окно [F11]");
        }
    } else {
        SetWindowLongW(hwnd, GWL_STYLE, style | WS_OVERLAPPEDWINDOW);
        SetWindowPlacement(hwnd, &g_wpPrev);
        SetWindowPos(hwnd, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
        g_isFullscreen = false;
        SetWindowTextW(hBtnFull, L"Экран [F11]");
    }
}

void layout_controls(int w, int h) {
    if (w < 500 || h < 320) return;
    int pad = 20, innerW = w - pad * 2;
    MoveWindow(hStat, pad, 76, innerW, 22, TRUE);

    int y1 = 108, y2 = 152, bh = 36, gap = 8;
    int topW = (innerW - gap * 2) / 3;
    MoveWindow(hBtnFast, pad, y1, topW, bh, TRUE);
    MoveWindow(hBtnDeep, pad + topW + gap, y1, topW, bh, TRUE);
    MoveWindow(hBtnFld,  pad + (topW + gap) * 2, y1, innerW - (topW + gap) * 2, bh, TRUE);

    int botW = (innerW - gap * 3) / 4;
    MoveWindow(hBtnFil,  pad, y2, botW, bh, TRUE);
    MoveWindow(hBtnStp,  pad + botW + gap, y2, botW, bh, TRUE);
    MoveWindow(hBtnQrn,  pad + (botW + gap) * 2, y2, botW, bh, TRUE);
    MoveWindow(hBtnFull, pad + (botW + gap) * 3, y2, innerW - (botW + gap) * 3, bh, TRUE);

    MoveWindow(hCur, pad, 202, innerW, 20, TRUE);
    MoveWindow(hProg, pad, 228, innerW, 14, TRUE);
    MoveWindow(hList, pad, 254, innerW, h - 254 - pad, TRUE);
}

bool is_digitally_signed(const fs::path& p) {
    WINTRUST_FILE_INFO fd = { sizeof(fd), p.c_str(), 0, 0 };
    GUID pol = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd = { 0 };
    wd.cbStruct = sizeof(wd); wd.dwUIChoice = WTD_UI_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE; wd.dwStateAction = WTD_STATEACTION_VERIFY; wd.pFile = &fd;
    LONG st = WinVerifyTrust(NULL, &pol, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE; WinVerifyTrust(NULL, &pol, &wd);
    return st == ERROR_SUCCESS;
}

fs::path modern_pick_dialog(HWND owner, bool pickFolder) {
    fs::path result;
    IFileOpenDialog* pDlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, NULL, CLSCTX_ALL, IID_IFileOpenDialog, reinterpret_cast<void**>(&pDlg)))) {
        DWORD opts = 0; pDlg->GetOptions(&opts);
        pDlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | (pickFolder ? FOS_PICKFOLDERS : FOS_FILEMUSTEXIST));
        pDlg->SetTitle(pickFolder ? L"Выберите папку или диск" : L"Выберите файл для проверки");
        if (SUCCEEDED(pDlg->Show(owner))) {
            IShellItem* pItem = nullptr;
            if (SUCCEEDED(pDlg->GetResult(&pItem))) {
                PWSTR pszPath = nullptr;
                if (SUCCEEDED(pItem->GetDisplayName(SIGDN_FILESYSPATH, &pszPath))) { result = pszPath; CoTaskMemFree(pszPath); }
                pItem->Release();
            }
        }
        pDlg->Release();
    }
    return result;
}

std::string sha256_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return "";
    HCRYPTPROV prov = 0; HCRYPTHASH hash = 0;
    if (!CryptAcquireContext(&prov, 0, 0, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return "";
    if (!CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) { CryptReleaseContext(prov, 0); return ""; }
    char buf[32768];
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

Verdict analyze_deep(const fs::path& p, bool fastMode) {
    Verdict res;
    std::ifstream f(p, std::ios::binary);
    if (!f) return res;
    f.seekg(0, std::ios::end);
    uint64_t fileSize = (uint64_t)f.tellg();
    f.seekg(0, std::ios::beg);
    if (fileSize == 0) return res;
    if (fastMode && fileSize > 50ULL * 1024 * 1024) return res;

    bool isPE = false, hasOverlay = false;
    if (fileSize > 512) {
        std::vector<char> hdr(4096, 0);
        f.read(hdr.data(), std::min<uint64_t>(fileSize, 4096));
        f.clear(); f.seekg(0, std::ios::beg);
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hdr.data());
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 && (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS32) < hdr.size()) {
            if (*reinterpret_cast<uint32_t*>(hdr.data() + dos->e_lfanew) == IMAGE_NT_SIGNATURE) {
                isPE = true;
                auto* fh = reinterpret_cast<IMAGE_FILE_HEADER*>(hdr.data() + dos->e_lfanew + 4);
                size_t secOff = dos->e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + fh->SizeOfOptionalHeader;
                uint64_t maxEnd = 0;
                for (WORD i = 0; i < fh->NumberOfSections; ++i) {
