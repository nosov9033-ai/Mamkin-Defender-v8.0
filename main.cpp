#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <string>
#include <vector>
#include <array>
#include <unordered_set>
#include <fstream>
#include <filesystem>
#include <thread>
#include <atomic>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <algorithm>

namespace fs = std::filesystem;
struct Rule { std::string pat; int score; std::wstring tag; };
struct Verdict { bool bad = false; int score = 0; std::wstring name; };
struct AppEntry { std::wstring name, publisher, uninstallCmd, installLoc, regKeyPath; HKEY rootKey; REGSAM viewFlag; };
struct GameObj { int x, y, vx, vy, r; bool isVirus; std::wstring label; };

using ByteVec = std::vector<char>;
using BoolVec = std::vector<bool>;
using HwndVec = std::vector<HWND>;
using StrVec  = std::vector<std::wstring>;
using PathVec = std::vector<fs::path>;
using RuleVec = std::vector<Rule>;
using AppVec  = std::vector<AppEntry>;
using GameVec = std::vector<GameObj>;

enum {
    ID_BTN_FAST = 101, ID_BTN_DEEP, ID_BTN_FOLDER, ID_BTN_FILE,
    ID_BTN_STOP, ID_BTN_QUAR, ID_BTN_UNINST, ID_BTN_GAME, ID_BTN_FULL,
    ID_PROGRESS, ID_LIST, ID_STATUS, ID_CURFILE,
    ID_UN_LIST = 201, ID_UN_TRACK, ID_UN_RUN, ID_UN_FORCE, ID_UN_REFRESH, ID_UN_WIP,
    WM_UPD = WM_USER + 1, WM_DONE, WM_ALERT, WM_TRACK_LOG
};

enum ScanMode { MODE_FAST, MODE_DEEP, MODE_CUSTOM_DIR, MODE_CUSTOM_FILE };

HWND hWndMain, hProg, hList, hStat, hCur;
HWND hBtnFast, hBtnDeep, hBtnFld, hBtnFil, hBtnStp, hBtnQrn, hBtnUninst, hBtnGame, hBtnFull;
HFONT hFntTitle, hFntSub, hFntBold, hFntNorm;
HBRUSH hBrHead, hBrBg, hBrList;
std::unordered_set<std::string> g_db;
PathVec g_threats;
AppVec g_apps;
GameVec g_objs;
int g_score = 0, g_lives = 3;
std::atomic<bool> g_busy(false), g_stop(false), g_tracking(false);
fs::path g_selfExe, g_quarDir;
bool g_isFullscreen = false;
WINDOWPLACEMENT g_wpPrev = { sizeof(g_wpPrev) };

const char SLASH_A = 92;
const wchar_t SLASH_W = 92;

// Строгие сигнатурно-поведенческие правила (без срабатывания на легальные API игр и программ)
const RuleVec g_rules = {
    {"NtUnmapViewOfSection", 85, L"ProcessHollowing"},
    {"CreateRemoteThread", 70, L"ProcessInjection"},
    {"WriteProcessMemory", 60, L"MemoryPatch"},
    {"VirtualAllocEx", 50, L"RemoteAlloc"},
    {"SetWindowsHookEx", 55, L"Keylogger"},
    {"URLDownloadToFile", 55, L"TrojanDownloader"},
    {"vssadmin delete shadows", 110, L"Ransomware.ShadowDelete"},
    {"bcdedit /set {default} recoveryenabled no", 110, L"Ransomware.BootTamper"},
    {"CurrentVersion" + std::string(1, SLASH_A) + "Run", 35, L"AutorunPersistence"},
    {"powershell -enc", 85, L"EncodedPayload"},
    {"FromBase64String", 55, L"ObfuscatedScript"},
    {"GetAsyncKeyState", 20, L"KeySpy"},
    {"WinHttpOpen", 10, L"NetAgent"},
    {"ShellExecute", 10, L"ExecLauncher"},
    {std::string("X5O!P%@AP[4") + SLASH_A + "PZX54(P^)7CC)7}$EICAR", 150, L"EICAR-Test-File"}
};

fs::path modern_pick_dialog(HWND owner, bool pickFolder) {
    fs::path result;
    IFileOpenDialog* pDlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, NULL, CLSCTX_ALL, IID_IFileOpenDialog, reinterpret_cast<void**>(&pDlg)))) {
        DWORD opts = 0; pDlg->GetOptions(&opts);
        pDlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | (pickFolder ? FOS_PICKFOLDERS : FOS_FILEMUSTEXIST));
        pDlg->SetTitle(pickFolder ? L"Выберите папку или диск" : L"Выберите файл");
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

void show_splash_screen(HINSTANCE hInst) {
    WNDCLASSW swc = { 0 };
    swc.lpfnWndProc = DefWindowProcW; swc.hInstance = hInst;
    swc.hbrBackground = CreateSolidBrush(RGB(18, 22, 26)); swc.lpszClassName = L"MDSplash10";
    RegisterClassW(&swc);
    int sw = 480, sh = 240;
    int sx = (GetSystemMetrics(SM_CXSCREEN) - sw) / 2, sy = (GetSystemMetrics(SM_CYSCREEN) - sh) / 2;
    HWND hSplash = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"MDSplash10", L"", WS_POPUP | WS_BORDER, sx, sy, sw, sh, NULL, NULL, hInst, NULL);
    HWND hBar = CreateWindowW(PROGRESS_CLASSW, NULL, WS_VISIBLE | WS_CHILD, 35, 175, sw - 70, 14, hSplash, NULL, hInst, NULL);
    SendMessageW(hBar, PBM_SETRANGE, 0, MAKELPARAM(0, 100));
    HFONT fBig = CreateFontW(26, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    HFONT fSm = CreateFontW(15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    HBRUSH brTop = CreateSolidBrush(RGB(13, 115, 102));
    ShowWindow(hSplash, SW_SHOW); UpdateWindow(hSplash);
    StrVec stages = { L"Инициализация ThreatSense Pro v10.0...", L"Загрузка базы и умных белых списков...", L"Подключение Uninstall Tracker...", L"Готовность к работе..." };
    for (int step = 0; step <= 100; step += 5) {
        SendMessageW(hBar, PBM_SETPOS, step, 0);
        HDC hdc = GetDC(hSplash);
        RECT rcTop = { 0, 0, sw, 68 }; FillRect(hdc, &rcTop, brTop);
        RECT rcMid = { 1, 70, sw - 1, 165 }; HBRUSH brBg = CreateSolidBrush(RGB(18, 22, 26)); FillRect(hdc, &rcMid, brBg); DeleteObject(brBg);
        SetBkMode(hdc, TRANSPARENT); SetTextColor(hdc, RGB(255, 255, 255)); SelectObject(hdc, fBig);
        TextOutW(hdc, 35, 20, L"MAMKIN DEFENDER v10.0", 21);
        SetTextColor(hdc, RGB(140, 230, 205)); SelectObject(hdc, fSm);
        const std::wstring& msg = stages[step / 26];
        TextOutW(hdc, 35, 115, msg.c_str(), (int)msg.size());
        ReleaseDC(hSplash, hdc); Sleep(25);
    }
    DeleteObject(fBig); DeleteObject(fSm); DeleteObject(brTop); DestroyWindow(hSplash);
}

void load_installed_apps(HWND hListBox) {
    g_apps.clear(); SendMessageW(hListBox, LB_RESETCONTENT, 0, 0);
    std::wstring subKey = std::wstring(L"SOFTWARE") + SLASH_W + L"Microsoft" + SLASH_W + L"Windows" + SLASH_W + L"CurrentVersion" + SLASH_W + L"Uninstall";
    struct RootInfo { HKEY root; REGSAM view; };
    std::vector<RootInfo> roots = { { HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY }, { HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY }, { HKEY_CURRENT_USER, 0 } };
    for (const auto& r : roots) {
        HKEY hUninst = NULL;
        if (RegOpenKeyExW(r.root, subKey.c_str(), 0, KEY_READ | r.view, &hUninst) != ERROR_SUCCESS) continue;
        DWORD index = 0; wchar_t keyName[256]; DWORD keyLen = 256;
        while (RegEnumKeyExW(hUninst, index++, keyName, &keyLen, NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
            keyLen = 256; HKEY hApp = NULL;
            if (RegOpenKeyExW(hUninst, keyName, 0, KEY_READ | r.view, &hApp) == ERROR_SUCCESS) {
                wchar_t dispName[512] = { 0 }, pub[256] = { 0 }, unCmd[1024] = { 0 }, instLoc[512] = { 0 };
                DWORD szName = sizeof(dispName), szPub = sizeof(pub), szCmd = sizeof(unCmd), szLoc = sizeof(instLoc), sysComp = 0, szSys = sizeof(sysComp);
                RegQueryValueExW(hApp, L"SystemComponent", NULL, NULL, (LPBYTE)&sysComp, &szSys);
                if (sysComp != 1 && RegQueryValueExW(hApp, L"DisplayName", NULL, NULL, (LPBYTE)dispName, &szName) == ERROR_SUCCESS && wcslen(dispName) > 0) {
                    RegQueryValueExW(hApp, L"Publisher", NULL, NULL, (LPBYTE)pub, &szPub);
                    RegQueryValueExW(hApp, L"UninstallString", NULL, NULL, (LPBYTE)unCmd, &szCmd);
                    RegQueryValueExW(hApp, L"InstallLocation", NULL, NULL, (LPBYTE)instLoc, &szLoc);
                    AppEntry app = { dispName, wcslen(pub) > 0 ? pub : L"Неизвестный издатель", unCmd, instLoc, subKey + SLASH_W + keyName, r.root, r.view };
                    g_apps.push_back(app);
                }
                RegCloseKey(hApp);
            }
        }
        RegCloseKey(hUninst);
    }
    std::sort(g_apps.begin(), g_apps.end(), [](const AppEntry& a, const AppEntry& b) { return a.name < b.name; });
    for (const auto& a : g_apps) {
        std::wstring line = a.name + L"   [" + a.publisher + L"]";
        SendMessageW(hListBox, LB_ADDSTRING, 0, (LPARAM)line.c_str());
    }
}

void install_tracker_thread(HWND hUnWnd, fs::path installerPath) {
    g_tracking = true;
    PostMessageW(hUnWnd, WM_TRACK_LOG, 0, (LPARAM)new std::wstring(L"[Install Tracker] Запуск установщика: " + installerPath.filename().wstring()));
    PathVec watchDirs; wchar_t buf[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES, NULL, 0, buf))) watchDirs.push_back(buf);
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILESX86, NULL, 0, buf))) watchDirs.push_back(buf);
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, buf))) watchDirs.push_back(buf);
    if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, buf))) watchDirs.push_back(buf);

    std::unordered_set<std::wstring> knownItems; std::error_code ec;
    for (const auto& d : watchDirs) {
        if (!fs::exists(d, ec)) continue;
        for (const auto& e : fs::directory_iterator(d, fs::directory_options::skip_permission_denied, ec)) knownItems.insert(e.path().wstring());
    }

    SHELLEXECUTEINFOW sei = { sizeof(sei) };
    sei.fMask = SEE_MASK_NOCLOSEPROCESS; sei.lpVerb = L"open"; sei.lpFile = installerPath.c_str(); sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) {
        PostMessageW(hUnWnd, WM_TRACK_LOG, 0, (LPARAM)new std::wstring(L"[Ошибка] Не удалось запустить установщик."));
        g_tracking = false; return;
    }

    PostMessageW(hUnWnd, WM_TRACK_LOG, 0, (LPARAM)new std::wstring(L"[Мониторинг] Отслеживаю создание папок и файлов установки..."));
while (g_tracking && sei.hProcess != NULL) {
DWORD waitRes = WaitForSingleObject(sei.hProcess, 800);
for (const auto& d : watchDirs) {
if (!fs::exists(d, ec)) continue;
for (const auto& e : fs::directory_iterator(d, fs::directory_options::skip_permission_denied, ec)) {
std::wstring pStr = e.path().wstring();
if (knownItems.find(pStr) == knownItems.end()) {
knownItems.insert(pStr);
PostMessageW(hUnWnd, WM_TRACK_LOG, 0, (LPARAM)new std::wstring(L"[УСТАНОВЛЕНО ->] " + pStr));
}
}
}
if (waitRes == WAIT_OBJECT_0) break;
}
if (sei.hProcess) CloseHandle(sei.hProcess);
PostMessageW(hUnWnd, WM_TRACK_LOG, 0, (LPARAM)new std::wstring(L"[Install Tracker] Установка завершена."));
g_tracking = false;
}
LRESULT CALLBACK UninstWndProc(HWND hwnd, UINT m, WPARAM wp, LPARAM lp) {
static HWND hUnList, hBtnTrack, hBtnRun, hBtnForce, hBtnRef, hWipLabel;
if (m == WM_CREATE) {
hUnList   = CreateWindowW(L"LISTBOX", NULL, WS_VISIBLE | WS_CHILD | WS_BORDER | WS_VSCROLL | WS_HSCROLL | LBS_NOTIFY, 15, 42, 690, 295, hwnd, (HMENU)ID_UN_LIST, NULL, NULL);
hBtnTrack = CreateWindowW(L"BUTTON", L"Установить и отследить...", WS_VISIBLE | WS_CHILD, 15, 348, 210, 34, hwnd, (HMENU)ID_UN_TRACK, NULL, NULL);
hBtnRun   = CreateWindowW(L"BUTTON", L"Удалить", WS_VISIBLE | WS_CHILD, 233, 348, 125, 34, hwnd, (HMENU)ID_UN_RUN, NULL, NULL);
hBtnForce = CreateWindowW(L"BUTTON", L"Принудительно", WS_VISIBLE | WS_CHILD, 366, 348, 165, 34, hwnd, (HMENU)ID_UN_FORCE, NULL, NULL);
hBtnRef   = CreateWindowW(L"BUTTON", L"Список программ", WS_VISIBLE | WS_CHILD, 539, 348, 166, 34, hwnd, (HMENU)ID_UN_REFRESH, NULL, NULL);
hWipLabel = CreateWindowW(L"STATIC", L"В ДОРАБОТКЕ: Расширенный перехват реестра и драйверов в разработке (активен трекер папок).", WS_VISIBLE | WS_CHILD, 15, 392, 690, 22, hwnd, (HMENU)ID_UN_WIP, NULL, NULL);
HwndVec arr = { hUnList, hBtnTrack, hBtnRun, hBtnForce, hBtnRef, hWipLabel };
for (HWND c : arr) SendMessageW(c, WM_SETFONT, (WPARAM)hFntBold, 1);
load_installed_apps(hUnList);
} else if (m == WM_CTLCOLORSTATIC) { SetBkColor((HDC)wp, RGB(24, 28, 32)); SetTextColor((HDC)wp, RGB(255, 195, 75)); return (INT_PTR)hBrBg; }
else if (m == WM_CTLCOLORLISTBOX) { SetBkColor((HDC)wp, RGB(32, 37, 43)); SetTextColor((HDC)wp, RGB(110, 235, 195)); return (INT_PTR)hBrList; }
else if (m == WM_PAINT) {
PAINTSTRUCT ps; HDC hdc = BeginPaint(hwnd, &ps);
SetBkMode(hdc, TRANSPARENT); SetTextColor(hdc, RGB(110, 235, 195)); SelectObject(hdc, hFntBold);
std::wstring hdr = L"Uninstall Tool & Install Tracker — Программы и мониторинг установки:";
TextOutW(hdc, 15, 14, hdr.c_str(), (int)hdr.size()); EndPaint(hwnd, &ps);
} else if (m == WM_TRACK_LOG) {
auto* s = (std::wstring*)lp;
int idx = (int)SendMessageW(hUnList, LB_ADDSTRING, 0, (LPARAM)s->c_str());
SendMessageW(hUnList, LB_SETTOPINDEX, idx, 0); delete s;
} else if (m == WM_COMMAND) {
int id = LOWORD(wp), sel = (int)SendMessageW(hUnList, LB_GETCURSEL, 0, 0);
if (id == ID_UN_TRACK && !g_tracking) {
fs::path installer = modern_pick_dialog(hwnd, false);
if (!installer.empty()) { SendMessageW(hUnList, LB_RESETCONTENT, 0, 0); std::thread(install_tracker_thread, hwnd, installer).detach(); }
} else if (id == ID_UN_REFRESH) { g_tracking = false; load_installed_apps(hUnList); }
else if (id == ID_UN_RUN && sel >= 0 && sel < (int)g_apps.size()) {
if (g_apps[sel].uninstallCmd.empty()) MessageBoxW(hwnd, L"Нет штатного деинсталлятора. Нажмите «Принудительно».", L"Uninstall Tool", MB_OK | MB_ICONINFORMATION);
else {
STARTUPINFOW startInfo = { sizeof(startInfo) }; PROCESS_INFORMATION procInfo = { 0 };
std::wstring cmd = g_apps[sel].uninstallCmd;
if (CreateProcessW(NULL, cmd.data(), NULL, NULL, FALSE, 0, NULL, NULL, &startInfo, &procInfo)) { CloseHandle(procInfo.hProcess); CloseHandle(procInfo.hThread); }
else ShellExecuteW(hwnd, L"open", g_apps[sel].uninstallCmd.c_str(), NULL, NULL, SW_SHOWNORMAL);
}
} else if (id == ID_UN_FORCE && sel >= 0 && sel < (int)g_apps.size()) {
std::wstring ask = L"Удалить запись о «" + g_apps[sel].name + L"» из реестра и очистить папку?";
if (MessageBoxW(hwnd, ask.c_str(), L"Принудительное удаление", MB_YESNO | MB_ICONWARNING) == IDYES) {
RegDeleteKeyExW(g_apps[sel].rootKey, g_apps[sel].regKeyPath.c_str(), g_apps[sel].viewFlag, 0);
if (g_apps[sel].installLoc.size() > 6) { std::error_code ec; fs::remove_all(g_apps[sel].installLoc, ec); }
load_installed_apps(hUnList); MessageBoxW(hwnd, L"Следы программы удалены!", L"Uninstall Tool", MB_OK | MB_ICONINFORMATION);
}
}
} else if (m == WM_DESTROY) g_tracking = false;
return DefWindowProcW(hwnd, m, wp, lp);
}
void open_uninstall_tool(HINSTANCE hInst) {
WNDCLASSW wc = { 0 }; wc.lpfnWndProc = UninstWndProc; wc.hInstance = hInst;
wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(101));
wc.hbrBackground = CreateSolidBrush(RGB(24, 28, 32)); wc.hCursor = LoadCursor(0, IDC_ARROW); wc.lpszClassName = L"MDUninstWnd";
RegisterClassW(&wc);
HWND hUn = CreateWindowW(L"MDUninstWnd", L"Mamkin Uninstall Tool & Install Tracker", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, CW_USEDEFAULT, CW_USEDEFAULT, 735, 460, hWndMain, NULL, hInst, NULL);
ShowWindow(hUn, SW_SHOW);
}
LRESULT CALLBACK GameWndProc(HWND hwnd, UINT m, WPARAM wp, LPARAM lp) {
if (m == WM_CREATE) { g_objs.clear(); g_score = 0; g_lives = 3; SetTimer(hwnd, 1, 30, NULL); SetTimer(hwnd, 2, 850, NULL); }
else if (m == WM_TIMER) {
if (wp == 2) {
GameObj o; o.r = 28; o.x = 50 + rand() % 460; o.y = 390; o.vx = (rand() % 7) - 3; o.vy = -(11 + rand() % 5);
o.isVirus = (rand() % 4 != 0);
StrVec vNames = { L"Trojan", L"Miner", L"Worm", L"Stealer" };
o.label = o.isVirus ? vNames[rand() % 4] : L"Win32";
g_objs.push_back(o);
} else if (wp == 1) {
for (size_t i = 0; i < g_objs.size(); ) {
g_objs[i].x += g_objs[i].vx; g_objs[i].y += g_objs[i].vy; g_objs[i].vy += 1;
if (g_objs[i].y > 430) { if (g_objs[i].isVirus) g_lives--; g_objs.erase(g_objs.begin() + i); }
else ++i;
}
if (g_lives <= 0) {
KillTimer(hwnd, 1); KillTimer(hwnd, 2);
std::wstring endMsg = L"Игра окончена! Ваш счёт: " + std::to_wstring(g_score) + L" очков.";
MessageBoxW(hwnd, endMsg.c_str(), L"Trojan Hunt — Game Over", MB_OK | MB_ICONWARNING);
DestroyWindow(hwnd); return 0;
}
InvalidateRect(hwnd, NULL, FALSE);
}
} else if (m == WM_LBUTTONDOWN) {
int mx = LOWORD(lp), my = HIWORD(lp);
for (size_t i = 0; i < g_objs.size(); ++i) {
int dx = mx - g_objs[i].x, dy = my - g_objs[i].y;
if (dx * dx + dy * dy <= (g_objs[i].r + 8) * (g_objs[i].r + 8)) {
if (g_objs[i].isVirus) g_score += 10; else g_lives--;
g_objs.erase(g_objs.begin() + i); InvalidateRect(hwnd, NULL, FALSE); break;
}
}
} else if (m == WM_PAINT) {
PAINTSTRUCT ps; HDC hdc = BeginPaint(hwnd, &ps); RECT rc; GetClientRect(hwnd, &rc);
HDC memDC = CreateCompatibleDC(hdc); HBITMAP memBmp = CreateCompatibleBitmap(hdc, rc.right, rc.bottom); SelectObject(memDC, memBmp);
HBRUSH bg = CreateSolidBrush(RGB(20, 24, 30)); FillRect(memDC, &rc, bg); DeleteObject(bg);
SetBkMode(memDC, TRANSPARENT); SetTextColor(memDC, RGB(110, 235, 195)); SelectObject(memDC, hFntBold);
std::wstring hud = L"Очки: " + std::to_wstring(g_score) + L"  |  Жизни: " + std::to_wstring(g_lives) + L"  |  Сбивай красные вирусы, не трогай зелёный Win32!";
TextOutW(memDC, 15, 12, hud.c_str(), (int)hud.size());
for (const auto& o : g_objs) {
HBRUSH br = CreateSolidBrush(o.isVirus ? RGB(210, 45, 55) : RGB(25, 165, 115));
SelectObject(memDC, br); Ellipse(memDC, o.x - o.r, o.y - o.r, o.x + o.r, o.y + o.r); DeleteObject(br);
SetTextColor(memDC, RGB(255, 255, 255)); TextOutW(memDC, o.x - 20, o.y - 8, o.label.c_str(), (int)o.label.size());
}
BitBlt(hdc, 0, 0, rc.right, rc.bottom, memDC, 0, 0, SRCCOPY);
DeleteObject(memBmp); DeleteDC(memDC); EndPaint(hwnd, &ps);
} else if (m == WM_DESTROY) { KillTimer(hwnd, 1); KillTimer(hwnd, 2); }
return DefWindowProcW(hwnd, m, wp, lp);
}
void open_mini_game(HINSTANCE hInst) {
srand((unsigned int)time(NULL));
WNDCLASSW wc = { 0 }; wc.lpfnWndProc = GameWndProc; wc.hInstance = hInst;
wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(101));
wc.hCursor = LoadCursor(0, IDC_CROSS); wc.lpszClassName = L"MDGameWnd";
RegisterClassW(&wc);
HWND hGm = CreateWindowW(L"MDGameWnd", L"Мини-игра: Охота на трояны", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, CW_USEDEFAULT, CW_USEDEFAULT, 580, 420, hWndMain, NULL, hInst, NULL);
ShowWindow(hGm, SW_SHOW);
}
void toggle_fullscreen(HWND hwnd) {
DWORD style = GetWindowLongW(hwnd, GWL_STYLE);
if (!g_isFullscreen) {
MONITORINFO mi = { sizeof(mi) };
if (GetWindowPlacement(hwnd, &g_wpPrev) && GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY), &mi)) {
SetWindowLongW(hwnd, GWL_STYLE, style & ~WS_OVERLAPPEDWINDOW);
SetWindowPos(hwnd, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top, mi.rcMonitor.right - mi.rcMonitor.left, mi.rcMonitor.bottom - mi.rcMonitor.top, SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
g_isFullscreen = true; SetWindowTextW(hBtnFull, L"Окно [F11]");
}
} else {
SetWindowLongW(hwnd, GWL_STYLE, style | WS_OVERLAPPEDWINDOW);
SetWindowPlacement(hwnd, &g_wpPrev);
SetWindowPos(hwnd, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
g_isFullscreen = false; SetWindowTextW(hBtnFull, L"Экран [F11]");
}
}
void layout_controls(int w, int h) {
if (w < 560 || h < 340) return;
int pad = 20, innerW = w - pad * 2;
MoveWindow(hStat, pad, 76, innerW, 22, TRUE);
int y1 = 108, y2 = 152, bh = 36, gap = 8;
int topW = (innerW - gap * 3) / 4;
MoveWindow(hBtnFast, pad, y1, topW, bh, TRUE);
MoveWindow(hBtnDeep, pad + topW + gap, y1, topW, bh, TRUE);
MoveWindow(hBtnFld,  pad + (topW + gap) * 2, y1, topW, bh, TRUE);
MoveWindow(hBtnFil,  pad + (topW + gap) * 3, y1, innerW - (topW + gap) * 3, bh, TRUE);
int botW = (innerW - gap * 4) / 5;
MoveWindow(hBtnStp,    pad, y2, botW, bh, TRUE);
MoveWindow(hBtnQrn,    pad + botW + gap, y2, botW, bh, TRUE);
MoveWindow(hBtnUninst, pad + (botW + gap) * 2, y2, botW, bh, TRUE);
MoveWindow(hBtnGame,   pad + (botW + gap) * 3, y2, botW, bh, TRUE);
MoveWindow(hBtnFull,   pad + (botW + gap) * 4, y2, innerW - (botW + gap) * 4, bh, TRUE);
MoveWindow(hCur, pad, 202, innerW, 20, TRUE);
MoveWindow(hProg, pad, 228, innerW, 14, TRUE);
MoveWindow(hList, pad, 254, innerW, h - 254 - pad, TRUE);
}
bool is_digitally_signed(const fs::path& p) {
try {
WINTRUST_FILE_INFO fd = { sizeof(fd), p.c_str(), 0, 0 };
GUID pol = WINTRUST_ACTION_GENERIC_VERIFY_V2;
WINTRUST_DATA wd = { 0 };
wd.cbStruct = sizeof(wd); wd.dwUIChoice = WTD_UI_NONE;
wd.dwUnionChoice = WTD_CHOICE_FILE; wd.dwStateAction = WTD_STATEACTION_VERIFY; wd.pFile = &fd;
LONG st = WinVerifyTrust(NULL, &pol, &wd);
wd.dwStateAction = WTD_STATEACTION_CLOSE; WinVerifyTrust(NULL, &pol, &wd);
return st == ERROR_SUCCESS;
} catch (...) { return false; }
}
std::string sha256_file(const fs::path& p) {
try {
std::ifstream f(p, std::ios::binary);
if (!f) return "";
HCRYPTPROV prov = 0; HCRYPTHASH hash = 0;
if (!CryptAcquireContext(&prov, 0, 0, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return "";
if (!CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) { CryptReleaseContext(prov, 0); return ""; }
ByteVec buf(32768);
while (f.read(buf.data(), buf.size()) || f.gcount() > 0)
CryptHashData(hash, reinterpret_cast<BYTE*>(buf.data()), (DWORD)f.gcount(), 0);
std::array<BYTE, 32> raw = { 0 }; DWORD len = 32; std::string out;
if (CryptGetHashParam(hash, HP_HASHVAL, raw.data(), &len, 0)) {
const char hex[] = "0123456789abcdef";
for (DWORD i = 0; i < len; ++i) { out += hex[raw[i] >> 4]; out += hex[raw[i] & 15]; }
}
CryptDestroyHash(hash); CryptReleaseContext(prov, 0);
return out;
} catch (...) { return ""; }
}
// Проверка только потенциально опасных расширений (убирает ложные срабатывания на игровые архивы, видео, фото)
bool is_scannable_executable(const std::wstring& ext) {
static const std::unordered_setstd::wstring exts = {
L".exe", L".dll", L".sys", L".scr", L".com", L".pif",
L".bat", L".cmd", L".ps1", L".vbs", L".vbe", L".js", L".jse", L".wsf", L".msi", L".hta"
};
return exts.count(ext) > 0;
}
Verdict analyze_deep(const fs::path& p, bool fastMode) {
Verdict res;
try {
std::wstring ext = p.extension().wstring();
std::transform(ext.begin(), ext.end(), ext.begin(), ::towlower);
if (!is_scannable_executable(ext)) return res;
std::ifstream f(p, std::ios::binary);
if (!f) return res;
f.seekg(0, std::ios::end); uint64_t fileSize = (uint64_t)f.tellg(); f.seekg(0, std::ios::beg);
if (fileSize == 0 || (fastMode && fileSize > 40ULL * 1024 * 1024)) return res;
bool isPE = false, hasOverlay = false;
if (fileSize > 512) {
ByteVec hdr(4096, 0); f.read(hdr.data(), std::min<uint64_t>(fileSize, 4096)); f.clear(); f.seekg(0, std::ios::beg);
IMAGE_DOS_HEADER dos = { 0 }; std::memcpy(&dos, hdr.data(), sizeof(dos));
if (dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 && (size_t)dos.e_lfanew + sizeof(IMAGE_NT_HEADERS32) < hdr.size()) {
uint32_t peSig = 0; std::memcpy(&peSig, hdr.data() + dos.e_lfanew, sizeof(peSig));
if (peSig == IMAGE_NT_SIGNATURE) {
isPE = true; IMAGE_FILE_HEADER fh = { 0 }; std::memcpy(&fh, hdr.data() + dos.e_lfanew + 4, sizeof(fh));
size_t secOff = dos.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + fh.SizeOfOptionalHeader;
uint64_t maxEnd = 0;
for (WORD i = 0; i < fh.NumberOfSections; ++i) {
if (secOff + (i + 1) * sizeof(IMAGE_SECTION_HEADER) <= hdr.size()) {
IMAGE_SECTION_HEADER sec = { 0 }; std::memcpy(&sec, hdr.data() + secOff + i * sizeof(IMAGE_SECTION_HEADER), sizeof(sec));
uint64_t end = (uint64_t)sec.PointerToRawData + (uint64_t)sec.SizeOfRawData;
if (end > maxEnd) maxEnd = end;
}
}
// Оверлей учитывается только для небольших файлов (< 15 МБ), чтобы не ругаться на крупные легальные установщики
if (maxEnd > 0 && fileSize < 15ULL * 1024 * 1024 && fileSize > maxEnd + 131072) {
hasOverlay = true;
res.score += 35;
}
}
}
}
std::array<uint64_t, 256> freq = { 0 };
BoolVec hit(g_rules.size(), false); std::wstring tag = L"Suspicious"; int maxSc = 0; std::string overlap; ByteVec buf(262144);
while (f.read(buf.data(), buf.size()) || f.gcount() > 0) {
size_t got = (size_t)f.gcount();
for (size_t i = 0; i < got; ++i) freq[(unsigned char)buf[i]]++;
std::string win = overlap; win.append(buf.data(), got);
for (size_t r = 0; r < g_rules.size(); ++r) {
if (!hit[r] && win.find(g_rules[r].pat) != std::string::npos) {
hit[r] = true; res.score += g_rules[r].score;
if (g_rules[r].score > maxSc) { maxSc = g_rules[r].score; tag = g_rules[r].tag; }
}
}
overlap = (win.size() > 128) ? win.substr(win.size() - 128) : win;
}
double ent = 0.0;
for (int i = 0; i < 256; ++i) if (freq[i] > 0) { double pr = (double)freq[i] / (double)fileSize; ent -= pr * std::log2(pr); }
// Высокая энтропия сама по себе не дает тревогу — только в связке с подозрительными API
if (isPE && ent > 7.6 && res.score >= 50) { res.score += 35; if (maxSc < 35) tag = L"Packed.Cryptor"; }
// Повышенный порог срабатывания (130 баллов) для чистоты как у платных антивирусов
if (res.score >= 130) {
res.bad = true;
res.name = (hasOverlay && isPE) ? (L"Win64/Packed." + tag + L".Gen") : (isPE ? (L"Win32/Heuristic." + tag) : (L"Script/Trojan." + tag));
}
} catch (...) {}
return res;
}
void log_msg(const std::wstring& s) {
int i = (int)SendMessageW(hList, LB_ADDSTRING, 0, (LPARAM)s.c_str());
SendMessageW(hList, LB_SETTOPINDEX, i, 0);
}
bool is_system_trap_dir(const fs::path& dir) {
std::wstring name = dir.filename().wstring();
std::transform(name.begin(), name.end(), name.begin(), ::towlower);
return (name == L"$recycle.bin" || name == L"system volume information" || name == L"winsxs" || name == L"config.msi" || name == L"windowsapps");
}
void worker(ScanMode mode, fs::path customTarget) {
g_threats.clear(); size_t cnt = 0, skippedSigned = 0; std::error_code ec;
auto check = [&](const fs::path& p) {
if (g_stop) return;
try {
if (fs::equivalent(p, g_selfExe, ec) || p.parent_path() == g_quarDir) return;
cnt++;
if (cnt % 10 == 1 || mode == MODE_CUSTOM_FILE)
PostMessageW(hWndMain, WM_UPD, cnt, (LPARAM)new std::wstring(L"Проверка [" + std::to_wstring(cnt) + L"]: " + p.filename().wstring()));
std::string h = sha256_file(p);
if (!h.empty() && g_db.count(h)) {
g_threats.push_back(p);
PostMessageW(hWndMain, WM_ALERT, 0, (LPARAM)new std::wstring(L"[Сигнатура SHA-256] " + p.wstring()));
return;
}
std::wstring ext = p.extension().wstring();
std::transform(ext.begin(), ext.end(), ext.begin(), ::towlower);
if ((ext == L".exe" || ext == L".dll" || ext == L".sys" || ext == L".msi") && is_digitally_signed(p)) {
skippedSigned++;
return;
}
Verdict v = analyze_deep(p, mode == MODE_FAST);
if (v.bad) {
g_threats.push_back(p);
PostMessageW(hWndMain, WM_ALERT, 0, (LPARAM)new std::wstring(L"[" + v.name + L" | Риск: " + std::to_wstring(v.score) + L"] " + p.wstring()));
}
} catch (...) {}
};
auto scan_dir_safe = [&](const fs::path& rootDir) {
if (!fs::exists(rootDir, ec)) return;
PathVec stack; stack.push_back(rootDir);
while (!stack.empty() && !g_stop) {
fs::path current = stack.back(); stack.pop_back();
try {
DWORD attrs = GetFileAttributesW(current.c_str());
if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) || is_system_trap_dir(current)) continue;
for (fs::directory_iterator it(current, fs::directory_options::skip_permission_denied, ec); !ec && it != fs::directory_iterator(); it.increment(ec)) {
if (g_stop) break;
std::error_code itemEc;
if (it->is_symlink(itemEc)) continue;
if (it->is_directory(itemEc)) stack.push_back(it->path());
else if (it->is_regular_file(itemEc)) check(it->path());
}
} catch (...) {}
}
};
try {
if (mode == MODE_FAST) {
const wchar_t* up = _wgetenv(L"USERPROFILE");
fs::path userDir = up ? fs::path(up) : fs::path(std::wstring(L"C:") + SLASH_W);
scan_dir_safe(userDir / L"Downloads"); scan_dir_safe(userDir / L"Desktop"); scan_dir_safe(fs::temp_directory_path(ec));
} else if (mode == MODE_DEEP) {
for (wchar_t drv = L'C'; drv <= L'Z'; ++drv) {
if (g_stop) break;
std::wstring root = std::wstring(1, drv) + L":" + SLASH_W;
UINT type = GetDriveTypeW(root.c_str());
if (type == DRIVE_FIXED || type == DRIVE_REMOVABLE) {
PostMessageW(hWndMain, WM_ALERT, 0, (LPARAM)new std::wstring(L"[Глубокая проверка] Диск " + root));
scan_dir_safe(root);
}
}
} else if (mode == MODE_CUSTOM_DIR) scan_dir_safe(customTarget);
else if (mode == MODE_CUSTOM_FILE) check(customTarget);
} catch (...) {}
if (skippedSigned > 0) PostMessageW(hWndMain, WM_ALERT, 0, (LPARAM)new std::wstring(L"[Белый список] Проверено официальных подписанных файлов: " + std::to_wstring(skippedSigned)));
PostMessageW(hWndMain, WM_DONE, cnt, g_threats.size());
}
void start_scan(ScanMode mode, const fs::path& target = fs::path()) {
if (g_busy) return;
g_busy = true; g_stop = false;
EnableWindow(hBtnFast, FALSE); EnableWindow(hBtnDeep, FALSE); EnableWindow(hBtnFld, FALSE); EnableWindow(hBtnFil, FALSE);
EnableWindow(hBtnQrn, FALSE); EnableWindow(hBtnStp, TRUE);
SendMessageW(hList, LB_RESETCONTENT, 0, 0);
if (mode == MODE_FAST) log_msg(L"Запуск БЫСТРОЙ проверки (Загрузки, Рабочий стол, Temp)...");
else if (mode == MODE_DEEP) log_msg(L"Запуск ГЛУБОКОЙ проверки всех дисков (Pro Heuristic без ложных срабатываний)...");
else log_msg(L"Выборочная проверка: " + target.wstring());
SetWindowTextW(hStat, L"Статус: Выполняется сканирование...");
SendMessageW(hProg, PBM_SETMARQUEE, TRUE, 25);
std::thread(worker, mode, target).detach();
}
LRESULT CALLBACK WndProc(HWND hwnd, UINT m, WPARAM wp, LPARAM lp) {
if (m == WM_CREATE) {
hBrHead = CreateSolidBrush(RGB(13, 115, 102)); hBrBg = CreateSolidBrush(RGB(24, 28, 32)); hBrList = CreateSolidBrush(RGB(32, 37, 43));
hFntTitle = CreateFontW(23, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
hFntSub = CreateFontW(14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
hFntBold = CreateFontW(15, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
hFntNorm = CreateFontW(15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
std::wstring st = L"Защита активна  |  ThreatSense Pro v10.0 (Низкий уровень ложных срабатываний)  |  База: " + std::to_wstring(g_db.size());
hStat = CreateWindowW(L"STATIC", st.c_str(), WS_VISIBLE | WS_CHILD, 20, 76, 820, 22, hwnd, (HMENU)ID_STATUS, 0, 0);
hBtnFast = CreateWindowW(L"BUTTON", L"Быстрая проверка", WS_VISIBLE | WS_CHILD, 20, 108, 200, 36, hwnd, (HMENU)ID_BTN_FAST, 0, 0);
hBtnDeep = CreateWindowW(L"BUTTON", L"Глубокая (Все диски)", WS_VISIBLE | WS_CHILD, 228, 108, 200, 36, hwnd, (HMENU)ID_BTN_DEEP, 0, 0);
hBtnFld  = CreateWindowW(L"BUTTON", L"Выбрать папку...", WS_VISIBLE | WS_CHILD, 436, 108, 200, 36, hwnd, (HMENU)ID_BTN_FOLDER, 0, 0);
hBtnFil  = CreateWindowW(L"BUTTON", L"Проверить файл...", WS_VISIBLE | WS_CHILD, 644, 108, 200, 36, hwnd, (HMENU)ID_BTN_FILE, 0, 0);
hBtnStp    = CreateWindowW(L"BUTTON", L"Остановить", WS_VISIBLE | WS_CHILD | WS_DISABLED, 20, 152, 158, 36, hwnd, (HMENU)ID_BTN_STOP, 0, 0);
hBtnQrn    = CreateWindowW(L"BUTTON", L"В карантин", WS_VISIBLE | WS_CHILD | WS_DISABLED, 186, 152, 158, 36, hwnd, (HMENU)ID_BTN_QUAR, 0, 0);
hBtnUninst = CreateWindowW(L"BUTTON", L"Uninstall Tool", WS_VISIBLE | WS_CHILD, 352, 152, 158, 36, hwnd, (HMENU)ID_BTN_UNINST, 0, 0);
hBtnGame   = CreateWindowW(L"BUTTON", L"Мини-игра", WS_VISIBLE | WS_CHILD, 518, 152, 158, 36, hwnd, (HMENU)ID_BTN_GAME, 0, 0);
hBtnFull   = CreateWindowW(L"BUTTON", L"Экран [F11]", WS_VISIBLE | WS_CHILD, 684, 152, 160, 36, hwnd, (HMENU)ID_BTN_FULL, 0, 0);
hCur = CreateWindowW(L"STATIC", L"Готов к работе. Умная фильтрация игр и программ активна (F11 — полный экран).", WS_VISIBLE | WS_CHILD | SS_PATHELLIPSIS, 20, 202, 824, 20, hwnd, (HMENU)ID_CURFILE, 0, 0);
hProg = CreateWindowW(PROGRESS_CLASSW, 0, WS_VISIBLE | WS_CHILD | PBS_MARQUEE, 20, 228, 824, 14, hwnd, (HMENU)ID_PROGRESS, 0, 0);
hList = CreateWindowW(L"LISTBOX", 0, WS_VISIBLE | WS_CHILD | WS_BORDER | WS_VSCROLL | WS_HSCROLL, 20, 254, 824, 240, hwnd, (HMENU)ID_LIST, 0, 0);
HwndVec ctrls = { hStat, hBtnFast, hBtnDeep, hBtnFld, hBtnFil, hBtnStp, hBtnQrn, hBtnUninst, hBtnGame, hBtnFull, hCur, hList };
for (HWND c : ctrls) SendMessageW(c, WM_SETFONT, (WPARAM)hFntBold, 1);
log_msg(L"Mamkin Defender v10.0 загружен. Оптимизированный движок с минимумом ложных срабатываний.");
} else if (m == WM_SIZE) {
RECT rc; GetClientRect(hwnd, &rc); layout_controls(rc.right, rc.bottom); InvalidateRect(hwnd, NULL, FALSE);
} else if (m == WM_PAINT) {
PAINTSTRUCT ps; HDC hdc = BeginPaint(hwnd, &ps); RECT rcClient; GetClientRect(hwnd, &rcClient);
RECT rcHead = { 0, 0, rcClient.right, 64 }; FillRect(hdc, &rcHead, hBrHead);
SetBkMode(hdc, TRANSPARENT); SetTextColor(hdc, RGB(255, 255, 255)); SelectObject(hdc, hFntTitle);
TextOutW(hdc, 20, 12, L"MAMKIN DEFENDER  |  Pro Security & Tools v10.0", 46);
SetTextColor(hdc, RGB(180, 235, 225)); SelectObject(hdc, hFntSub);
TextOutW(hdc, 20, 40, L"ThreatSense Pro (Без ложных тревог) • Uninstall Tracker • Мини-игра", 66);
EndPaint(hwnd, &ps);
} else if (m == WM_CTLCOLORSTATIC) { SetBkColor((HDC)wp, RGB(24, 28, 32)); SetTextColor((HDC)wp, RGB(225, 232, 238)); return (INT_PTR)hBrBg; }
else if (m == WM_CTLCOLORLISTBOX) { SetBkColor((HDC)wp, RGB(32, 37, 43)); SetTextColor((HDC)wp, RGB(110, 235, 195)); return (INT_PTR)hBrList; }
else if (m == WM_COMMAND) {
int id = LOWORD(wp); HINSTANCE hInst = (HINSTANCE)GetWindowLongPtrW(hwnd, GWLP_HINSTANCE);
if (id == ID_BTN_FULL) toggle_fullscreen(hwnd);
else if (id == ID_BTN_UNINST) open_uninstall_tool(hInst);
else if (id == ID_BTN_GAME) open_mini_game(hInst);
else if (id == ID_BTN_FAST) start_scan(MODE_FAST);
else if (id == ID_BTN_DEEP) start_scan(MODE_DEEP);
else if (id == ID_BTN_FOLDER && !g_busy) { fs::path p = modern_pick_dialog(hwnd, true); if (!p.empty()) start_scan(MODE_CUSTOM_DIR, p); }
else if (id == ID_BTN_FILE && !g_busy) { fs::path p = modern_pick_dialog(hwnd, false); if (!p.empty()) start_scan(MODE_CUSTOM_FILE, p); }
else if (id == ID_BTN_STOP && g_busy) g_stop = true;
else if (id == ID_BTN_QUAR && !g_threats.empty()) {
std::wstring ask = L"Переместить найденные угрозы (" + std::to_wstring(g_threats.size()) + L" шт.) в карантин?";
if (MessageBoxW(hwnd, ask.c_str(), L"Подтверждение карантина", MB_YESNO | MB_ICONQUESTION) == IDYES) {
std::error_code ec; fs::create_directories(g_quarDir, ec);
for (const auto& t : g_threats) {
fs::path dest = g_quarDir / (t.filename().wstring() + L".quar");
if (MoveFileExW(t.c_str(), dest.c_str(), MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING)) log_msg(L"[КАРАНТИН] Изолирован: " + t.filename().wstring());
else log_msg(L"[ОШИБКА] Нет доступа: " + t.filename().wstring());
}
g_threats.clear(); EnableWindow(hBtnQrn, FALSE);
ShellExecuteW(NULL, L"open", g_quarDir.c_str(), NULL, NULL, SW_SHOWDEFAULT);
}
}
SetFocus(hwnd);
} else if (m == WM_UPD) { auto* s = (std::wstring*)lp; SetWindowTextW(hCur, s->c_str()); delete s; }
else if (m == WM_ALERT) { auto* s = (std::wstring*)lp; log_msg(*s); delete s; }
else if (m == WM_DONE) {
g_busy = false; SendMessageW(hProg, PBM_SETMARQUEE, FALSE, 0); SendMessageW(hProg, PBM_SETPOS, 0, 0);
EnableWindow(hBtnFast, TRUE); EnableWindow(hBtnDeep, TRUE); EnableWindow(hBtnFld, TRUE); EnableWindow(hBtnFil, TRUE); EnableWindow(hBtnStp, FALSE);
if (!g_threats.empty()) EnableWindow(hBtnQrn, TRUE);
std::wstring sum = L"Проверка завершена. Объектов: " + std::to_wstring(wp) + L" | Угроз: " + std::to_wstring(lp);
SetWindowTextW(hStat, sum.c_str()); SetWindowTextW(hCur, L"Сканирование завершено."); log_msg(sum);
if (lp > 0) MessageBoxW(hwnd, L"Обнаружены угрозы! Нажмите «В карантин».", L"ThreatSense Alert", MB_OK | MB_ICONWARNING);
} else if (m == WM_DESTROY) PostQuitMessage(0);
else return DefWindowProcW(hwnd, m, wp, lp);
return 0;
}
int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int show) {
CoInitializeEx(0, COINIT_APARTMENTTHREADED);
INITCOMMONCONTROLSEX ic = { sizeof(ic), ICC_PROGRESS_CLASS }; InitCommonControlsEx(&ic);
show_splash_screen(hInst);
wchar_t exePath[MAX_PATH]; GetModuleFileNameW(NULL, exePath, MAX_PATH);
g_selfExe = exePath; g_quarDir = g_selfExe.parent_path() / "Quarantine";
g_db.insert("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");
std::ifstream dbFile("bases.db"); std::string line;
while (std::getline(dbFile, line)) if (line.size() == 64) g_db.insert(line);
WNDCLASSW wc = { 0, WndProc, 0, 0, hInst, LoadIconW(hInst, MAKEINTRESOURCEW(101)), LoadCursor(0, IDC_ARROW), CreateSolidBrush(RGB(24, 28, 32)), 0, L"MDGUI10" };
RegisterClassW(&wc);
hWndMain = CreateWindowW(L"MDGUI10", L"Mamkin Defender v10.0 — Pro Security & Tools", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 880, 550, 0, 0, hInst, 0);
ShowWindow(hWndMain, show);
MSG msg;
while (GetMessageW(&msg, 0, 0, 0)) {
if (msg.message == WM_KEYDOWN && msg.wParam == VK_F11) { toggle_fullscreen(hWndMain); continue; }
TranslateMessage(&msg); DispatchMessageW(&msg);
}
CoUninitialize();
return 0;
}
