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

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "wintrust.lib")

namespace fs = std::filesystem;

enum {
    ID_BTN_FOLDER = 101, ID_BTN_FILE, ID_BTN_STOP, ID_BTN_QUAR, ID_BTN_FULL,
    ID_PROGRESS, ID_LIST, ID_STATUS, ID_CURFILE,
    WM_UPD = WM_USER + 1, WM_DONE, WM_ALERT
};

struct Rule { std::string pat; int score; std::wstring tag; };
struct Verdict { bool bad = false; int score = 0; std::wstring name; };

HWND hWndMain, hProg, hList, hStat, hCur, hBtnFld, hBtnFil, hBtnStp, hBtnQrn, hBtnFull;
HFONT hFntTitle, hFntSub, hFntBold, hFntNorm;
HBRUSH hBrHead, hBrBg, hBrList;
std::unordered_set<std::string> g_db;
std::vector<fs::path> g_threats;
std::atomic<bool> g_busy(false), g_stop(false);
fs::path g_selfExe, g_quarDir;

bool g_isFullscreen = false;
WINDOWPLACEMENT g_wpPrev = { sizeof(g_wpPrev) };

const std::vector<Rule> g_rules = {
    {"CreateRemoteThread", 60, L"ProcessInjection"},
    {"WriteProcessMemory", 50, L"MemoryPatch"},
    {"VirtualAllocEx", 45, L"RemoteAlloc"},
    {"NtUnmapViewOfSection", 70, L"ProcessHollowing"},
    {"SetWindowsHookEx", 55, L"Keylogger"},
    {"GetAsyncKeyState", 35, L"KeySpy"},
    {"URLDownloadToFile", 50, L"Downloader"},
    {"WinHttpOpen", 25, L"NetAgent"},
    {"ShellExecute", 25, L"ExecLauncher"},
    {"CreateProcess", 20, L"ProcSpawn"},
    {"RegSetValueEx", 30, L"RegistryMod"},
    {"CurrentVersion\\Run", 55, L"Persistence"},
    {"IsDebuggerPresent", 30, L"AntiDebug"},
    {"vssadmin", 65, L"ShadowDelete"},
    {"powershell", 35, L"ScriptHost"},
    {"PyInstaller", 45, L"PackedPython"},
    {"MEI\014\013\012\013\012", 55, L"PyInstallerOverlay"},
    {"UPX0", 45, L"UPXPacked"},
    {"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR", 100, L"EICAR-Test-File"}
};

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
    if (w < 400 || h < 300) return;
    int pad = 24;
    int innerW = w - pad * 2;
    MoveWindow(hStat, pad, 82, innerW, 24, TRUE);

    int btnY = 118, btnH = 38, gap = 10;
    int fullW = 115;
    int quarW = 145;
    int stopW = 115;
    int mainBtnW = (innerW - fullW - quarW - stopW - gap * 4) / 2;
    if (mainBtnW < 120) mainBtnW = 120;

    MoveWindow(hBtnFld, pad, btnY, mainBtnW, btnH, TRUE);
    MoveWindow(hBtnFil, pad + mainBtnW + gap, btnY, mainBtnW, btnH, TRUE);
    MoveWindow(hBtnStp, pad + (mainBtnW + gap) * 2, btnY, stopW, btnH, TRUE);
    MoveWindow(hBtnQrn, pad + (mainBtnW + gap) * 2 + stopW + gap, btnY, quarW, btnH, TRUE);
    MoveWindow(hBtnFull, w - pad - fullW, btnY, fullW, btnH, TRUE);

    MoveWindow(hCur, pad, 172, innerW, 22, TRUE);
    MoveWindow(hProg, pad, 200, innerW, 14, TRUE);
    MoveWindow(hList, pad, 228, innerW, h - 228 - pad, TRUE);
}

bool is_digitally_signed(const fs::path& p) {
    WINTRUST_FILE_INFO fd = { sizeof(fd), p.c_str(), 0, 0 };
    GUID pol = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd = { 0 };
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.pFile = &fd;
    LONG st = WinVerifyTrust(NULL, &pol, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &pol, &wd);
    return st == ERROR_SUCCESS;
}

fs::path modern_pick_dialog(HWND owner, bool pickFolder) {
    fs::path result;
    IFileOpenDialog* pDlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, NULL, CLSCTX_ALL, IID_IFileOpenDialog, reinterpret_cast<void**>(&pDlg)))) {
        DWORD opts = 0;
        pDlg->GetOptions(&opts);
        pDlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | (pickFolder ? FOS_PICKFOLDERS : FOS_FILEMUSTEXIST));
        pDlg->SetTitle(pickFolder ? L"Выберите папку или диск" : L"Выберите файл для проверки");
        if (SUCCEEDED(pDlg->Show(owner))) {
            IShellItem* pItem = nullptr;
            if (SUCCEEDED(pDlg->GetResult(&pItem))) {
                PWSTR pszPath = nullptr;
                if (SUCCEEDED(pItem->GetDisplayName(SIGDN_FILESYSPATH, &pszPath))) {
                    result = pszPath;
                    CoTaskMemFree(pszPath);
                }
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

Verdict analyze_deep(const fs::path& p) {
    Verdict res;
    std::ifstream f(p, std::ios::binary);
    if (!f) return res;
    f.seekg(0, std::ios::end);
    uint64_t fileSize = (uint64_t)f.tellg();
    f.seekg(0, std::ios::beg);
    if (fileSize == 0) return res;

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
                    if (secOff + (i + 1) * sizeof(IMAGE_SECTION_HEADER) <= hdr.size()) {
                        auto* sec = reinterpret_cast<IMAGE_SECTION_HEADER*>(hdr.data() + secOff + i * sizeof(IMAGE_SECTION_HEADER));
                        uint64_t end = (uint64_t)sec->PointerToRawData + (uint64_t)sec->SizeOfRawData;
                        if (end > maxEnd) maxEnd = end;
                    }
                }
                if (maxEnd > 0 && fileSize > maxEnd + 65536) { hasOverlay = true; res.score += 50; }
            }
        }
    }

    uint64_t freq[256] = { 0 };
    std::vector<bool> hit(g_rules.size(), false);
    std::wstring tag = L"Suspicious";
    int maxSc = 0;
    std::string overlap;
    std::vector<char> buf(262144);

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
    for (int i = 0; i < 256; ++i) {
        if (freq[i] > 0) { double pr = (double)freq[i] / (double)fileSize; ent -= pr * std::log2(pr); }
    }
    if (isPE && ent > 7.1) { res.score += 45; if (maxSc < 45) tag = L"Packed.Cryptor"; }
    if (res.score >= 80) {
        res.bad = true;
        res.name = (hasOverlay && isPE) ? (L"Win64/Packed." + tag + L".Gen") : (isPE ? (L"Win32/Heuristic." + tag) : (L"Script/Trojan." + tag));
    }
    return res;
}

void log_msg(const std::wstring& s) {
    int i = (int)SendMessageW(hList, LB_ADDSTRING, 0, (LPARAM)s.c_str());
    SendMessageW(hList, LB_SETTOPINDEX, i, 0);
}

void worker(fs::path target, bool dir) {
    g_threats.clear();
    size_t cnt = 0, skippedSigned = 0;
    std::error_code ec;

    auto check = [&](const fs::path& p) {
        if (g_stop) return;
if (fs::equivalent(p, g_selfExe, ec) || p.parent_path() == g_quarDir) return;
cnt++;
PostMessageW(hWndMain, WM_UPD, cnt, (LPARAM)new std::wstring(L"Проверка [" + std::to_wstring(cnt) + L"]: " + p.filename().wstring()));
std::string h = sha256_file(p);
if (!h.empty() && g_db.count(h)) {
g_threats.push_back(p);
PostMessageW(hWndMain, WM_ALERT, 0, (LPARAM)new std::wstring(L"[Сигнатура SHA-256] " + p.wstring()));
return;
}
std::wstring ext = p.extension().wstring();
if ((ext == L".exe" || ext == L".dll" || ext == L".sys") && is_digitally_signed(p)) {
skippedSigned++;
return;
}
Verdict v = analyze_deep(p);
if (v.bad) {
g_threats.push_back(p);
PostMessageW(hWndMain, WM_ALERT, 0, (LPARAM)new std::wstring(L"[" + v.name + L" | Риск: " + std::to_wstring(v.score) + L"] " + p.wstring()));
}
};
if (dir) {
for (const auto& e : fs::recursive_directory_iterator(target, fs::directory_options::skip_permission_denied)) {
if (g_stop) break;
if (e.is_regular_file()) check(e.path());
}
} else check(target);
if (skippedSigned > 0)
PostMessageW(hWndMain, WM_ALERT, 0, (LPARAM)new std::wstring(L"[Белый список] Пропущено доверенных подписанных файлов: " + std::to_wstring(skippedSigned)));
PostMessageW(hWndMain, WM_DONE, cnt, g_threats.size());
}
void run_scan(const fs::path& p, bool dir) {
if (p.empty() || !fs::exists(p)) return;
g_busy = true; g_stop = false;
EnableWindow(hBtnFld, FALSE); EnableWindow(hBtnFil, FALSE);
EnableWindow(hBtnQrn, FALSE); EnableWindow(hBtnStp, TRUE);
SendMessageW(hList, LB_RESETCONTENT, 0, 0);
log_msg(L"ThreatSense v7.0: Проверка -> " + p.wstring());
SetWindowTextW(hStat, L"Статус: Идет глубокий анализ (Эвристика + Подписи)...");
SendMessageW(hProg, PBM_SETMARQUEE, TRUE, 25);
std::thread(worker, p, dir).detach();
}
LRESULT CALLBACK WndProc(HWND hwnd, UINT m, WPARAM wp, LPARAM lp) {
if (m == WM_CREATE) {
hBrHead = CreateSolidBrush(RGB(13, 115, 102));
hBrBg = CreateSolidBrush(RGB(24, 28, 32));
hBrList = CreateSolidBrush(RGB(32, 37, 43));
hFntTitle = CreateFontW(23, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
hFntSub = CreateFontW(14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
hFntBold = CreateFontW(16, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
hFntNorm = CreateFontW(15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
std::wstring st = L"Защита активна  |  ThreatSense Engine v7.0  |  База: " + std::to_wstring(g_db.size()) + L" + Белый список";
hStat = CreateWindowW(L"STATIC", st.c_str(), WS_VISIBLE | WS_CHILD, 24, 82, 700, 24, hwnd, (HMENU)ID_STATUS, 0, 0);
hBtnFld = CreateWindowW(L"BUTTON", L"Выбрать папку...", WS_VISIBLE | WS_CHILD, 24, 118, 175, 38, hwnd, (HMENU)ID_BTN_FOLDER, 0, 0);
hBtnFil = CreateWindowW(L"BUTTON", L"Проверить файл...", WS_VISIBLE | WS_CHILD, 209, 118, 175, 38, hwnd, (HMENU)ID_BTN_FILE, 0, 0);
hBtnStp = CreateWindowW(L"BUTTON", L"Стоп", WS_VISIBLE | WS_CHILD | WS_DISABLED, 394, 118, 115, 38, hwnd, (HMENU)ID_BTN_STOP, 0, 0);
hBtnQrn = CreateWindowW(L"BUTTON", L"В карантин", WS_VISIBLE | WS_CHILD | WS_DISABLED, 519, 118, 145, 38, hwnd, (HMENU)ID_BTN_QUAR, 0, 0);
hBtnFull = CreateWindowW(L"BUTTON", L"Экран [F11]", WS_VISIBLE | WS_CHILD, 674, 118, 115, 38, hwnd, (HMENU)ID_BTN_FULL, 0, 0);
hCur = CreateWindowW(L"STATIC", L"Готов к сканированию. Нажмите F11 для полноэкранного режима.", WS_VISIBLE | WS_CHILD | SS_PATHELLIPSIS, 24, 172, 760, 22, hwnd, (HMENU)ID_CURFILE, 0, 0);
hProg = CreateWindowW(PROGRESS_CLASSW, 0, WS_VISIBLE | WS_CHILD | PBS_MARQUEE, 24, 200, 760, 14, hwnd, (HMENU)ID_PROGRESS, 0, 0);
hList = CreateWindowW(L"LISTBOX", 0, WS_VISIBLE | WS_CHILD | WS_BORDER | WS_VSCROLL | WS_HSCROLL, 24, 228, 760, 250, hwnd, (HMENU)ID_LIST, 0, 0);
SendMessageW(hStat, WM_SETFONT, (WPARAM)hFntBold, 1);
SendMessageW(hBtnFld, WM_SETFONT, (WPARAM)hFntBold, 1);
SendMessageW(hBtnFil, WM_SETFONT, (WPARAM)hFntNorm, 1);
SendMessageW(hBtnStp, WM_SETFONT, (WPARAM)hFntNorm, 1);
SendMessageW(hBtnQrn, WM_SETFONT, (WPARAM)hFntBold, 1);
SendMessageW(hBtnFull, WM_SETFONT, (WPARAM)hFntNorm, 1);
SendMessageW(hCur, WM_SETFONT, (WPARAM)hFntNorm, 1);
SendMessageW(hList, WM_SETFONT, (WPARAM)hFntNorm, 1);
log_msg(L"Система защиты загружена. Клавиша F11 — развернуть на весь экран.");
} else if (m == WM_SIZE) {
RECT rc; GetClientRect(hwnd, &rc);
layout_controls(rc.right, rc.bottom);
InvalidateRect(hwnd, NULL, FALSE);
} else if (m == WM_KEYDOWN) {
if (wp == VK_F11) toggle_fullscreen(hwnd);
} else if (m == WM_PAINT) {
PAINTSTRUCT ps; HDC hdc = BeginPaint(hwnd, &ps);
RECT rcClient; GetClientRect(hwnd, &rcClient);
RECT rcHead = { 0, 0, rcClient.right, 64 };
FillRect(hdc, &rcHead, hBrHead);
SetBkMode(hdc, TRANSPARENT);
SetTextColor(hdc, RGB(255, 255, 255));
SelectObject(hdc, hFntTitle);
TextOutW(hdc, 24, 12, L"MAMKIN DEFENDER  |  Cyber Security Suite v7.0", 45);
SetTextColor(hdc, RGB(180, 235, 225));
SelectObject(hdc, hFntSub);
TextOutW(hdc, 24, 40, L"Модуль эвристики ThreatSense • Проверка PE и цифровых подписей • Изоляция угроз", 79);
EndPaint(hwnd, &ps);
} else if (m == WM_CTLCOLORSTATIC) {
SetBkColor((HDC)wp, RGB(24, 28, 32));
SetTextColor((HDC)wp, RGB(225, 232, 238));
return (INT_PTR)hBrBg;
} else if (m == WM_CTLCOLORLISTBOX) {
SetBkColor((HDC)wp, RGB(32, 37, 43));
SetTextColor((HDC)wp, RGB(110, 235, 195));
return (INT_PTR)hBrList;
} else if (m == WM_COMMAND) {
int id = LOWORD(wp);
if (id == ID_BTN_FULL) {
toggle_fullscreen(hwnd);
SetFocus(hwnd);
} else if (id == ID_BTN_FOLDER && !g_busy) {
fs::path p = modern_pick_dialog(hwnd, true);
if (!p.empty()) run_scan(p, true);
} else if (id == ID_BTN_FILE && !g_busy) {
fs::path p = modern_pick_dialog(hwnd, false);
if (!p.empty()) run_scan(p, false);
} else if (id == ID_BTN_STOP && g_busy) {
g_stop = true;
} else if (id == ID_BTN_QUAR && !g_threats.empty()) {
std::wstring ask = L"Переместить найденные угрозы (" + std::to_wstring(g_threats.size()) + L" шт.) в карантин?\n\nФайлы будут переименованы (.quar) и изолированы в папке Quarantine.";
if (MessageBoxW(hwnd, ask.c_str(), L"Подтверждение карантина", MB_YESNO | MB_ICONQUESTION) == IDYES) {
std::error_code ec; fs::create_directories(g_quarDir, ec);
for (const auto& t : g_threats) {
fs::path dest = g_quarDir / (t.filename().wstring() + L".quar");
if (MoveFileExW(t.c_str(), dest.c_str(), MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING))
log_msg(L"[КАРАНТИН] Изолирован: " + t.filename().wstring());
else
log_msg(L"[ОШИБКА] Нет доступа: " + t.filename().wstring());
}
g_threats.clear(); EnableWindow(hBtnQrn, FALSE);
ShellExecuteW(NULL, L"open", g_quarDir.c_str(), NULL, NULL, SW_SHOWDEFAULT);
}
}
SetFocus(hwnd);
} else if (m == WM_UPD) {
auto* s = (std::wstring*)lp; SetWindowTextW(hCur, s->c_str()); delete s;
} else if (m == WM_ALERT) {
auto* s = (std::wstring*)lp; log_msg(*s); delete s;
} else if (m == WM_DONE) {
g_busy = false;
SendMessageW(hProg, PBM_SETMARQUEE, FALSE, 0); SendMessageW(hProg, PBM_SETPOS, 0, 0);
EnableWindow(hBtnFld, TRUE); EnableWindow(hBtnFil, TRUE); EnableWindow(hBtnStp, FALSE);
if (!g_threats.empty()) EnableWindow(hBtnQrn, TRUE);
std::wstring sum = L"Проверка завершена. Объектов: " + std::to_wstring(wp) + L" | Угроз: " + std::to_wstring(lp);
SetWindowTextW(hStat, sum.c_str()); SetWindowTextW(hCur, L"Сканирование завершено.");
log_msg(sum);
if (lp > 0) MessageBoxW(hwnd, L"Обнаружены угрозы! Нажмите «В карантин».", L"ThreatSense Alert", MB_OK | MB_ICONWARNING);
} else if (m == WM_DESTROY) {
PostQuitMessage(0);
} else return DefWindowProcW(hwnd, m, wp, lp);
return 0;
}
int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int show) {
CoInitializeEx(0, COINIT_APARTMENTTHREADED);
INITCOMMONCONTROLSEX ic = { sizeof(ic), ICC_PROGRESS_CLASS }; InitCommonControlsEx(&ic);
wchar_t exePath[MAX_PATH]; GetModuleFileNameW(NULL, exePath, MAX_PATH);
g_selfExe = exePath;
g_quarDir = g_selfExe.parent_path() / "Quarantine";
g_db.insert("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");
std::ifstream dbFile("bases.db"); std::string line;
while (std::getline(dbFile, line)) if (line.size() == 64) g_db.insert(line);
WNDCLASSW wc = { 0, WndProc, 0, 0, hInst, LoadIcon(0, IDI_SHIELD), LoadCursor(0, IDC_ARROW), CreateSolidBrush(RGB(24, 28, 32)), 0, L"MDGUI7" };
RegisterClassW(&wc);
hWndMain = CreateWindowW(L"MDGUI7", L"Mamkin Defender v7.0 — Cyber Security Suite", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 820, 520, 0, 0, hInst, 0);
ShowWindow(hWndMain, show);
MSG msg;
while (GetMessageW(&msg, 0, 0, 0)) {
if (msg.message == WM_KEYDOWN && msg.wParam == VK_F11) {
toggle_fullscreen(hWndMain);
continue;
}
TranslateMessage(&msg);
DispatchMessageW(&msg);
}
CoUninitialize();
return 0;
}
