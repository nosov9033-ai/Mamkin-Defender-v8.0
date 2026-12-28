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
#include <cmath>
#include <cstring>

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

struct HeuristicRule {
    std::string pattern;
    int score;
    std::wstring tag;
};

struct ScanVerdict {
    bool malicious = false;
    int riskScore = 0;
    std::wstring detectionName;
};

HWND hWndMain, hProg, hList, hStat, hCur, hBtnFld, hBtnFil, hBtnStp, hBtnQrn;
HFONT hFntTitle, hFntBold, hFntNorm;
HBRUSH hBrHead, hBrBg;
std::unordered_set<std::string> g_db;
std::vector<fs::path> g_threats;
std::atomic<bool> g_busy(false), g_stop(false);

// Бальная матрица эвристики (принцип ESET ThreatSense)
const std::vector<HeuristicRule> g_rules = {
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
    {"PyInstaller", 40, L"PackedPython"},
    {"MEI\014\013\012\013\012", 55, L"PyInstallerOverlay"},
    {"UPX0", 45, L"UPXPacked"},
    {"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR", 100, L"EICAR-Test-File"}
};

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

double calc_entropy(const uint64_t freq[256], uint64_t totalBytes) {
    if (totalBytes == 0) return 0.0;
    double ent = 0.0;
    for (int i = 0; i < 256; ++i) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / (double)totalBytes;
            ent -= p * std::log2(p);
        }
    }
    return ent;
}

// Глубокий анализ PE-заголовков, энтропии и потоковый поиск сигнатур по всему файлу
ScanVerdict analyze_deep(const fs::path& p) {
    ScanVerdict res;
    std::ifstream f(p, std::ios::binary);
    if (!f) return res;

    f.seekg(0, std::ios::end);
    uint64_t fileSize = (uint64_t)f.tellg();
    f.seekg(0, std::ios::beg);
    if (fileSize == 0) return res;

    // 1. Проверка PE-заголовка и поиск скрытого Overlay
    bool isPE = false;
    bool hasOverlay = false;
    if (fileSize > 512) {
        std::vector<char> hdr(4096, 0);
        f.read(hdr.data(), std::min<uint64_t>(fileSize, 4096));
        f.clear();
        f.seekg(0, std::ios::beg);

        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hdr.data());
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 && (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS32) < hdr.size()) {
            uint32_t peSig = *reinterpret_cast<uint32_t*>(hdr.data() + dos->e_lfanew);
            if (peSig == IMAGE_NT_SIGNATURE) {
                isPE = true;
                auto* fileHdr = reinterpret_cast<IMAGE_FILE_HEADER*>(hdr.data() + dos->e_lfanew + 4);
                size_t secOffset = dos->e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + fileHdr->SizeOfOptionalHeader;
                uint64_t maxSecEnd = 0;
                for (WORD i = 0; i < fileHdr->NumberOfSections; ++i) {
                    if (secOffset + (i + 1) * sizeof(IMAGE_SECTION_HEADER) <= hdr.size()) {
                        auto* sec = reinterpret_cast<IMAGE_SECTION_HEADER*>(hdr.data() + secOffset + i * sizeof(IMAGE_SECTION_HEADER));
                        uint64_t end = (uint64_t)sec->PointerToRawData + (uint64_t)sec->SizeOfRawData;
                        if (end > maxSecEnd) maxSecEnd = end;
                    }
                }
                if (maxSecEnd > 0 && fileSize > maxSecEnd + 65536) {
                    hasOverlay = true;
                    res.riskScore += 45;
                }
            }
        }
    }

    // 2. Потоковое чтение всего файла с перекрытием буфера (без лимита на размер)
    uint64_t freq[256] = { 0 };
    std::vector<bool> matched(g_rules.size(), false);
    std::wstring primaryTag = L"Suspicious";
    int maxRuleScore = 0;

    const size_t CHUNK = 262144; // 256 КБ
    std::string overlap;
    std::vector<char> buf(CHUNK);

    while (f.read(buf.data(), CHUNK) || f.gcount() > 0) {
        size_t got = (size_t)f.gcount();
        for (size_t i = 0; i < got; ++i) freq[(unsigned char)buf[i]]++;

        std::string window = overlap;
        window.append(buf.data(), got);

        for (size_t r = 0; r < g_rules.size(); ++r) {
            if (!matched[r] && window.find(g_rules[r].pattern) != std::string::npos) {
                matched[r] = true;
                res.riskScore += g_rules[r].score;
                if (g_rules[r].score > maxRuleScore) {
                    maxRuleScore = g_rules[r].score;
                    primaryTag = g_rules[r].tag;
                }
            }
        }
        if (window.size() > 128) overlap = window.substr(window.size() - 128);
        else overlap = window;
    }

    // 3. Оценка энтропии (выявление крипторов и упаковки)
    double entropy = calc_entropy(freq, fileSize);
    if (isPE && entropy > 7.15) {
        res.riskScore += 40;
        if (maxRuleScore < 40) primaryTag = L"HighEntropy.Cryptor";
    }

    // 4. Итоговый вердикт по порогу ThreatSense (>= 85 баллов)
    if (res.riskScore >= 85) {
        res.malicious = true;
        if (hasOverlay && isPE) {
            res.detectionName = L"Win64/Packed." + primaryTag + L".Gen";
        } else if (isPE) {
            res.detectionName = L"Win32/Heuristic." + primaryTag;
        } else {
            res.detectionName = L"Script/Trojan." + primaryTag;
        }
    }
    return res;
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
        PostMessageW(hWndMain, WM_UPD, cnt, (LPARAM)new std::wstring(L"Глубокий анализ: " + p.filename().wstring()));

        std::string h = sha256_file(p);
        if (!h.empty() && g_db.count(h)) {
            g_threats.push_back(p);
            PostMessageW(hWndMain, WM_ALERT, 0, (LPARAM)new std::wstring(L"[Сигнатура SHA-256] " + p.wstring()));
            return;
        }

        ScanVerdict v = analyze_deep(p);
        if (v.malicious) {
            g_threats.push_back(p);
            std::wstring alert = L"[" + v.detectionName + L" | Риск: " + std::to_wstring(v.riskScore) + L"] " + p.wstring();
            PostMessageW(hWndMain, WM_ALERT, 0, (LPARAM)new std::wstring(alert));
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
    log_msg(L"ThreatSense Engine: Запуск глубокого сканирования -> " + p.wstring());
    SetWindowTextW(hStat, L"Статус: Работает эвристический анализатор...");
    SendMessageW(hProg, PBM_SETMARQUEE, TRUE, 25);
    std::thread(worker, p, dir).detach();
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT m, WPARAM wp, LPARAM lp) {
    if (m == WM_CREATE) {
        hBrHead = CreateSolidBrush(RGB(0, 121, 107)); // Фирменный бирюзово-зеленый ESET
        hBrBg = CreateSolidBrush(RGB(244, 247, 247));
        hFntTitle = CreateFontW(22, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        hFntBold = CreateFontW(16, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
        hFntNorm = CreateFontW(15, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");

        std::wstring st = L"Защита активна  |  Ядро: ThreatSense Heuristic v6.0  |  База: " + std::to_wstring(g_db.size());
        hStat = CreateWindowW(L"STATIC", st.c_str(), WS_VISIBLE | WS_CHILD, 20, 75, 650, 22, hwnd, (HMENU)ID_STATUS, 0, 0);
        hBtnFld = CreateWindowW(L"BUTTON", L"Выбрать папку...", WS_VISIBLE | WS_CHILD, 20, 110, 165, 36, hwnd, (HMENU)ID_BTN_FOLDER, 0, 0);
hBtnFil = CreateWindowW(L"BUTTON", L"Проверить файл...", WS_VISIBLE | WS_CHILD, 195, 110, 165, 36, hwnd, (HMENU)ID_BTN_FILE, 0, 0);
hBtnStp = CreateWindowW(L"BUTTON", L"Остановить", WS_VISIBLE | WS_CHILD | WS_DISABLED, 370, 110, 120, 36, hwnd, (HMENU)ID_BTN_STOP, 0, 0);
hBtnQrn = CreateWindowW(L"BUTTON", L"В карантин", WS_VISIBLE | WS_CHILD | WS_DISABLED, 500, 110, 160, 36, hwnd, (HMENU)ID_BTN_QUAR, 0, 0);
hCur = CreateWindowW(L"STATIC", L"Ожидание выбора объекта для глубокого анализа", WS_VISIBLE | WS_CHILD | SS_PATHELLIPSIS, 20, 160, 640, 20, hwnd, (HMENU)ID_CURFILE, 0, 0);
hProg = CreateWindowW(PROGRESS_CLASSW, 0, WS_VISIBLE | WS_CHILD | PBS_MARQUEE, 20, 185, 640, 18, hwnd, (HMENU)ID_PROGRESS, 0, 0);
hList = CreateWindowW(L"LISTBOX", 0, WS_VISIBLE | WS_CHILD | WS_BORDER | WS_VSCROLL | WS_HSCROLL, 20, 215, 640, 210, hwnd, (HMENU)ID_LIST, 0, 0);
SendMessageW(hStat, WM_SETFONT, (WPARAM)hFntBold, 1);
SendMessageW(hBtnFld, WM_SETFONT, (WPARAM)hFntBold, 1);
SendMessageW(hBtnFil, WM_SETFONT, (WPARAM)hFntNorm, 1);
SendMessageW(hBtnStp, WM_SETFONT, (WPARAM)hFntNorm, 1);
SendMessageW(hBtnQrn, WM_SETFONT, (WPARAM)hFntBold, 1);
SendMessageW(hCur, WM_SETFONT, (WPARAM)hFntNorm, 1);
SendMessageW(hList, WM_SETFONT, (WPARAM)hFntNorm, 1);
log_msg(L"Модули PE-анализа, энтропии и сигнатур загружены.");
} else if (m == WM_PAINT) {
PAINTSTRUCT ps; HDC hdc = BeginPaint(hwnd, &ps);
RECT rc = { 0, 0, 700, 60 }; FillRect(hdc, &rc, hBrHead);
SetBkMode(hdc, TRANSPARENT); SetTextColor(hdc, RGB(255, 255, 255));
SelectObject(hdc, hFntTitle);
TextOutW(hdc, 20, 17, L"MAMKIN DEFENDER  |  ThreatSense Engine v6.0", 43);
EndPaint(hwnd, &ps);
} else if (m == WM_CTLCOLORSTATIC) {
SetBkColor((HDC)wp, RGB(244, 247, 247));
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
OPENFILENAMEW ofn = { sizeof(ofn), hwnd, 0, L"Все файлы (.)\0*.\0", 0, 0, 0, fn, MAX_PATH, 0, 0, 0, 0, OFN_FILEMUSTEXIST };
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
MessageBoxW(hwnd, (L"Изолировано объектов: " + std::to_wstring(mv)).c_str(), L"Mamkin Defender", MB_OK | MB_ICONINFORMATION);
}
} else if (m == WM_UPD) {
auto s = (std::wstring*)lp; SetWindowTextW(hCur, s->c_str()); delete s;
} else if (m == WM_ALERT) {
auto* s = (std::wstring*)lp; log_msg(*s); delete s;
} else if (m == WM_DONE) {
g_busy = false;
SendMessageW(hProg, PBM_SETMARQUEE, FALSE, 0); SendMessageW(hProg, PBM_SETPOS, 0, 0);
EnableWindow(hBtnFld, TRUE); EnableWindow(hBtnFil, TRUE); EnableWindow(hBtnStp, FALSE);
if (!g_threats.empty()) EnableWindow(hBtnQrn, TRUE);
std::wstring sum = L"Анализ завершен. Объектов: " + std::to_wstring(wp) + L" | Угроз: " + std::to_wstring(lp);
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
g_db.insert("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");
std::ifstream dbFile("bases.db"); std::string line;
while (std::getline(dbFile, line)) if (line.size() == 64) g_db.insert(line);
WNDCLASSW wc = { 0, WndProc, 0, 0, hInst, LoadIcon(0, IDI_SHIELD), LoadCursor(0, IDC_ARROW), CreateSolidBrush(RGB(244, 247, 247)), 0, L"MDGUI" };
RegisterClassW(&wc);
hWndMain = CreateWindowW(L"MDGUI", L"Mamkin Defender v6.0 — ThreatSense Edition", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, CW_USEDEFAULT, CW_USEDEFAULT, 695, 480, 0, 0, hInst, 0);
ShowWindow(hWndMain, show);
MSG msg;
while (GetMessageW(&msg, 0, 0, 0)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
CoUninitialize();
return 0;
}
