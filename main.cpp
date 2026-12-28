#include <iostream>
#include <fstream>
#include <string>
#include <unordered_set>
#include <filesystem>
#include <cstdlib>
#include <windows.h>
#include <wincrypt.h>
#include <shlobj.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace fs = std::filesystem;

std::string wide_to_utf8(const std::wstring& wstr) {
    if (wstr.empty()) return "";
    int size = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string res(size - 1, 0);
    WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, &res[0], size, nullptr, nullptr);
    return res;
}

fs::path select_folder_dialog() {
    BROWSEINFOW bi = { 0 };
    bi.lpszTitle = L"Mamkin Defender — Выберите папку или диск для проверки:";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_NONEWFOLDERBUTTON;

    LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
    if (pidl != nullptr) {
        wchar_t path[MAX_PATH];
        if (SHGetPathFromIDListW(pidl, path)) {
            CoTaskMemFree(pidl);
            return fs::path(path);
        }
        CoTaskMemFree(pidl);
    }
    return fs::path();
}

std::string calc_sha256(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return "";

    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    if (!CryptAcquireContext(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return "";
    if (!CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) {
        CryptReleaseContext(prov, 0);
        return "";
    }

    char buf[16384];
    while (f.read(buf, sizeof(buf)) || f.gcount() > 0) {
        CryptHashData(hash, reinterpret_cast<BYTE*>(buf), static_cast<DWORD>(f.gcount()), 0);
    }

    BYTE raw[32];
    DWORD len = 32;
    std::string out;
    if (CryptGetHashParam(hash, HP_HASHVAL, raw, &len, 0)) {
        const char hex[] = "0123456789abcdef";
        out.reserve(64);
        for (DWORD i = 0; i < len; ++i) {
            out.push_back(hex[(raw[i] >> 4) & 0xF]);
            out.push_back(hex[raw[i] & 0xF]);
        }
    }

    CryptDestroyHash(hash);
    CryptReleaseContext(prov, 0);
    return out;
}

void load_external_db(std::unordered_set<std::string>& db) {
    std::ifstream file("bases.db");
    if (!file) return;
    std::string line;
    while (std::getline(file, line)) {
        if (line.size() == 64) db.insert(line);
    }
}

void move_to_quarantine(const fs::path& target) {
    fs::path qdir = "Quarantine";
    std::error_code ec;
    fs::create_directories(qdir, ec);
    fs::path dest = qdir / (target.filename().wstring() + L".quar");
    fs::rename(target, dest, ec);
    if (!ec) {
        std::cout << "   [+] Объект изолирован в карантин.\n";
    } else {
        std::cout << "   [!] Ошибка доступа при перемещении.\n";
    }
}

void draw_header(HANDLE hConsole, size_t db_count) {
    system("cls");
    SetConsoleTextAttribute(hConsole, 10);
    std::cout << " +---------------------------------------------------------------------------+\n";
    std::cout << " |  [ + ]  MAMKIN DEFENDER  |  ANTIVIRUS SCANNER v3.0                        |\n";
    std::cout << " +---------------------------------------------------------------------------+\n";
    SetConsoleTextAttribute(hConsole, 7);
    std::cout << " |  Статус сканера : ГОТОВ К РАБОТЕ     |  Вирусная база : " << db_count << " записей         |\n";
    std::cout << " |  Модуль защиты  : SpIDer File Check  |  Карантин      : ./Quarantine      |\n";
    std::cout << " +---------------------------------------------------------------------------+\n\n";
}

void scan_path(const fs::path& root, const std::unordered_set<std::string>& db, HANDLE hConsole) {
    if (root.empty() || !fs::exists(root)) {
        SetConsoleTextAttribute(hConsole, 14);
        std::cout << " [!] Выбор отменен или папка недоступна.\n";
        SetConsoleTextAttribute(hConsole, 7);
        return;
    }

    size_t total = 0;
    size_t detected = 0;

    SetConsoleTextAttribute(hConsole, 10);
    std::cout << " [>] Сканирование объекта: ";
    SetConsoleTextAttribute(hConsole, 7);
    std::cout << wide_to_utf8(root.wstring()) << "\n\n";

    for (const auto& entry : fs::recursive_directory_iterator(
             root, fs::directory_options::skip_permission_denied)) {
        if (!entry.is_regular_file()) continue;

        total++;
        std::string fname = wide_to_utf8(entry.path().filename().wstring());
        if (fname.size() > 48) fname = fname.substr(0, 45) + "...";
        std::cout << "\r Проверка [" << total << "]: " << fname << "                      " << std::flush;

        std::string h = calc_sha256(entry.path());
        if (!h.empty() && db.count(h)) {
            detected++;
            std::cout << "\r                                                                              \r";
            SetConsoleTextAttribute(hConsole, 12);
            std::cout << " [УГРОЗА] " << wide_to_utf8(entry.path().wstring()) << "\n";
            SetConsoleTextAttribute(hConsole, 7);
            std::cout << "   Сигнатура SHA-256 : " << h << "\n";
            std::cout << "   Выберите действие  : [1] В карантин   [2] Удалить   [3] Пропустить > ";

            char act;
            std::cin >> act;
            std::cin.ignore(10000, '\n');

            if (act == '1') {
                move_to_quarantine(entry.path());
            } else if (act == '2') {
                std::error_code ec;
                fs::remove(entry.path(), ec);
                std::cout << (!ec ? "   [+] Угроза обезврежена (файл удален).\n" : "   [!] Не удалось удалить файл.\n");
            }
            std::cout << "\n";
        }
    }

    std::cout << "\r                                                                              \r";
    SetConsoleTextAttribute(hConsole, 10);
    std::cout << "\n +----------------------- РЕЗУЛЬТАТЫ СКАНИРОВАНИЯ ---------------------------+\n";
    SetConsoleTextAttribute(hConsole, 7);
    std::cout << " |  Проверено объектов : " << total << "\n";
    std::cout << " |  Обнаружено угроз   : ";
    SetConsoleTextAttribute(hConsole, detected > 0 ? 12 : 10);
    std::cout << detected << "\n";
    SetConsoleTextAttribute(hConsole, 10);
    std::cout << " +---------------------------------------------------------------------------+\n";
    SetConsoleTextAttribute(hConsole, 7);
}

int main() {
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    SetConsoleTitleA("Mamkin Defender v3.0 — Сканер безопасности");

    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);

    std::unordered_set<std::string> db = {
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    };
    load_external_db(db);

    while (true) {
        draw_header(hConsole, db.size());

        SetConsoleTextAttribute(hConsole, 10);
        std::cout << " МЕНЮ УПРАВЛЕНИЯ:\n\n";
        SetConsoleTextAttribute(hConsole, 7);
        std::cout << "  [1] Выбрать папку или диск через Проводник Windows...\n";
        std::cout << "  [0] Выход из программы\n\n";
        SetConsoleTextAttribute(hConsole, 10);
        std::cout << " > ";
        SetConsoleTextAttribute(hConsole, 7);

        std::string choice;
        std::getline(std::cin, choice);

        if (choice == "1") {
            fs::path chosen = select_folder_dialog();
            std::cout << "\n";
            scan_path(chosen, db, hConsole);
            std::cout << "\n";
            system("pause");
        } else if (choice == "0") {
            break;
        }
    }

    CoUninitialize();
    return 0;
}
