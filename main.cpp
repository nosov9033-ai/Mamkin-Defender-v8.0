#include <iostream>
#include <fstream>
#include <string>
#include <unordered_set>
#include <filesystem>
#include <cstdlib>
#include <windows.h>
#include <wincrypt.h>

#pragma comment(lib, "advapi32.lib")

namespace fs = std::filesystem;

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
    fs::path dest = qdir / (target.filename().string() + ".quar");
    fs::rename(target, dest, ec);
    if (!ec) {
        std::cout << "  -> Перемещен в карантин: " << dest.string() << "\n";
    } else {
        std::cout << "  -> Ошибка доступа при переносе в карантин.\n";
    }
}

void scan_path(const fs::path& root, const std::unordered_set<std::string>& db) {
    if (!fs::exists(root)) {
        std::cout << "\n[!] Указанный путь не существует.\n";
        return;
    }

    size_t total = 0;
    size_t detected = 0;

    std::cout << "\nСканирование: " << root.string() << "\n\n";

    for (const auto& entry : fs::recursive_directory_iterator(
             root, fs::directory_options::skip_permission_denied)) {
        if (!entry.is_regular_file()) continue;

        total++;
        std::string fname = entry.path().filename().string();
        if (fname.size() > 45) fname = fname.substr(0, 42) + "...";
        std::cout << "\rПроверка [" << total << "]: " << fname << "                    " << std::flush;

        std::string h = calc_sha256(entry.path());
        if (!h.empty() && db.count(h)) {
            detected++;
            std::cout << "\r[НАЙДЕНА УГРОЗА] " << entry.path().string() << "\n";
            std::cout << "  Хеш: " << h << "\n";
            std::cout << "  Действие: [1] В карантин  [2] Удалить  [3] Пропустить: ";
            char act;
            std::cin >> act;
            std::cin.ignore(10000, '\n');

            if (act == '1') {
                move_to_quarantine(entry.path());
            } else if (act == '2') {
                std::error_code ec;
                fs::remove(entry.path(), ec);
                std::cout << (!ec ? "  -> Файл удален.\n" : "  -> Не удалось удалить.\n");
            }
        }
    }

    std::cout << "\r                                                                      \r";
    std::cout << "\nПроверка завершена.\n";
    std::cout << "Файлов проверено: " << total << "\n";
    std::cout << "Угроз обнаружено: " << detected << "\n";
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    SetConsoleTitleA("Mamkin Defender v2.0");

    // Цветовая схема консоли (светло-серый текст, аккуратный вид)
    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    SetConsoleTextAttribute(hConsole, 7);

    std::unordered_set<std::string> db = {
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    };
    load_external_db(db);

    const char* userProfile = std::getenv("USERPROFILE");
    fs::path baseUser = userProfile ? fs::path(userProfile) : fs::path("C:\\");

    while (true) {
        system("cls");
        SetConsoleTextAttribute(hConsole, 11);
        std::cout << "  __  __                 _    _       ____        __                _           \n";
        std::cout << " |  \\/  | __ _ _ __ ___ | | _(_)_ __ |  _ \\  ___ / _| ___ _ __   __| | ___ _ __ \n";
        std::cout << " | |\\/| |/ _` | '_ ` _ \\| |/ / | '_ \\| | | |/ _ \\ |_ / _ \\ '_ \\ / _` |/ _ \\ '__|\n";
        std::cout << " | |  | | (_| | | | | | |   <| | | | | |_| |  __/  _|  __/ | | | (_| |  __/ |   \n";
        std::cout << " |_|  |_|\\__,_|_| |_| |_|_|\\_\\_|_| |_|____/ \\___|_|  \\___|_| |_|\\__,_|\\___|_|   \n";
        SetConsoleTextAttribute(hConsole, 7);
        std::cout << "                                                                    build 2.0\n\n";
        std::cout << " Сигнатур в базе: " << db.size() << "\n";
        std::cout << " -----------------------------------------------------------------------------\n";
        std::cout << " [1] Быстрая проверка (Загрузки + Рабочий стол)\n";
        std::cout << " [2] Проверить папку Загрузки\n";
        std::cout << " [3] Указать свой путь или диск\n";
        std::cout << " [0] Выход\n";
        std::cout << " -----------------------------------------------------------------------------\n";
        std::cout << " Выбор > ";

        std::string choice;
        std::getline(std::cin, choice);

        if (choice == "1") {
            scan_path(baseUser / "Downloads", db);
            scan_path(baseUser / "Desktop", db);
            std::cout << "\n";
            system("pause");
        } else if (choice == "2") {
            scan_path(baseUser / "Downloads", db);
            std::cout << "\n";
            system("pause");
        } else if (choice == "3") {
            std::cout << " Введите путь: ";
            std::string custom;
            std::getline(std::cin, custom);
            // Убираем кавычки, если папку перетащили мышкой в окно
            if (custom.size() >= 2 && custom.front() == '"' && custom.back() == '"') {
                custom = custom.substr(1, custom.size() - 2);
            }
            scan_path(custom, db);
            std::cout << "\n";
            system("pause");
        } else if (choice == "0") {
            break;
        }
    }

    return 0;
}
