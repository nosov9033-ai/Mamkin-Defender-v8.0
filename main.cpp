#include <iostream>
#include <fstream>
#include <string>
#include <unordered_set>
#include <filesystem>
#include <windows.h>
#include <wincrypt.h>

#pragma comment(lib, "advapi32.lib")

namespace fs = std::filesystem;

std::string GetFileSHA256(const fs::path& filePath) {
    std::ifstream file(filePath, std::ios::binary);
    if (!file) return "";

    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;

    if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return "";
    if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
        CryptReleaseContext(hProv, 0);
        return "";
    }

    char buffer[8192];
    while (file.read(buffer, sizeof(buffer)) || file.gcount() > 0) {
        CryptHashData(hHash, reinterpret_cast<BYTE*>(buffer), static_cast<DWORD>(file.gcount()), 0);
    }

    BYTE hash[32];
    DWORD hashLen = 32;
    std::string hexHash;

    if (CryptGetHashParam(hHash, HP_HASHVAL, hash, &hashLen, 0)) {
        const char hexChars[] = "0123456789abcdef";
        for (DWORD i = 0; i < hashLen; ++i) {
            hexHash.push_back(hexChars[(hash[i] >> 4) & 0xF]);
            hexHash.push_back(hexChars[hash[i] & 0xF]);
        }
    }

    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
    return hexHash;
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleTitleA("Mamkin Defender v1.0");

    std::cout << "========================================\n";
    std::cout << "        MAMKIN DEFENDER v1.0            \n";
    std::cout << "========================================\n\n";

    std::unordered_set<std::string> virusDatabase = {
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    };

    std::string targetFolder;
    std::cout << "Введите путь к папке для проверки (например, C:\\Users\\Имя\\Downloads): ";
    std::getline(std::cin, targetFolder);

    if (!fs::exists(targetFolder)) {
        std::cout << "Папка не найдена.\n";
        system("pause");
        return 1;
    }

    int scanned = 0;
    int threats = 0;

    std::cout << "\nСканирование запущено...\n\n";

    for (const auto& entry : fs::recursive_directory_iterator(
             targetFolder, fs::directory_options::skip_permission_denied)) {
        if (entry.is_regular_file()) {
            scanned++;
            std::string hash = GetFileSHA256(entry.path());

            if (!hash.empty() && virusDatabase.count(hash)) {
                threats++;
                std::cout << "[УГРОЗА ОБНАРУЖЕНА] " << entry.path().string() << "\n";
            }
        }
    }

    std::cout << "\nГотово. Проверено файлов: " << scanned << " | Найдено угроз: " << threats << "\n\n";
    system("pause");
    return 0;
}
