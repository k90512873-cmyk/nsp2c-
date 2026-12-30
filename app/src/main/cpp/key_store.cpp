#include "key_store.h"
#include "aes_crypto.h"
#include <fstream>
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace {
std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::vector<uint8_t> hexToBytes(const std::string& hex) {
    std::vector<uint8_t> out;
    if (hex.size() % 2 != 0) return out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        uint8_t byte = static_cast<uint8_t>(std::strtoul(hex.substr(i, 2).c_str(), nullptr, 16));
        out.push_back(byte);
    }
    return out;
}
} // namespace

void KeyStore::parseKeyFile(const std::string& filePath) {
    std::ifstream in(filePath);
    if (!in.is_open()) return;

    std::string line;
    while (std::getline(in, line)) {
        size_t comment = line.find('#');
        if (comment != std::string::npos) line = line.substr(0, comment);
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;

        std::string name = trim(line.substr(0, eq));
        std::string valHex = trim(line.substr(eq + 1));
        std::transform(name.begin(), name.end(), name.begin(), ::tolower);

        auto bytes = hexToBytes(valHex);
        if (!name.empty() && (bytes.size() == 16 || bytes.size() == 32)) {
            keys_[name] = std::move(bytes);
        }
    }
}

bool KeyStore::loadFromDirectory(const std::string& dirPath, std::string& outError) {
    keys_.clear();
    parseKeyFile(dirPath + "/prod.keys");
    parseKeyFile(dirPath + "/title.keys");

    if (!hasKey("header_key") || getKey("header_key").size() != 32) {
        outError = "Отсутствует валидный 32-байтный header_key в prod.keys";
        return false;
    }
    if (!hasKey("key_area_key_application_00")) {
        outError = "Отсутствует key_area_key_application_00 в prod.keys";
        return false;
    }
    return true;
}

bool KeyStore::hasKey(const std::string& name) const {
    return keys_.find(name) != keys_.end();
}

std::vector<uint8_t> KeyStore::getKey(const std::string& name) const {
    auto it = keys_.find(name);
    if (it == keys_.end()) return {};
    return it->second;
}

bool KeyStore::deriveNcaSectionKey(
    const uint8_t encryptedKeyArea[0x40],
    uint8_t keyType,
    uint8_t keyGeneration,
    uint8_t outSectionKey[16],
    std::string& outError) const {

    uint8_t rev = (keyGeneration > 0) ? (keyGeneration - 1) : 0;
    const char* typePrefix = (keyType == 0) ? "application" : (keyType == 1 ? "ocean" : "system");

    char keyName[64];
    std::snprintf(keyName, sizeof(keyName), "key_area_key_%s_%02x", typePrefix, rev);

    if (!hasKey(keyName)) {
        outError = std::string("Ключи устарели: требуется ") + keyName;
        return false;
    }

    auto kak = getKey(keyName);
    Aes128 aes;
    aes.setKey(kak.data());
    // Индекс 2 (смещение 0x20) — стандартный CTR-ключ раздела NCA3
    aes.decryptBlock(encryptedKeyArea + 0x20, outSectionKey);
    return true;
}
