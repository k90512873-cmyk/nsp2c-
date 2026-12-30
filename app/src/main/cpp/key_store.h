#pragma once
#include <string>
#include <unordered_map>
#include <vector>
#include <cstdint>

class KeyStore {
public:
    bool loadFromDirectory(const std::string& dirPath, std::string& outError);
    bool hasKey(const std::string& name) const;
    std::vector<uint8_t> getKey(const std::string& name) const;

    // Извлекает 16-байтный ключ раздела NCA по поколению ключа
    bool deriveNcaSectionKey(
        const uint8_t encryptedKeyArea[0x40],
        uint8_t keyType,
        uint8_t keyGeneration,
        uint8_t outSectionKey[16],
        std::string& outError
    ) const;

private:
    std::unordered_map<std::string, std::vector<uint8_t>> keys_;
    void parseKeyFile(const std::string& filePath);
};
