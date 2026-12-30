#pragma once
#include "key_store.h"
#include <string>
#include <vector>
#include <cstdint>

struct Pfs0Entry {
    std::string name;
    uint64_t offset;
    uint64_t size;
};

struct ExtractedExeFs {
    std::vector<uint8_t> mainNso;
    std::vector<uint8_t> npdm;
    uint64_t titleId = 0;
    uint8_t contentType = 0; // 0=Program, 1=Meta, 2=Control, 3=Manual, 4=Data(DLC), 5=PublicData
};

class SwitchPackageParser {
public:
    static bool parsePfs0(int fd, std::vector<Pfs0Entry>& outEntries, uint64_t& outDataStart, std::string& outError);

    static bool inspectNspPackage(int fd, const KeyStore& keys, std::string& outSummary);

    static bool extractFromNsp(
        int fd,
        const KeyStore& keys,
        const std::string& romfsOutDir,
        ExtractedExeFs& outExeFs,
        std::string& outLog
    );

    // Декомпрессия LZ4 секций заголовка NSO0
    static bool decompressNsoToFlatImage(
        const std::vector<uint8_t>& nsoData,
        std::vector<uint8_t>& outTextSection,
        uint64_t& outTextBaseAddr,
        std::string& outError
    );
};
