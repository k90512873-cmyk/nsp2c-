#include "switch_formats.h"
#include "aes_crypto.h"
#include <unistd.h>
#include <cstring>
#include <fstream>
#include <filesystem>
#include <algorithm>

namespace fs = std::filesystem;

namespace {
#pragma pack(push, 1)
struct Pfs0Header {
    char magic[4];
    uint32_t fileCount;
    uint32_t stringTableSize;
    uint32_t reserved;
};

struct Pfs0FileEntryRaw {
    uint64_t dataOffset;
    uint64_t dataSize;
    uint32_t stringOffset;
    uint32_t reserved;
};

struct NcaFsEntry {
    uint32_t startOffsetBlocks; // в блоках по 0x200
    uint32_t endOffsetBlocks;
    uint32_t reserved[2];
};

struct NcaFsHeader {
    uint16_t version;
    uint8_t fsType;         // 0 = RomFS, 1 = PartitionFS (ExeFS)
    uint8_t hashType;
    uint8_t encryptionType; // 1 = None, 2 = XTS, 3 = CTR
    uint8_t padding[3];
    uint8_t hashSuperblock[0x138];
    uint64_t sectionCtrLow; // младшие 8 байт IV для CTR
    uint8_t reserved[0xB8];
};

struct NcaHeader {
    uint8_t rsaSig1[0x100];
    uint8_t rsaSig2[0x100];
    char magic[4]; // "NCA3"
    uint8_t distributionType;
    uint8_t contentType; // 0 = Program, 1 = Meta, 2 = Control, 3 = Manual, 4 = Data(DLC)
    uint8_t keyGenerationOld;
    uint8_t keyAreaEncryptionKeyIndex;
    uint64_t ncaSize;
    uint64_t titleId;
    uint32_t contentIndex;
    uint32_t sdkAddonVersion;
    uint8_t keyGeneration;
    uint8_t signatureKeyGeneration;
    uint8_t reserved[0xE];
    uint8_t rightsId[0x10];
    NcaFsEntry fsEntries[4];
    uint8_t fsHeaderHashes[4][0x20];
    uint8_t encryptedKeyArea[0x40];
    uint8_t padding[0xC0];
    NcaFsHeader fsHeaders[4];
};

struct NsoSegmentHeader {
    uint32_t fileOffset;
    uint32_t memoryOffset;
    uint32_t decompressedSize;
};

struct NsoHeader {
    char magic[4]; // "NSO0"
    uint32_t version;
    uint32_t reserved1;
    uint32_t flags; // bit 0: text compressed, bit 1: ro compressed, bit 2: data compressed
    NsoSegmentHeader textSeg;
    uint32_t moduleNameOffset;
    NsoSegmentHeader roSeg;
    uint32_t moduleNameSize;
    NsoSegmentHeader dataSeg;
    uint32_t bssSize;
    uint8_t moduleId[0x20];
    uint32_t textCompressedSize;
    uint32_t roCompressedSize;
    uint32_t dataCompressedSize;
};
#pragma pack(pop)

// Стандартная блочная декомпрессия LZ4 для секций NSO0
bool lz4DecompressBlock(const uint8_t* src, size_t srcLen, uint8_t* dst, size_t dstCapacity) {
    size_t ip = 0, op = 0;
    while (ip < srcLen) {
        uint8_t token = src[ip++];
        size_t literalLen = token >> 4;
        if (literalLen == 15) {
            uint8_t s;
            do {
                if (ip >= srcLen) return false;
                s = src[ip++];
                literalLen += s;
            } while (s == 255);
        }
        if (ip + literalLen > srcLen || op + literalLen > dstCapacity) return false;
        std::memcpy(dst + op, src + ip, literalLen);
        ip += literalLen;
        op += literalLen;

        if (ip >= srcLen) break;
        if (ip + 2 > srcLen) return false;
        uint16_t offset = static_cast<uint16_t>(src[ip] | (src[ip + 1] << 8));
        ip += 2;
        if (offset == 0 || offset > op) return false;

        size_t matchLen = (token & 0x0F) + 4;
        if ((token & 0x0F) == 15) {
            uint8_t s;
            do {
                if (ip >= srcLen) return false;
                s = src[ip++];
                matchLen += s;
            } while (s == 255);
        }
        if (op + matchLen > dstCapacity) return false;
        for (size_t i = 0; i < matchLen; ++i) {
            dst[op] = dst[op - offset];
            op++;
        }
    }
    return op == dstCapacity;
}
} // namespace

bool SwitchPackageParser::parsePfs0(int fd, std::vector<Pfs0Entry>& outEntries, uint64_t& outDataStart, std::string& outError) {
    Pfs0Header hdr{};
    if (pread(fd, &hdr, sizeof(hdr), 0) != sizeof(hdr)) {
        outError = "Не удалось прочитать заголовок файла";
        return false;
    }
    if (std::memcmp(hdr.magic, "PFS0", 4) != 0) {
        outError = "Неверная сигнатура контейнера (ожидался PFS0)";
        return false;
    }

    std::vector<Pfs0FileEntryRaw> rawEntries(hdr.fileCount);
    size_t entriesBytes = hdr.fileCount * sizeof(Pfs0FileEntryRaw);
    if (pread(fd, rawEntries.data(), entriesBytes, sizeof(Pfs0Header)) != static_cast<ssize_t>(entriesBytes)) {
        outError = "Повреждена таблица файлов PFS0";
        return false;
    }

    std::vector<char> strTable(hdr.stringTableSize + 1, 0);
    if (pread(fd, strTable.data(), hdr.stringTableSize, sizeof(Pfs0Header) + entriesBytes) != static_cast<ssize_t>(hdr.stringTableSize)) {
        outError = "Повреждена таблица имён PFS0";
        return false;
    }

    outDataStart = sizeof(Pfs0Header) + entriesBytes + hdr.stringTableSize;
    outEntries.clear();
    for (const auto& r : rawEntries) {
        Pfs0Entry e;
        e.name = (r.stringOffset < hdr.stringTableSize) ? &strTable[r.stringOffset] : "unknown";
        e.offset = outDataStart + r.dataOffset;
        e.size = r.dataSize;
        outEntries.push_back(std::move(e));
    }
    return true;
}

bool SwitchPackageParser::inspectNspPackage(int fd, const KeyStore& keys, std::string& outSummary) {
    std::vector<Pfs0Entry> entries;
    uint64_t dataStart = 0;
    std::string err;
    if (!parsePfs0(fd, entries, dataStart, err)) {
        outSummary = "EXTRA_FILE (" + err + ")";
        return false;
    }

    auto headerKey = keys.getKey("header_key");
    bool foundProgram = false;
    bool foundDataDlc = false;
    uint64_t detectedTid = 0;

    for (const auto& e : entries) {
        if (e.name.size() >= 4 && e.name.substr(e.name.size() - 4) == ".nca" && e.size >= 0xC00) {
            uint8_t ncaBuf[0xC00];
            if (pread(fd, ncaBuf, sizeof(ncaBuf), e.offset) == sizeof(ncaBuf)) {
                SwitchCrypto::decryptNcaXts(headerKey.data(), ncaBuf, sizeof(ncaBuf), 0);
                auto* nca = reinterpret_cast<const NcaHeader*>(ncaBuf);
                if (std::memcmp(nca->magic, "NCA3", 4) == 0 || std::memcmp(nca->magic, "NCA2", 4) == 0) {
                    detectedTid = nca->titleId;
                    if (nca->contentType == 0) foundProgram = true;
                    if (nca->contentType == 4) foundDataDlc = true;
                }
            }
        }
    }

    char tidHex[32];
    std::snprintf(tidHex, sizeof(tidHex), "%016llX", static_cast<unsigned long long>(detectedTid));

    if (foundProgram) {
        outSummary = std::string("BASE_PROGRAM [TitleID: ") + tidHex + "] (Готов к лифтингу)";
        return true;
    }
    if (foundDataDlc) {
        outSummary = std::string("DLC_PACKAGE [TitleID: ") + tidHex + "] (Дополнительный контент)";
        return true;
    }
    outSummary = std::string("UPDATE_OR_META [TitleID: ") + tidHex + "]";
    return true;
}

bool SwitchPackageParser::extractFromNsp(
    int fd,
    const KeyStore& keys,
    const std::string& romfsOutDir,
    ExtractedExeFs& outExeFs,
    std::string& outLog) {

    std::vector<Pfs0Entry> entries;
    uint64_t dataStart = 0;
    std::string err;
    if (!parsePfs0(fd, entries, dataStart, err)) {
        outLog += "Ошибка PFS0: " + err + "\n";
        return false;
    }

    auto headerKey = keys.getKey("header_key");
    fs::create_directories(romfsOutDir);

    for (const auto& e : entries) {
        if (e.name.size() < 4 || e.name.substr(e.name.size() - 4) != ".nca" || e.size < 0xC00) continue;

        uint8_t hdrBuf[0xC00];
        if (pread(fd, hdrBuf, sizeof(hdrBuf), e.offset) != sizeof(hdrBuf)) continue;
        SwitchCrypto::decryptNcaXts(headerKey.data(), hdrBuf, sizeof(hdrBuf), 0);

        auto* nca = reinterpret_cast<const NcaHeader*>(hdrBuf);
        if (std::memcmp(nca->magic, "NCA3", 4) != 0) continue;

        uint8_t keyGen = std::max(nca->keyGenerationOld, nca->keyGeneration);
        uint8_t sectionKey[16]{};
        if (!keys.deriveNcaSectionKey(nca->encryptedKeyArea, nca->keyAreaEncryptionKeyIndex, keyGen, sectionKey, err)) {
            outLog += "Пропуск " + e.name + ": " + err + "\n";
            continue;
        }

        for (int s = 0; s < 4; ++s) {
            uint64_t secStart = static_cast<uint64_t>(nca->fsEntries[s].startOffsetBlocks) * 0x200;
            uint64_t secEnd = static_cast<uint64_t>(nca->fsEntries[s].endOffsetBlocks) * 0x200;
            if (secEnd <= secStart) continue;

            uint64_t secSize = secEnd - secStart;
            const auto& fsHdr = nca->fsHeaders[s];

            // ExeFS (PartitionFS) внутри программного NCA -> достаём main.nso
            if (nca->contentType == 0 && fsHdr.fsType == 1) {
                uint8_t iv[16]{};
                uint64_t ctrVal = fsHdr.sectionCtrLow;
                for (int b = 0; b < 8; ++b) iv[7 - b] = static_cast<uint8_t>((ctrVal >> (b * 8)) & 0xFF);

                size_t probeSize = std::min<uint64_t>(secSize, 0x10000);
                std::vector<uint8_t> exefsProbe(probeSize);
                pread(fd, exefsProbe.data(), probeSize, e.offset + secStart);
                if (fsHdr.encryptionType == 3) {
                    SwitchCrypto::decryptNcaCtr(sectionKey, iv, exefsProbe.data(), probeSize, secStart);
                }

                if (std::memcmp(exefsProbe.data(), "PFS0", 4) == 0) {
                    auto* subPfs = reinterpret_cast<const Pfs0Header*>(exefsProbe.data());
                    auto* subEntries = reinterpret_cast<const Pfs0FileEntryRaw*>(exefsProbe.data() + sizeof(Pfs0Header));
                    const char* subNames = reinterpret_cast<const char*>(exefsProbe.data() + sizeof(Pfs0Header) + subPfs->fileCount * sizeof(Pfs0FileEntryRaw));
                    uint64_t subDataBase = sizeof(Pfs0Header) + subPfs->fileCount * sizeof(Pfs0FileEntryRaw) + subPfs->stringTableSize;

                    for (uint32_t f = 0; f < subPfs->fileCount; ++f) {
                        std::string fname = &subNames[subEntries[f].stringOffset];
                        if (fname == "main") {
                            outExeFs.mainNso.resize(subEntries[f].dataSize);
                            uint64_t absOffset = secStart + subDataBase + subEntries[f].dataOffset;
                            pread(fd, outExeFs.mainNso.data(), subEntries[f].dataSize, e.offset + absOffset);
                            if (fsHdr.encryptionType == 3) {
                                SwitchCrypto::decryptNcaCtr(sectionKey, iv, outExeFs.mainNso.data(), outExeFs.mainNso.size(), absOffset);
                            }
                            outExeFs.titleId = nca->titleId;
                            outLog += "Извлечён бинарный образ ExeFS/main (" + std::to_string(outExeFs.mainNso.size()) + " байт)\n";
                        }
                    }
                }
            }
            // RomFS -> сохраняем расшифрованный образ ресурсов для Android Asset Bridge
            else if (fsHdr.fsType == 0) {
                char outName[256];
                std::snprintf(outName, sizeof(outName), "%s/romfs_%016llX_sec%d.bin",
                              romfsOutDir.c_str(), static_cast<unsigned long long>(nca->titleId), s);
                std::ofstream outBin(outName, std::ios::binary);

                uint8_t iv[16]{};
                uint64_t ctrVal = fsHdr.sectionCtrLow;
                for (int b = 0; b < 8; ++b) iv[7 - b] = static_cast<uint8_t>((ctrVal >> (b * 8)) & 0xFF);

                constexpr size_t CHUNK = 4 * 1024 * 1024; // 4 МБ буфер
                std::vector<uint8_t> buf(CHUNK);
                uint64_t done = 0;
                while (done < secSize) {
                    size_t toRead = std::min<uint64_t>(CHUNK, secSize - done);
                    pread(fd, buf.data(), toRead, e.offset + secStart + done);
                    if (fsHdr.encryptionType == 3) {
                        SwitchCrypto::decryptNcaCtr(sectionKey, iv, buf.data(), toRead, secStart + done);
                    }
                    outBin.write(reinterpret_cast<const char*>(buf.data()), toRead);
                    done += toRead;
                }
                outLog += "Извлечён раздел RomFS -> " + std::string(outName) + "\n";
            }
        }
    }
    return !outExeFs.mainNso.empty();
}

bool SwitchPackageParser::decompressNsoToFlatImage(
    const std::vector<uint8_t>& nsoData,
    std::vector<uint8_t>& outTextSection,
    uint64_t& outTextBaseAddr,
    std::string& outError) {

    if (nsoData.size() < sizeof(NsoHeader)) {
        outError = "Файл main слишком мал для заголовка NSO0";
        return false;
    }
    const auto* hdr = reinterpret_cast<const NsoHeader*>(nsoData.data());
    if (std::memcmp(hdr->magic, "NSO0", 4) != 0) {
        outError = "Неверная сигнатура исполняемого файла (ожидался NSO0)";
        return false;
    }

    outTextBaseAddr = 0x7100000000ULL + hdr->textSeg.memoryOffset;
    outTextSection.resize(hdr->textSeg.decompressedSize);

    if (hdr->flags & 0x1) { // Секция .text сжата LZ4
        if (!lz4DecompressBlock(
                nsoData.data() + hdr->textSeg.fileOffset,
                hdr->textCompressedSize,
                outTextSection.data(),
                hdr->textSeg.decompressedSize)) {
            outError = "Ошибка декомпрессии LZ4 секции .text NSO0";
            return false;
        }
    } else {
        std::memcpy(outTextSection.data(), nsoData.data() + hdr->textSeg.fileOffset, hdr->textSeg.decompressedSize);
    }
    return true;
}
