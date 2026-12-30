#pragma once
#include <cstdint>
#include <vector>
#include <string>

class Arm64StaticLifter {
public:
    static bool liftTextSectionToCppProject(
        const std::vector<uint8_t>& textBytes,
        uint64_t baseAddress,
        uint64_t titleId,
        const std::string& outputDir,
        std::string& outStats
    );

private:
    static std::string decodeAndEmitInstruction(uint32_t insn, uint64_t pc);
};
