#include "arm64_lifter.h"
#include <fstream>
#include <cstdio>
#include <filesystem>
#include <unordered_set>

namespace fs = std::filesystem;

namespace {
inline int64_t signExtend(uint64_t val, int bits) {
    uint64_t shift = 64 - bits;
    return static_cast<int64_t>(val << shift) >> shift;
}
} // namespace

std::string Arm64StaticLifter::decodeAndEmitInstruction(uint32_t insn, uint64_t pc) {
    char line[256];

    // NOP
    if (insn == 0xD503201F) {
        return "    // NOP\n";
    }

    // RET (Xn)
    if ((insn & 0xFFFFFC1F) == 0xD65F0000) {
        uint32_t rn = (insn >> 5) & 0x1F;
        std::snprintf(line, sizeof(line), "    ctx.pc = ctx.x[%u]; return;\n", rn);
        return line;
    }

    // B (Unconditional branch imm26)
    if ((insn & 0xFC000000) == 0x14000000) {
        int64_t imm26 = signExtend(insn & 0x03FFFFFF, 26) * 4;
        uint64_t target = pc + imm26;
        std::snprintf(line, sizeof(line), "    goto label_%012llX;\n", static_cast<unsigned long long>(target));
        return line;
    }

    // BL (Branch with Link -> вызов подпрограммы)
    if ((insn & 0xFC000000) == 0x94000000) {
        int64_t imm26 = signExtend(insn & 0x03FFFFFF, 26) * 4;
        uint64_t target = pc + imm26;
        std::snprintf(line, sizeof(line),
                      "    ctx.x[30] = 0x%012llXULL; sub_%012llX(ctx, mem);\n",
                      static_cast<unsigned long long>(pc + 4),
                      static_cast<unsigned long long>(target));
        return line;
    }

    // B.cond (Conditional branch imm19)
    if ((insn & 0xFF000010) == 0x54000000) {
        int64_t imm19 = signExtend((insn >> 5) & 0x7FFFF, 19) * 4;
        uint32_t cond = insn & 0xF;
        uint64_t target = pc + imm19;
        std::snprintf(line, sizeof(line),
                      "    if (evalCond(ctx, %u)) goto label_%012llX;\n",
                      cond, static_cast<unsigned long long>(target));
        return line;
    }

    // CBZ / CBNZ (64-bit / 32-bit)
    if ((insn & 0x7E000000) == 0x34000000) {
        bool is64 = (insn >> 31) & 1;
        bool isNz = (insn >> 24) & 1;
        int64_t imm19 = signExtend((insn >> 5) & 0x7FFFF, 19) * 4;
        uint32_t rt = insn & 0x1F;
        uint64_t target = pc + imm19;
        const char* mask = is64 ? "" : " & 0xFFFFFFFFULL";
        const char* op = isNz ? "!=" : "==";
        std::snprintf(line, sizeof(line),
                      "    if ((ctx.x[%u]%s) %s 0) goto label_%012llX;\n",
                      rt, mask, op, static_cast<unsigned long long>(target));
        return line;
    }

    // ADD / SUB (immediate 64-bit)
    if ((insn & 0x7F800000) == 0x11000000 || (insn & 0x7F800000) == 0x51000000) {
        bool isSub = (insn >> 30) & 1;
        uint32_t shift = (insn >> 22) & 1;
        uint32_t imm12 = ((insn >> 10) & 0xFFF) << (shift ? 12 : 0);
        uint32_t rn = (insn >> 5) & 0x1F;
        uint32_t rd = insn & 0x1F;
        std::snprintf(line, sizeof(line),
                      "    ctx.x[%u] = ctx.x[%u] %c 0x%XULL;\n",
                      rd, rn, isSub ? '-' : '+', imm12);
        return line;
    }

    // MOVZ (64-bit)
    if ((insn & 0xFF800000) == 0xD2800000) {
        uint32_t hw = (insn >> 21) & 0x3;
        uint64_t imm16 = (insn >> 5) & 0xFFFF;
        uint32_t rd = insn & 0x1F;
        std::snprintf(line, sizeof(line),
                      "    ctx.x[%u] = 0x%llXULL;\n",
                      rd, static_cast<unsigned long long>(imm16 << (hw * 16)));
        return line;
    }

    // ADRP (Page address)
    if ((insn & 0x9F000000) == 0x90000000) {
        uint32_t rd = insn & 0x1F;
        uint64_t immlo = (insn >> 29) & 0x3;
        uint64_t immhi = (insn >> 5) & 0x7FFFF;
        int64_t imm = signExtend((immhi << 2) | immlo, 21) << 12;
        uint64_t page = (pc & ~0xFFFULL) + imm;
        std::snprintf(line, sizeof(line),
                      "    ctx.x[%u] = 0x%012llXULL;\n",
                      rd, static_cast<unsigned long long>(page));
        return line;
    }

    // LDR / STR (64-bit unsigned offset)
    if ((insn & 0xFFC00000) == 0xF9400000 || (insn & 0xFFC00000) == 0xF9000000) {
        bool isLoad = (insn >> 22) & 1;
        uint32_t imm12 = ((insn >> 10) & 0xFFF) * 8;
        uint32_t rn = (insn >> 5) & 0x1F;
        uint32_t rt = insn & 0x1F;
        if (isLoad) {
            std::snprintf(line, sizeof(line),
                          "    ctx.x[%u] = memRead64(mem, ctx.x[%u] + 0x%X);\n", rt, rn, imm12);
        } else {
            std::snprintf(line, sizeof(line),
                          "    memWrite64(mem, ctx.x[%u] + 0x%X, ctx.x[%u]);\n", rn, imm12, rt);
        }
        return line;
    }

    // SVC (Horizon OS Supervisor Call -> HLE мосты ядра Switch)
    if ((insn & 0xFFE0001F) == 0xD4000001) {
        uint32_t svcId = (insn >> 5) & 0xFFFF;
        std::snprintf(line, sizeof(line), "    horizonHandleSvc(ctx, mem, 0x%X);\n", svcId);
        return line;
    }

    // Fallback для редких SIMD/NEON и системных инструкций
    std::snprintf(line, sizeof(line),
                  "    execFallbackArm64(ctx, mem, 0x%012llXULL, 0x%08X);\n",
                  static_cast<unsigned long long>(pc), insn);
    return line;
}

bool Arm64StaticLifter::liftTextSectionToCppProject(
    const std::vector<uint8_t>& textBytes,
    uint64_t baseAddress,
    uint64_t titleId,
    const std::string& outputDir,
    std::string& outStats) {

    fs::create_directories(outputDir + "/src");

    // 1. Генерируем заголовок среды выполнения Horizon OS + CPU контекста
    std::ofstream hdr(outputDir + "/src/horizon_runtime.h");
    hdr << "#pragma once\n"
        << "#include <cstdint>\n"
        << "#include <vector>\n\n"
        << "struct CpuContext {\n"
        << "    uint64_t x[32]{}; // x[31] = SP / XZR\n"
        << "    uint64_t pc = 0;\n"
        << "    bool n = false, z = false, c = false, v = false;\n"
        << "};\n\n"
        << "uint64_t memRead64(std::vector<uint8_t>& mem, uint64_t addr);\n"
        << "void memWrite64(std::vector<uint8_t>& mem, uint64_t addr, uint64_t val);\n"
        << "bool evalCond(const CpuContext& ctx, uint32_t cond);\n"
        << "void horizonHandleSvc(CpuContext& ctx, std::vector<uint8_t>& mem, uint32_t svcId);\n"
        << "void execFallbackArm64(CpuContext& ctx, std::vector<uint8_t>& mem, uint64_t pc, uint32_t insn);\n";
    hdr.close();

    // 2. Первый проход: собираем точки входа подпрограмм (BL targets)
    size_t totalInsns = textBytes.size() / 4;
    const auto* code = reinterpret_cast<const uint32_t*>(textBytes.data());
    std::unordered_set<uint64_t> subEntries;
    subEntries.insert(baseAddress);

    for (size_t i = 0; i < totalInsns; ++i) {
        uint32_t insn = code[i];
        uint64_t pc = baseAddress + i * 4;
        if ((insn & 0xFC000000) == 0x94000000) { // BL
            int64_t imm26 = signExtend(insn & 0x03FFFFFF, 26) * 4;
            uint64_t target = pc + imm26;
            if (target >= baseAddress && target < baseAddress + textBytes.size()) {
                subEntries.insert(target);
            }
        }
    }

    // 3. Второй проход: генерация C++ файла с функциями игры
    std::ofstream cpp(outputDir + "/src/recompiled_game.cpp");
    cpp << "#include \"horizon_runtime.h\"\n\n";

    for (uint64_t addr : subEntries) {
        char decl[128];
        std::snprintf(decl, sizeof(decl), "void sub_%012llX(CpuContext& ctx, std::vector<uint8_t>& mem);\n",
                      static_cast<unsigned long long>(addr));
        cpp << decl;
    }
    cpp << "\n";

    bool inFunc = false;
    for (size_t i = 0; i < totalInsns; ++i) {
        uint64_t pc = baseAddress + i * 4;
        uint32_t insn = code[i];

        if (subEntries.count(pc)) {
            if (inFunc) cpp << "}\n\n";
            char funcHdr[128];
            std::snprintf(funcHdr, sizeof(funcHdr),
                          "void sub_%012llX(CpuContext& ctx, std::vector<uint8_t>& mem) {\n",
                          static_cast<unsigned long long>(pc));
            cpp << funcHdr;
            inFunc = true;
        }

        char lbl[64];
        std::snprintf(lbl, sizeof(lbl), "label_%012llX:\n", static_cast<unsigned long long>(pc));
        cpp << lbl << decodeAndEmitInstruction(insn, pc);
    }
    if (inFunc) cpp << "}\n";
    cpp.close();

    // 4. Генерируем CMakeLists.txt для сгенерированного C++ проекта
    std::ofstream cmake(outputDir + "/CMakeLists.txt");
    cmake << "cmake_minimum_required(VERSION 3.22)\n"
          << "project(recompiled_switch_title)\n"
          << "set(CMAKE_CXX_STANDARD 20)\n"
          << "add_library(game_recomp SHARED src/recompiled_game.cpp)\n";
    cmake.close();

    char statsBuf[256];
    std::snprintf(statsBuf, sizeof(statsBuf),
                  "TitleID: %016llX\nТранслировано инструкций ARM64: %zu\nВыделено подпрограмм C++: %zu\nПуть проекта: %s",
                  static_cast<unsigned long long>(titleId),
                  totalInsns,
                  subEntries.size(),
                  outputDir.c_str());
    outStats = statsBuf;
    return true;
}
