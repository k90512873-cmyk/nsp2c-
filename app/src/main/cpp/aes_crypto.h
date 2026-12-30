#pragma once
#include <cstdint>
#include <cstddef>
#include <array>
#include <vector>

class Aes128 {
public:
    void setKey(const uint8_t key[16]);
    void encryptBlock(const uint8_t in[16], uint8_t out[16]) const;
    void decryptBlock(const uint8_t in[16], uint8_t out[16]) const;

private:
    uint32_t rk_enc[44]{};
    uint32_t rk_dec[44]{};
};

class SwitchCrypto {
public:
    // Расшифровка заголовка NCA3 (AES-128-XTS с размером сектора 0x200)
    static void decryptNcaXts(
        const uint8_t headerKey[32],
        uint8_t* data,
        size_t size,
        uint64_t startSector = 0
    );

    // Расшифровка разделов ExeFS / RomFS внутри NCA (AES-128-CTR)
    static void decryptNcaCtr(
        const uint8_t key[16],
        const uint8_t iv[16],
        uint8_t* data,
        size_t size,
        uint64_t fileOffset
    );
};
