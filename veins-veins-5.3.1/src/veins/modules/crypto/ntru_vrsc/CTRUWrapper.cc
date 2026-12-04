//
// NTRU-VRSC: CTRU-KEM Wrapper Implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "CTRUWrapper.h"
#include <stdexcept>

// 引入CTRU参考实现
extern "C" {
#include "ctru/kem.h"
#include "ctru/params.h"
}

namespace veins {

void CTRU_KEM::validateParams(
    const std::vector<uint8_t>& data,
    size_t expected_size,
    const char* name)
{
    if (data.size() != expected_size) {
        throw std::invalid_argument(
            std::string(name) + " must be " + std::to_string(expected_size) + " bytes"
        );
    }
}

std::pair<std::vector<uint8_t>, std::vector<uint8_t>> CTRU_KEM::keygen()
{
    std::vector<uint8_t> pk(CTRU_KEM_PUBLICKEYBYTES);
    std::vector<uint8_t> sk(CTRU_KEM_SECRETKEYBYTES);

    int ret = crypto_kem_keygen(pk.data(), sk.data());
    if (ret != 0) {
        throw std::runtime_error("CTRU KEM key generation failed");
    }

    return {pk, sk};
}

std::pair<std::vector<uint8_t>, std::vector<uint8_t>> CTRU_KEM::encaps(
    const std::vector<uint8_t>& pk)
{
    validateParams(pk, CTRU_KEM_PUBLICKEYBYTES, "Public key");

    std::vector<uint8_t> ct(CTRU_KEM_CIPHERTEXTBYTES);
    std::vector<uint8_t> ss(CTRU_SHAREDKEYBYTES);

    int ret = crypto_kem_encaps(ct.data(), ss.data(), pk.data());
    if (ret != 0) {
        throw std::runtime_error("CTRU KEM encapsulation failed");
    }

    return {ct, ss};
}

std::vector<uint8_t> CTRU_KEM::decaps(
    const std::vector<uint8_t>& sk,
    const std::vector<uint8_t>& ct)
{
    validateParams(sk, CTRU_KEM_SECRETKEYBYTES, "Secret key");
    validateParams(ct, CTRU_KEM_CIPHERTEXTBYTES, "Ciphertext");

    std::vector<uint8_t> ss(CTRU_SHAREDKEYBYTES);

    int ret = crypto_kem_decaps(ss.data(), ct.data(), sk.data());
    if (ret != 0) {
        throw std::runtime_error("CTRU KEM decapsulation failed (tag verification failed)");
    }

    return ss;
}

} // namespace veins
