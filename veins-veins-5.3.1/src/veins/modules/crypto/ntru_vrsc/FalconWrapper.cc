//
// NTRU-VRSC: Falcon Signature Wrapper Implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "FalconWrapper.h"
#include "falcon/include/falcon.hpp"
#include <cstring>
#include <stdexcept>

namespace veins {

// ============================================================================
// Falcon-512
// ============================================================================

int FalconWrapper::falcon512_keygen(uint8_t* pk, uint8_t* sk) {
    if (!pk || !sk) return -1;

    try {
        // 调用Falcon模板接口
        falcon::keygen<512>(pk, sk);
        return 0;
    } catch (...) {
        return -1;
    }
}

int FalconWrapper::falcon512_sign(
    uint8_t* sig,
    size_t* siglen,
    const uint8_t* msg,
    size_t mlen,
    const uint8_t* sk)
{
    if (!sig || !siglen || !msg || !sk) return -1;

    try {
        // Falcon-512 user-friendly signing API:
        //   bool sign(skey, msg, mlen, sig)
        if (!falcon::sign<512>(sk, msg, mlen, sig)) {
            return -1;
        }

        // Falcon-512签名固定长度666字节
        *siglen = FALCON512_SIG_SIZE;
        return 0;
    } catch (...) {
        return -1;
    }
}

int FalconWrapper::falcon512_verify(
    const uint8_t* sig,
    size_t siglen,
    const uint8_t* msg,
    size_t mlen,
    const uint8_t* pk)
{
    if (!sig || !msg || !pk) return -1;
    if (siglen != FALCON512_SIG_SIZE) return -1;

    try {
        // Falcon验证
        bool valid = falcon::verify<512>(pk, msg, mlen, const_cast<uint8_t*>(sig));
        return valid ? 0 : -1;
    } catch (...) {
        return -1;
    }
}

// ============================================================================
// Falcon-1024
// ============================================================================

int FalconWrapper::falcon1024_keygen(uint8_t* pk, uint8_t* sk) {
    if (!pk || !sk) return -1;

    try {
        falcon::keygen<1024>(pk, sk);
        return 0;
    } catch (...) {
        return -1;
    }
}

int FalconWrapper::falcon1024_sign(
    uint8_t* sig,
    size_t* siglen,
    const uint8_t* msg,
    size_t mlen,
    const uint8_t* sk)
{
    if (!sig || !siglen || !msg || !sk) return -1;

    try {
        // Falcon-1024 user-friendly signing API:
        //   bool sign(skey, msg, mlen, sig)
        if (!falcon::sign<1024>(sk, msg, mlen, sig)) {
            return -1;
        }

        *siglen = FALCON1024_SIG_SIZE;
        return 0;
    } catch (...) {
        return -1;
    }
}

int FalconWrapper::falcon1024_verify(
    const uint8_t* sig,
    size_t siglen,
    const uint8_t* msg,
    size_t mlen,
    const uint8_t* pk)
{
    if (!sig || !msg || !pk) return -1;
    if (siglen != FALCON1024_SIG_SIZE) return -1;

    try {
        bool valid = falcon::verify<1024>(pk, msg, mlen, const_cast<uint8_t*>(sig));
        return valid ? 0 : -1;
    } catch (...) {
        return -1;
    }
}

// ============================================================================
// 便捷接口 (Vector版本)
// ============================================================================

std::pair<std::vector<uint8_t>, std::vector<uint8_t>>
FalconWrapper::keygen512()
{
    std::vector<uint8_t> pk(FALCON512_PK_SIZE);
    std::vector<uint8_t> sk(FALCON512_SK_SIZE);

    int ret = falcon512_keygen(pk.data(), sk.data());
    if (ret != 0) {
        throw std::runtime_error("Falcon-512 key generation failed");
    }

    return {pk, sk};
}

std::vector<uint8_t> FalconWrapper::sign512(
    const std::vector<uint8_t>& message,
    const std::vector<uint8_t>& sk)
{
    if (sk.size() != FALCON512_SK_SIZE) {
        throw std::invalid_argument("Invalid secret key size");
    }

    std::vector<uint8_t> sig(FALCON512_SIG_SIZE);
    size_t siglen = 0;

    int ret = falcon512_sign(
        sig.data(), &siglen,
        message.data(), message.size(),
        sk.data()
    );

    if (ret != 0) {
        throw std::runtime_error("Falcon-512 signing failed");
    }

    sig.resize(siglen);
    return sig;
}

bool FalconWrapper::verify512(
    const std::vector<uint8_t>& signature,
    const std::vector<uint8_t>& message,
    const std::vector<uint8_t>& pk)
{
    if (pk.size() != FALCON512_PK_SIZE) {
        throw std::invalid_argument("Invalid public key size");
    }

    int ret = falcon512_verify(
        signature.data(), signature.size(),
        message.data(), message.size(),
        pk.data()
    );

    return (ret == 0);
}

} // namespace veins
