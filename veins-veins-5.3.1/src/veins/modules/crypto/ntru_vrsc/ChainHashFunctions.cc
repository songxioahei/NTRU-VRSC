//
// NTRU-VRSC: Enhanced Hash Functions Implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "ChainHashFunctions.h"
#include "sha3/shake256.hpp"
#include <stdexcept>

namespace veins {

// ============================================================================
// H_tgt: HashToPoint with 5q rejection sampling
// ============================================================================

Polynomial HashToPoint(const std::vector<uint8_t>& input, int32_t n, int32_t q, size_t* wordsUsed) {
    // 5q rejection rule: 逐16bit抽取，>=5q丢弃，取mod q
    const uint32_t threshold = 5 * static_cast<uint32_t>(q);  // 5*12289 = 61445

    shake256::shake256_t hasher;

    // 域分离前缀 "TGT"
    const char domain[] = "TGT";
    hasher.absorb(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(domain), 3));

    // 吸收输入
    hasher.absorb(std::span<const uint8_t>(input.data(), input.size()));
    hasher.finalize();

    Polynomial result(n, q);
    size_t words = 0;

    // 5q拒绝采样
    for (int32_t i = 0; i < n; ) {
        uint8_t buf[2];
        hasher.squeeze(std::span<uint8_t>(buf, 2));
        words++;

        // 大端序：高字节在前
        uint16_t val = (static_cast<uint16_t>(buf[0]) << 8) | buf[1];

        if (val < threshold) {
            result[i] = static_cast<int32_t>(val % q);
            i++;
        }
        // 否则丢弃，继续抽取
    }

    if (wordsUsed) {
        *wordsUsed = words;
    }

    return result;
}

// ============================================================================
// H_chn: Chain hash (2λ = 32 bytes)
// ============================================================================

std::vector<uint8_t> H_chain(const std::vector<uint8_t>& input) {
    shake256::shake256_t hasher;

    // 域分离前缀 "CHN"
    const char domain[] = "CHN";
    hasher.absorb(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(domain), 3));

    // 吸收输入
    hasher.absorb(std::span<const uint8_t>(input.data(), input.size()));
    hasher.finalize();

    // 输出32字节 (2λ = 256 bits)
    std::vector<uint8_t> output(32);
    hasher.squeeze(std::span<uint8_t>(output.data(), output.size()));

    return output;
}

// ============================================================================
// UniformRq: Uniform sampling with 5q rejection
// ============================================================================

Polynomial UniformRq(const std::vector<uint8_t>& seed, int32_t n, int32_t q) {
    const uint32_t threshold = 5 * static_cast<uint32_t>(q);

    shake256::shake256_t hasher;

    // 域分离前缀 "UNI"
    const char domain[] = "UNI";
    hasher.absorb(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(domain), 3));

    // 吸收种子
    hasher.absorb(std::span<const uint8_t>(seed.data(), seed.size()));
    hasher.finalize();

    Polynomial result(n, q);

    // 5q拒绝采样 (与HashToPoint相同逻辑)
    for (int32_t i = 0; i < n; ) {
        uint8_t buf[2];
        hasher.squeeze(std::span<uint8_t>(buf, 2));

        uint16_t val = (static_cast<uint16_t>(buf[0]) << 8) | buf[1];

        if (val < threshold) {
            result[i] = static_cast<int32_t>(val % q);
            i++;
        }
    }

    return result;
}

// ============================================================================
// Parameter Digest
// ============================================================================

std::vector<uint8_t> ComputeParamDigest(const std::vector<uint8_t>& params_encoded) {
    if (params_encoded.size() != 62) {
        throw std::invalid_argument("params_encoded must be exactly 62 bytes");
    }

    shake256::shake256_t hasher;
    hasher.absorb(std::span<const uint8_t>(params_encoded.data(), params_encoded.size()));
    hasher.finalize();

    // 输出32字节 pp_ver
    std::vector<uint8_t> digest(32);
    hasher.squeeze(std::span<uint8_t>(digest.data(), digest.size()));

    return digest;
}

} // namespace veins
