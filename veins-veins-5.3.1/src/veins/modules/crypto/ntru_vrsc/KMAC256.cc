//
// NTRU-VRSC: KMAC256 Implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "KMAC256.h"
#include <stdexcept>
#include <cstring>

// 使用Falcon的SHAKE256实现
#include "sha3/shake256.hpp"

namespace veins {

// ============================================================================
// NIST Encoding Functions (SP 800-185)
// ============================================================================

std::vector<uint8_t> KMAC256::left_encode(size_t value) {
    std::vector<uint8_t> result;

    // 计算需要的字节数
    size_t n = 0;
    size_t temp = value;
    do {
        n++;
        temp >>= 8;
    } while (temp > 0);

    // left_encode(x) = len(x) || x
    result.push_back(static_cast<uint8_t>(n));

    // 大端序编码
    for (int i = n - 1; i >= 0; i--) {
        result.push_back(static_cast<uint8_t>((value >> (8 * i)) & 0xFF));
    }

    return result;
}

std::vector<uint8_t> KMAC256::right_encode(size_t value) {
    std::vector<uint8_t> result;

    // 计算需要的字节数
    size_t n = 0;
    size_t temp = value;
    do {
        n++;
        temp >>= 8;
    } while (temp > 0);

    // right_encode(x) = x || len(x)
    // 大端序编码
    for (int i = n - 1; i >= 0; i--) {
        result.push_back(static_cast<uint8_t>((value >> (8 * i)) & 0xFF));
    }

    result.push_back(static_cast<uint8_t>(n));

    return result;
}

std::vector<uint8_t> KMAC256::encode_string(const std::vector<uint8_t>& s) {
    // encode_string(S) = left_encode(len(S)) || S
    auto encoded = left_encode(s.size() * 8);  // 长度以比特为单位
    encoded.insert(encoded.end(), s.begin(), s.end());
    return encoded;
}

std::vector<uint8_t> KMAC256::bytepad(const std::vector<uint8_t>& x, size_t w) {
    // bytepad(X, w) = left_encode(w) || X || 0x00...
    // 填充到w的倍数

    auto result = left_encode(w);
    result.insert(result.end(), x.begin(), x.end());

    // 填充到w字节边界
    size_t pad_len = w - (result.size() % w);
    if (pad_len != w) {
        result.resize(result.size() + pad_len, 0x00);
    }

    return result;
}

// ============================================================================
// KMAC256 Main Implementation
// ============================================================================

std::vector<uint8_t> KMAC256::compute(
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& data,
    size_t output_len,
    const std::string& customization)
{
    return compute(key.data(), key.size(),
                   data.data(), data.size(),
                   output_len, customization);
}

std::vector<uint8_t> KMAC256::compute(
    const uint8_t* key, size_t key_len,
    const uint8_t* data, size_t data_len,
    size_t output_len,
    const std::string& customization)
{
    // KMAC256(K, X, L, S) = cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L, "KMAC", S)

    constexpr size_t RATE_BYTES = 136;  // SHAKE256 rate = 1088 bits = 136 bytes

    // 1. 构造 bytepad(encode_string(K), 136)
    std::vector<uint8_t> key_vec(key, key + key_len);
    auto encoded_key = encode_string(key_vec);
    auto padded_key = bytepad(encoded_key, RATE_BYTES);

    // 2. 构造 right_encode(L)，L以比特为单位
    auto encoded_len = right_encode(output_len * 8);

    // 3. 构造域分离前缀: "KMAC" || customization
    std::string domain = "KMAC";
    domain += customization;

    // 4. 使用SHAKE256 (cSHAKE256的基础)
    shake256::shake256_t hasher;

    // 域分离：先absorb域前缀
    std::vector<uint8_t> domain_bytes(domain.begin(), domain.end());
    hasher.absorb(std::span<const uint8_t>(domain_bytes.data(), domain_bytes.size()));

    // 吸收 bytepad(encode_string(K), 136)
    hasher.absorb(std::span<const uint8_t>(padded_key.data(), padded_key.size()));

    // 吸收数据 X
    hasher.absorb(std::span<const uint8_t>(data, data_len));

    // 吸收 right_encode(L)
    hasher.absorb(std::span<const uint8_t>(encoded_len.data(), encoded_len.size()));

    // 终结
    hasher.finalize();

    // 5. 挤出输出
    std::vector<uint8_t> output(output_len);
    hasher.squeeze(std::span<uint8_t>(output.data(), output.size()));

    return output;
}

} // namespace veins
