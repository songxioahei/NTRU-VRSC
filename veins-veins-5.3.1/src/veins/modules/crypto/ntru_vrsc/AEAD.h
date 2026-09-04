//
// NTRU-VRSC: AES-256-GCM AEAD Wrapper
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include <vector>
#include <cstdint>
#include <stdexcept>

namespace veins {

/**
 * @brief AES-256-GCM AEAD Encryption/Decryption
 *
 * 使用OpenSSL EVP接口实现AES-256-GCM。
 *
 * 密文格式: ciphertext || tag (16字节tag追加在密文末尾)
 *
 * 参数要求:
 * - key: 32字节（256位）
 * - nonce: 12字节（96位，推荐长度）
 * - tag: 16字节（128位，GCM默认）
 *
 * 使用场景（方案构造.md §3.2）:
 * - 加密明文 P = (m || π)
 * - 认证附加数据 AD = (len||L || ts || T || v || pp_ver)
 * - 密钥 μ 来自 CTRU-KEM
 * - nonce = H("NONCE" || c_kem)[0..11]
 */
class AEAD {
public:
    /**
     * @brief AES-256-GCM 加密
     *
     * @param key 256位密钥（32字节）
     * @param nonce 96位随机数（12字节）
     * @param plaintext 明文数据
     * @param aad 附加认证数据（不加密，仅认证）
     * @return 密文 || tag（tag为16字节，追加在末尾）
     * @throws std::runtime_error 如果加密失败
     */
    static std::vector<uint8_t> encrypt(
        const std::vector<uint8_t>& key,
        const std::vector<uint8_t>& nonce,
        const std::vector<uint8_t>& plaintext,
        const std::vector<uint8_t>& aad
    );

    /**
     * @brief AES-256-GCM 解密
     *
     * @param key 256位密钥（32字节）
     * @param nonce 96位随机数（12字节）
     * @param ciphertext_with_tag 密文+tag（最后16字节为tag）
     * @param aad 附加认证数据（必须与加密时一致）
     * @return 明文数据
     * @throws std::runtime_error 如果解密或认证失败
     */
    static std::vector<uint8_t> decrypt(
        const std::vector<uint8_t>& key,
        const std::vector<uint8_t>& nonce,
        const std::vector<uint8_t>& ciphertext_with_tag,
        const std::vector<uint8_t>& aad
    );

    // 常量
    static constexpr size_t KEY_SIZE = 32;    // AES-256: 32字节
    static constexpr size_t NONCE_SIZE = 12;  // GCM推荐: 12字节
    static constexpr size_t TAG_SIZE = 16;    // GCM标准: 16字节

private:
    /**
     * @brief 验证参数有效性
     */
    static void validateParams(
        const std::vector<uint8_t>& key,
        const std::vector<uint8_t>& nonce
    );
};

} // namespace veins
