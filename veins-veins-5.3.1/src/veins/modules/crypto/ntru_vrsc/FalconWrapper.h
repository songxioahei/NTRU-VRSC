//
// NTRU-VRSC: Falcon Signature Wrapper
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include <vector>
#include <cstdint>

namespace veins {

/**
 * @brief Falcon Signature Scheme C Wrapper
 *
 * 封装 Falcon C++ 模板接口为 C 风格接口，供 OMNeT++ 使用。
 *
 * 参数（方案构造.md §1.1）:
 * - Level I: n=512, β²=43533782, σ=165.7, 签名666B
 * - Level V: n=1024, β²=87067565, σ=168.4, 签名1280B
 *
 * 核心安全强度（方案构造.md Table 3.2）:
 * - Level I: 114 bits (coreSVP)
 * - Level V: 234 bits (coreSVP)
 *
 * 签名格式: header(1B) || salt(40B) || compressed_signature(625B/1239B)
 */
class FalconWrapper {
public:
    /**
     * @brief 生成 Falcon-512 密钥对
     *
     * @param pk 输出公钥 (897字节)
     * @param sk 输出私钥 (1281字节)
     * @return 0 成功, -1 失败
     */
    static int falcon512_keygen(uint8_t* pk, uint8_t* sk);

    /**
     * @brief 生成 Falcon-1024 密钥对
     *
     * @param pk 输出公钥 (1793字节)
     * @param sk 输出私钥 (2305字节)
     * @return 0 成功, -1 失败
     */
    static int falcon1024_keygen(uint8_t* pk, uint8_t* sk);

    /**
     * @brief Falcon-512 签名
     *
     * @param sig 输出签名缓冲区 (最多666字节)
     * @param siglen 输出实际签名长度
     * @param msg 消息数据
     * @param mlen 消息长度
     * @param sk 私钥 (1281字节)
     * @return 0 成功, -1 失败
     */
    static int falcon512_sign(
        uint8_t* sig,
        size_t* siglen,
        const uint8_t* msg,
        size_t mlen,
        const uint8_t* sk
    );

    /**
     * @brief Falcon-1024 签名
     *
     * @param sig 输出签名缓冲区 (最多1280字节)
     * @param siglen 输出实际签名长度
     * @param msg 消息数据
     * @param mlen 消息长度
     * @param sk 私钥 (2305字节)
     * @return 0 成功, -1 失败
     */
    static int falcon1024_sign(
        uint8_t* sig,
        size_t* siglen,
        const uint8_t* msg,
        size_t mlen,
        const uint8_t* sk
    );

    /**
     * @brief Falcon-512 验证
     *
     * @param sig 签名数据
     * @param siglen 签名长度
     * @param msg 消息数据
     * @param mlen 消息长度
     * @param pk 公钥 (897字节)
     * @return 0 验证成功, -1 验证失败
     */
    static int falcon512_verify(
        const uint8_t* sig,
        size_t siglen,
        const uint8_t* msg,
        size_t mlen,
        const uint8_t* pk
    );

    /**
     * @brief Falcon-1024 验证
     *
     * @param sig 签名数据
     * @param siglen 签名长度
     * @param msg 消息数据
     * @param mlen 消息长度
     * @param pk 公钥 (1793字节)
     * @return 0 验证成功, -1 验证失败
     */
    static int falcon1024_verify(
        const uint8_t* sig,
        size_t siglen,
        const uint8_t* msg,
        size_t mlen,
        const uint8_t* pk
    );

    // 便捷接口：vector版本
    static std::pair<std::vector<uint8_t>, std::vector<uint8_t>>
    keygen512();

    static std::vector<uint8_t> sign512(
        const std::vector<uint8_t>& message,
        const std::vector<uint8_t>& sk
    );

    static bool verify512(
        const std::vector<uint8_t>& signature,
        const std::vector<uint8_t>& message,
        const std::vector<uint8_t>& pk
    );

    // 常量
    static constexpr size_t FALCON512_PK_SIZE = 897;
    static constexpr size_t FALCON512_SK_SIZE = 1281;
    static constexpr size_t FALCON512_SIG_SIZE = 666;

    static constexpr size_t FALCON1024_PK_SIZE = 1793;
    static constexpr size_t FALCON1024_SK_SIZE = 2305;
    static constexpr size_t FALCON1024_SIG_SIZE = 1280;
};

} // namespace veins
