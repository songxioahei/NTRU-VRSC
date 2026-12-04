//
// NTRU-VRSC: CTRU-KEM Wrapper
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include <vector>
#include <cstdint>
#include <utility>

namespace veins {

/**
 * @brief CTRU-KEM Encapsulation/Decapsulation Wrapper
 *
 * 封装 CTRU-main/CTRU-codes-ref/ 的KEM接口。
 *
 * 参数（CTRU 参考实现）:
 * - n=768, q=3457, q2=1024, pk=1152B, ct=960B
 * - 安全强度: 192/174 (经典/量子)
 *
 * 注意：Guide §3.1 的 Level I 表给出的是 CTRU-512（pk 768B / ct 640B）。
 * 仓库内 CTRU 参考实现只支持 n=768 参数集，改成 n=512 会在打包/NTT
 * 路径上崩溃，因此这里保留经过测试的 CTRU-768。该偏差会影响论文中的
 * 密文尺寸与安全数字。
 *
 * FO变换: IND-CCA2安全
 * - Encaps: 确定性派生(c, K)
 * - Decaps: 重加密检查 + 隐式拒绝
 */
class CTRU_KEM {
public:
    /**
     * @brief KEM封装
     *
     * @param pk 公钥 (1152字节)
     * @return pair of (c_kem密文960B, μ共享密钥32B)
     * @throws std::runtime_error 如果封装失败
     */
    static std::pair<std::vector<uint8_t>, std::vector<uint8_t>>
    encaps(const std::vector<uint8_t>& pk);

    /**
     * @brief KEM解封装
     *
     * @param sk 私钥
     * @param ct 密文 (960字节)
     * @return μ 共享密钥 (32字节)
     * @throws std::runtime_error 如果解封装失败或重加密检查不通过
     */
    static std::vector<uint8_t>
    decaps(const std::vector<uint8_t>& sk, const std::vector<uint8_t>& ct);

    /**
     * @brief 生成密钥对
     *
     * @return pair of (pk公钥1152B, sk私钥)
     */
    static std::pair<std::vector<uint8_t>, std::vector<uint8_t>>
    keygen();

    // 常量（CTRU-768参数）
    static constexpr size_t N = 768;          // 维度
    static constexpr size_t Q = 4621;         // 模数
    static constexpr size_t PK_BYTES = 1152;  // 公钥尺寸
    static constexpr size_t SK_BYTES = 1568;  // 私钥尺寸（384+1152+32=1568）
    static constexpr size_t CT_BYTES = 960;   // 密文尺寸
    static constexpr size_t SS_BYTES = 32;    // 共享密钥尺寸

private:
    /**
     * @brief 验证参数有效性
     */
    static void validateParams(
        const std::vector<uint8_t>& data,
        size_t expected_size,
        const char* name
    );
};

} // namespace veins
