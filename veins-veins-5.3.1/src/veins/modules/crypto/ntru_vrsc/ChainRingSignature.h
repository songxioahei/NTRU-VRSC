//
// NTRU-VRSC: Chain Ring Signature - AOS-based linkable ring signature
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "PolynomialRing.h"
#include "NTRUKeyGen.h"
#include "FFOSampler.h"
#include "GaussianSampler.h"
#include "ChainHashFunctions.h"
#include <vector>
#include <string>

namespace veins {

/**
 * @brief Ring signature component
 *
 * Each ring member contributes (z_{i,0}, z_{i,1}) to the signature.
 */
struct RingSignatureComponent {
    Polynomial z0;  // First polynomial
    Polynomial z1;  // Second polynomial

    RingSignatureComponent() = default;
    RingSignatureComponent(const Polynomial& z0, const Polynomial& z1)
        : z0(z0), z1(z1) {}
};

/**
 * @brief Chain Ring Signature (链式AOS)
 *
 * Signature σ = (c_1, (z_{i,0}, z_{i,1})_{i=1}^N) where:
 * - c_1: 起始挑战 (32字节, 2λ bits)
 * - z_i: 签名分量，每个位置独立验证
 *
 * 删除字段（相对旧版）:
 * - challenge (Polynomial v) → 改为 c_1 (32字节)
 * - linkableTag (Polynomial I) → 已删除（泄露私钥）
 */
struct RingSignature {
    std::vector<RingSignatureComponent> components;  // (z_{i,0}, z_{i,1}) for i=1..N
    std::vector<uint8_t> c1;                         // 起始挑战，32字节 (2λ)

    int32_t n;  // Polynomial degree
    int32_t q;  // Modulus

    RingSignature() : n(0), q(0) {}

    bool isValid() const {
        return !components.empty() && c1.size() == 32 && n > 0 && q > 0;
    }

    size_t ringSize() const { return components.size(); }
};

/**
 * @brief Chain AOS Ring Signature Scheme
 *
 * 基于链式AOS (Abe-Ohkubo-Suzuki) 构造，每个位置独立验证。
 *
 * 算法 (方案构造.md §3 Step 3):
 * 1. 起始点: R_π ← UniformRq(), c_{π+1} ← H_chn(ctx || ⟨π+1⟩ || R_π)
 * 2. 正向链: for i = π+1 ... π-1:
 *      t_i ← H_tgt(ctx || ⟨i⟩ || c_i)
 *      z_i ← D_{σ_sig}^{2d}
 *      R_i ← z_{i,0} + z_{i,1}·h_i - t_i mod q
 *      c_{i+1} ← H_chn(ctx || ⟨i+1⟩ || R_i)
 * 3. 闭环: t_π ← H_tgt(ctx || ⟨π⟩ || c_π)
 *           z_π ← FFO-Sampler(B_π, t_π + R_π, σ_sig)
 *           若 ‖z_π‖² > β²: 重启
 * 4. 输出: σ = (c_1, (z_i)_{i=1}^N)
 *
 * 安全性:
 * - 不可伪造性: 归约到Falcon EUF-CMA，伪造格维数恒定为 d×2d
 * - 匿名性: 计算性匿名（统计距离2^-3.9），归约到DNTRU判定困难性
 * - 无拒绝采样: 挑战不与秘密相乘，无偏移需隐藏
 */
class ChainRingSignature {
public:
    /**
     * @brief Sign message with chain ring signature
     *
     * @param message Message to sign
     * @param context Context string (ctx in paper)
     * @param ring Public keys of all ring members h_1, ..., h_N
     * @param signerIndex Index π of actual signer (0-based)
     * @param signerKey Signer's private key (f_π, g_π, F_π, G_π)
     * @param params NTRU parameters
     * @return Chain ring signature σ
     */
    static RingSignature sign(const std::vector<uint8_t>& message,
                              const std::vector<uint8_t>& context,
                              const std::vector<Polynomial>& ring,
                              size_t signerIndex,
                              const NTRUKeyPair& signerKey,
                              const NTRUParams& params);

    /**
     * @brief Verify chain ring signature
     *
     * @param signature Ring signature σ
     * @param message Original message
     * @param context Context string
     * @param ring Public keys h_1, ..., h_N
     * @param params NTRU parameters
     * @return true if signature is valid (chain closes)
     */
    static bool verify(const RingSignature& signature,
                       const std::vector<uint8_t>& message,
                       const std::vector<uint8_t>& context,
                       const std::vector<Polynomial>& ring,
                       const NTRUParams& params);

    // Last failure reason of verify(): 0=ok, 1=bad structure, 2=norm, 3=chain
    static int lastFailure;

private:
    /**
     * @brief 构造位置标签 ⟨i⟩ (索引i的字节编码)
     */
    static std::vector<uint8_t> encodeIndex(size_t index);

    /**
     * @brief 多项式序列化（用于哈希输入）
     */
    static std::vector<uint8_t> serializePolynomial(const Polynomial& poly);

    /**
     * @brief 检查单个分量的范数界: ‖z_i‖² ≤ β²
     */
    static bool checkNormBound(const RingSignatureComponent& z, int64_t beta_squared);

    /**
     * @brief 计算 ‖z_i‖² = ‖z_{i,0}‖² + ‖z_{i,1}‖²
     */
    static int64_t computeSquaredNorm(const RingSignatureComponent& z);
};

} // namespace veins
