//
// NTRU-VRSC: Chain Ring Signature Implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "ChainRingSignature.h"
#include <stdexcept>
#include <algorithm>
#include <cstring>

namespace veins {

// ============================================================================
// Helper Functions
// ============================================================================

std::vector<uint8_t> ChainRingSignature::encodeIndex(size_t index) {
    // 编码索引为4字节大端序
    std::vector<uint8_t> result(4);
    result[0] = static_cast<uint8_t>((index >> 24) & 0xFF);
    result[1] = static_cast<uint8_t>((index >> 16) & 0xFF);
    result[2] = static_cast<uint8_t>((index >> 8) & 0xFF);
    result[3] = static_cast<uint8_t>(index & 0xFF);
    return result;
}

std::vector<uint8_t> ChainRingSignature::serializePolynomial(const Polynomial& poly) {
    // 序列化多项式为字节流：n个系数，每个mod q后编码
    std::vector<uint8_t> result;
    result.reserve(poly.degree() * 2);  // 每系数约2字节

    for (int32_t i = 0; i < poly.degree(); i++) {
        int32_t coeff = poly.coeffs[i];
        // 2字节大端序编码
        result.push_back(static_cast<uint8_t>((coeff >> 8) & 0xFF));
        result.push_back(static_cast<uint8_t>(coeff & 0xFF));
    }

    return result;
}

int64_t ChainRingSignature::computeSquaredNorm(const RingSignatureComponent& z) {
    // ‖z‖² = ‖z0‖² + ‖z1‖²
    int64_t norm_sq = 0;

    for (int32_t i = 0; i < z.z0.degree(); i++) {
        int64_t c0 = z.z0.coeffs[i];
        int64_t c1 = z.z1.coeffs[i];
        norm_sq += c0 * c0 + c1 * c1;
    }

    return norm_sq;
}

bool ChainRingSignature::checkNormBound(const RingSignatureComponent& z, int32_t beta_squared) {
    int64_t norm_sq = computeSquaredNorm(z);
    return norm_sq <= static_cast<int64_t>(beta_squared);
}

// ============================================================================
// Chain Ring Signature - Sign
// ============================================================================

RingSignature ChainRingSignature::sign(
    const std::vector<uint8_t>& message,
    const std::vector<uint8_t>& context,
    const std::vector<Polynomial>& ring,
    size_t signerIndex,
    const NTRUKeyPair& signerKey,
    const NTRUParams& params)
{
    if (ring.empty()) {
        throw std::invalid_argument("Ring cannot be empty");
    }

    if (signerIndex >= ring.size()) {
        throw std::out_of_range("Signer index out of range");
    }

    if (!signerKey.isValid()) {
        throw std::invalid_argument("Invalid signer key");
    }

    const size_t N = ring.size();
    const int32_t n = params.n;
    const int32_t q = params.q;
    const double sigma = params.s;  // σ_sig
    const int32_t beta_squared = params.normBoundSig * params.normBoundSig;

    // 最大重试次数（防止死循环）
    constexpr int MAX_RETRIES = 100;
    int retry_count = 0;

    while (retry_count < MAX_RETRIES) {
        retry_count++;

        // Step 1: 起始点 - R_π ← UniformRq()
        std::vector<uint8_t> random_seed(32);
        // TODO: 从安全随机源获取
        // randombytes(random_seed.data(), 32);
        for (size_t i = 0; i < 32; i++) {
            random_seed[i] = static_cast<uint8_t>(rand() % 256);
        }

        Polynomial R_pi = UniformRq(random_seed, n, q);

        // 构造 ctx || ⟨π+1⟩ || R_π
        std::vector<uint8_t> input = context;
        auto idx_bytes = encodeIndex((signerIndex + 1) % N);
        input.insert(input.end(), idx_bytes.begin(), idx_bytes.end());
        auto R_pi_bytes = serializePolynomial(R_pi);
        input.insert(input.end(), R_pi_bytes.begin(), R_pi_bytes.end());

        // c_{π+1} ← H_chn(ctx || ⟨π+1⟩ || R_π)
        std::vector<uint8_t> c_next = H_chain(input);

        // 初始化组件数组
        std::vector<RingSignatureComponent> components(N);

        // Step 2: 正向链 i = π+1, π+2, ..., π-1
        for (size_t step = 0; step < N - 1; step++) {
            size_t i = (signerIndex + 1 + step) % N;

            // t_i ← H_tgt(ctx || ⟨i⟩ || c_i)
            std::vector<uint8_t> t_input = context;
            auto i_bytes = encodeIndex(i);
            t_input.insert(t_input.end(), i_bytes.begin(), i_bytes.end());
            t_input.insert(t_input.end(), c_next.begin(), c_next.end());

            Polynomial t_i = HashToPoint(t_input, n, q);

            // z_i ← D_{σ_sig}^{2d} (高斯采样)
            Polynomial z_i0 = GaussianSampler::sample(n, sigma);
            Polynomial z_i1 = GaussianSampler::sample(n, sigma);

            components[i] = RingSignatureComponent(z_i0, z_i1);

            // R_i ← z_{i,0} + z_{i,1}·h_i - t_i mod q
            Polynomial R_i = z_i0;
            Polynomial temp = z_i1.multiply(ring[i], q);
            R_i = R_i.add(temp, q);
            R_i = R_i.subtract(t_i, q);

            // c_{i+1} ← H_chn(ctx || ⟨i+1⟩ || R_i)
            std::vector<uint8_t> next_input = context;
            auto next_idx = encodeIndex((i + 1) % N);
            next_input.insert(next_input.end(), next_idx.begin(), next_idx.end());
            auto R_i_bytes = serializePolynomial(R_i);
            next_input.insert(next_input.end(), R_i_bytes.begin(), R_i_bytes.end());

            c_next = H_chain(next_input);
        }

        // Step 3: 闭环 - 签名者位置 π
        // c_π 现在存储在 c_next 中
        std::vector<uint8_t> c_pi = c_next;

        // t_π ← H_tgt(ctx || ⟨π⟩ || c_π)
        std::vector<uint8_t> t_pi_input = context;
        auto pi_bytes = encodeIndex(signerIndex);
        t_pi_input.insert(t_pi_input.end(), pi_bytes.begin(), pi_bytes.end());
        t_pi_input.insert(t_pi_input.end(), c_pi.begin(), c_pi.end());

        Polynomial t_pi = HashToPoint(t_pi_input, n, q);

        // target = t_π + R_π
        Polynomial target = t_pi.add(R_pi, q);

        // z_π ← FFO-Sampler(B_π, target, σ_sig)
        // 使 z_{π,0} + z_{π,1}·h_π = target mod q
        RingSignatureComponent z_pi = FFOSampler::sample(
            signerKey, target, ring[signerIndex], sigma, n, q
        );

        // 检查范数界: ‖z_π‖² ≤ β²
        if (!checkNormBound(z_pi, beta_squared)) {
            // 重启
            continue;
        }

        components[signerIndex] = z_pi;

        // 计算 c_1 (链的起始挑战)
        // 需要从 π+1 位置的 c_{π+1} 推导
        // 实际上 c_1 就是索引1处的挑战
        // 我们需要重新计算整个链来得到 c_1

        // 验证闭环：从 z_π 计算 R_π', 检查是否与原 R_π 一致
        Polynomial z_pi0_plus_z_pi1_h = z_pi.z0.add(
            z_pi.z1.multiply(ring[signerIndex], q), q
        );
        Polynomial R_pi_verify = z_pi0_plus_z_pi1_h.subtract(t_pi, q);

        // 简化：直接使用第一次计算的链，c_1为索引1的挑战
        // 从π+1开始正向计算到索引0，得到c_1
        std::vector<uint8_t> c_current = c_next;
        for (size_t step = 0; step < N; step++) {
            size_t i = (signerIndex + 1 + step) % N;
            if (i == 0) {
                // 找到索引0处的挑战，下一个就是c_1
                // 计算 R_0
                Polynomial t_0 = HashToPoint(context + encodeIndex(0) + c_current, n, q);
                Polynomial R_0 = components[0].z0.add(
                    components[0].z1.multiply(ring[0], q), q
                ).subtract(t_0, q);

                std::vector<uint8_t> c1_input = context;
                auto idx1 = encodeIndex(1);
                c1_input.insert(c1_input.end(), idx1.begin(), idx1.end());
                auto R0_bytes = serializePolynomial(R_0);
                c1_input.insert(c1_input.end(), R0_bytes.begin(), R0_bytes.end());

                std::vector<uint8_t> c_1 = H_chain(c1_input);

                // 成功，返回签名
                RingSignature signature;
                signature.components = components;
                signature.c1 = c_1;
                signature.n = n;
                signature.q = q;

                return signature;
            }
        }
    }

    throw std::runtime_error("Failed to generate signature after max retries");
}

// ============================================================================
// Chain Ring Signature - Verify
// ============================================================================

bool ChainRingSignature::verify(
    const RingSignature& signature,
    const std::vector<uint8_t>& message,
    const std::vector<uint8_t>& context,
    const std::vector<Polynomial>& ring,
    const NTRUParams& params)
{
    if (!signature.isValid()) {
        return false;
    }

    if (signature.ringSize() != ring.size()) {
        return false;
    }

    const size_t N = ring.size();
    const int32_t n = params.n;
    const int32_t q = params.q;
    const int32_t beta_squared = params.normBoundSig * params.normBoundSig;

    // Step 1: 检查所有分量的范数界
    for (size_t i = 0; i < N; i++) {
        if (!checkNormBound(signature.components[i], beta_squared)) {
            return false;
        }
    }

    // Step 2: 验证链闭合
    std::vector<uint8_t> c = signature.c1;

    for (size_t i = 1; i <= N; i++) {
        size_t idx = i % N;  // 从索引1开始，绕回到0

        // t_idx ← H_tgt(ctx || ⟨idx⟩ || c)
        std::vector<uint8_t> t_input = context;
        auto idx_bytes = encodeIndex(idx);
        t_input.insert(t_input.end(), idx_bytes.begin(), idx_bytes.end());
        t_input.insert(t_input.end(), c.begin(), c.end());

        Polynomial t_i = HashToPoint(t_input, n, q);

        // R_idx ← z_{idx,0} + z_{idx,1}·h_idx - t_idx mod q
        const auto& z_i = signature.components[idx];
        Polynomial R_i = z_i.z0.add(
            z_i.z1.multiply(ring[idx], q), q
        ).subtract(t_i, q);

        // c ← H_chn(ctx || ⟨idx+1⟩ || R_idx)
        std::vector<uint8_t> next_input = context;
        auto next_idx = encodeIndex((idx + 1) % N);
        next_input.insert(next_input.end(), next_idx.begin(), next_idx.end());
        auto R_i_bytes = serializePolynomial(R_i);
        next_input.insert(next_input.end(), R_i_bytes.begin(), R_i_bytes.end());

        c = H_chain(next_input);
    }

    // Step 3: 检查 c 是否回到 c_1
    return (c == signature.c1);
}

} // namespace veins
