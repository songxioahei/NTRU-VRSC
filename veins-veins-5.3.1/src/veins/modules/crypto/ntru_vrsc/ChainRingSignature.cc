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

int ChainRingSignature::lastFailure = 0;

// ============================================================================
// Helper Functions
// ============================================================================

std::vector<uint8_t> ChainRingSignature::encodeIndex(size_t index) {
    // 4-byte little-endian ⟨i⟩ (guide §3.2)
    std::vector<uint8_t> result(4);
    result[0] = static_cast<uint8_t>(index & 0xFF);
    result[1] = static_cast<uint8_t>((index >> 8) & 0xFF);
    result[2] = static_cast<uint8_t>((index >> 16) & 0xFF);
    result[3] = static_cast<uint8_t>((index >> 24) & 0xFF);
    return result;
}

std::vector<uint8_t> ChainRingSignature::serializePolynomial(const Polynomial& poly) {
    // Canonical 2-byte little-endian encoding of coefficients mod q.
    // Canonicalization is essential: arithmetic may return either a centered
    // or a [0,q) representative, but the chain hash input must be identical
    // for the signer and the verifier.
    const int32_t q = poly.modulus();
    std::vector<uint8_t> result;
    result.reserve(static_cast<size_t>(poly.degree()) * 2);

    for (int32_t i = 0; i < poly.degree(); i++) {
        int32_t coeff = ((poly[i] % q) + q) % q;
        result.push_back(static_cast<uint8_t>(coeff & 0xFF));
        result.push_back(static_cast<uint8_t>((coeff >> 8) & 0xFF));
    }

    return result;
}

int64_t ChainRingSignature::computeSquaredNorm(const RingSignatureComponent& z) {
    // ‖z‖² = ‖z0‖² + ‖z1‖²
    int64_t norm_sq = 0;

    for (int32_t i = 0; i < z.z0.degree(); i++) {
        int64_t c0 = z.z0[i];
        int64_t c1 = z.z1[i];
        norm_sq += c0 * c0 + c1 * c1;
    }

    return norm_sq;
}

bool ChainRingSignature::checkNormBound(const RingSignatureComponent& z, int64_t beta_squared) {
    int64_t norm_sq = computeSquaredNorm(z);
    return norm_sq <= beta_squared;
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
    const int64_t beta_squared = params.betaSquared;

    // Hash indices are 1..N (guide §3.2); component vectors stay 0-based.
    auto nextPos = [N](size_t p) { return (p % N) + 1; };
    const size_t signerPos = signerIndex + 1;

    GaussianSampler sampler(sigma);
    FFOSampler ffo(signerKey, sigma);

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
        auto idx_bytes = encodeIndex(nextPos(signerPos));
        input.insert(input.end(), idx_bytes.begin(), idx_bytes.end());
        auto R_pi_bytes = serializePolynomial(R_pi);
        input.insert(input.end(), R_pi_bytes.begin(), R_pi_bytes.end());

        // c_{π+1} ← H_chn(ctx || ⟨π+1⟩ || R_π)
        std::vector<uint8_t> c_next = H_chain(input);

        // c_arr[p] stores challenge c_p for 1-based position p
        std::vector<std::vector<uint8_t>> c_arr(N + 1);
        c_arr[nextPos(signerPos)] = c_next;

        // 初始化组件数组
        std::vector<RingSignatureComponent> components(N);

        // Step 2: 正向链 i = π+1, π+2, ..., π-1
        for (size_t step = 0; step < N - 1; step++) {
            size_t i = nextPos(signerPos + step);  // 1-based position
            size_t ci = i - 1;                      // 0-based component index

            // t_i ← H_tgt(ctx || ⟨i⟩ || c_i)
            std::vector<uint8_t> t_input = context;
            auto i_bytes = encodeIndex(i);
            t_input.insert(t_input.end(), i_bytes.begin(), i_bytes.end());
            t_input.insert(t_input.end(), c_next.begin(), c_next.end());

            Polynomial t_i = HashToPoint(t_input, n, q);

            // z_i ← D_{σ_sig}^{2d} (高斯采样)
            Polynomial z_i0 = sampler.samplePolynomial(n, q);
            Polynomial z_i1 = sampler.samplePolynomial(n, q);

            components[ci] = RingSignatureComponent(z_i0, z_i1);

            // R_i ← z_{i,0} + z_{i,1}·h_i - t_i mod q
            Polynomial temp = z_i1 * ring[ci];
            Polynomial R_i = z_i0 + temp - t_i;

            // c_{i+1} ← H_chn(ctx || ⟨i+1⟩ || R_i)
            std::vector<uint8_t> next_input = context;
            auto next_idx = encodeIndex(nextPos(i));
            next_input.insert(next_input.end(), next_idx.begin(), next_idx.end());
            auto R_i_bytes = serializePolynomial(R_i);
            next_input.insert(next_input.end(), R_i_bytes.begin(), R_i_bytes.end());

            c_next = H_chain(next_input);
            c_arr[nextPos(i)] = c_next;
        }

        // Step 3: 闭环 - 签名者位置 π
        // c_π 是对应索引 π 的挑战
        std::vector<uint8_t> c_pi = c_arr[signerPos];

        // t_π ← H_tgt(ctx || ⟨π⟩ || c_π)
        std::vector<uint8_t> t_pi_input = context;
        auto pi_bytes = encodeIndex(signerPos);
        t_pi_input.insert(t_pi_input.end(), pi_bytes.begin(), pi_bytes.end());
        t_pi_input.insert(t_pi_input.end(), c_pi.begin(), c_pi.end());

        Polynomial t_pi = HashToPoint(t_pi_input, n, q);

        // target = t_π + R_π
        Polynomial target = t_pi + R_pi;

        // z_π ← FFO-Sampler(B_π, target, σ_sig)
        // 使 z_{π,0} + z_{π,1}·h_π = target mod q
        auto z_sample = ffo.sample(target);
        RingSignatureComponent z_pi(z_sample.first, z_sample.second);

        // 检查范数界: ‖z_π‖² ≤ β²
        if (!checkNormBound(z_pi, beta_squared)) {
            // 重启
            continue;
        }

        components[signerIndex] = z_pi;

        // 验证闭环：由 z_π 重新计算 R_π'，再算 c_{π+1}，必须与链起点一致
        Polynomial z_pi0_plus_z_pi1_h = z_pi.z0 + z_pi.z1 * ring[signerIndex];
        Polynomial R_pi_verify = z_pi0_plus_z_pi1_h - t_pi;

        std::vector<uint8_t> closure_input = context;
        auto pi1_bytes = encodeIndex(nextPos(signerPos));
        closure_input.insert(closure_input.end(), pi1_bytes.begin(), pi1_bytes.end());
        auto R_pi_verify_bytes = serializePolynomial(R_pi_verify);
        closure_input.insert(closure_input.end(), R_pi_verify_bytes.begin(), R_pi_verify_bytes.end());

        if (H_chain(closure_input) != c_arr[nextPos(signerPos)]) {
            // 采样得到的 z_π 未满足闭环约束，重试
            continue;
        }

        // c_1 is the challenge at 1-based position 1
        std::vector<uint8_t> c_1 = c_arr[1];

        // 成功，返回签名
        RingSignature signature;
        signature.components = components;
        signature.c1 = c_1;
        signature.n = n;
        signature.q = q;

        return signature;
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
    lastFailure = 0;

    if (!signature.isValid()) {
        lastFailure = 1;
        return false;
    }

    if (signature.ringSize() != ring.size()) {
        lastFailure = 1;
        return false;
    }

    const size_t N = ring.size();
    const int32_t n = params.n;
    const int32_t q = params.q;
    const int64_t beta_squared = params.betaSquared;

    auto nextPos = [N](size_t p) { return (p % N) + 1; };

    // Step 1: 检查所有分量的范数界
    for (size_t i = 0; i < N; i++) {
        if (!checkNormBound(signature.components[i], beta_squared)) {
            lastFailure = 2;
            return false;
        }
    }

    // Step 2: 验证链闭合，位置按 1..N
    std::vector<uint8_t> c = signature.c1;

    for (size_t pos = 1; pos <= N; pos++) {
        size_t idx = pos - 1;  // 0-based component index

        // t_idx ← H_tgt(ctx || ⟨pos⟩ || c)
        std::vector<uint8_t> t_input = context;
        auto idx_bytes = encodeIndex(pos);
        t_input.insert(t_input.end(), idx_bytes.begin(), idx_bytes.end());
        t_input.insert(t_input.end(), c.begin(), c.end());

        Polynomial t_i = HashToPoint(t_input, n, q);

        // R_idx ← z_{idx,0} + z_{idx,1}·h_idx - t_idx mod q
        const auto& z_i = signature.components[idx];
        Polynomial R_i = z_i.z0 + z_i.z1 * ring[idx] - t_i;

        // c ← H_chn(ctx || ⟨pos+1 mod N⟩ || R_idx)
        std::vector<uint8_t> next_input = context;
        auto next_idx = encodeIndex(nextPos(pos));
        next_input.insert(next_input.end(), next_idx.begin(), next_idx.end());
        auto R_i_bytes = serializePolynomial(R_i);
        next_input.insert(next_input.end(), R_i_bytes.begin(), R_i_bytes.end());

        c = H_chain(next_input);
    }

    // Step 3: 检查 c 是否回到 c_1
    if (c != signature.c1) {
        lastFailure = 3;
        return false;
    }
    return true;
}

} // namespace veins
