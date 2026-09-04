//
// NTRU-VRSC: Chain Signcryption Implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "ChainSigncrypt.h"
#include "ChainHashFunctions.h"
#include "AEAD.h"
#include "CTRUWrapper.h"
#include "../../../../../falcon/sha3/include/sha3/shake256.hpp"
#include <stdexcept>
#include <cstring>

namespace veins {

// ============================================================================
// Helper Functions
// ============================================================================

std::vector<uint8_t> Signcrypt::encodeLength(size_t len) {
    // 4字节大端序
    std::vector<uint8_t> result(4);
    result[0] = static_cast<uint8_t>((len >> 24) & 0xFF);
    result[1] = static_cast<uint8_t>((len >> 16) & 0xFF);
    result[2] = static_cast<uint8_t>((len >> 8) & 0xFF);
    result[3] = static_cast<uint8_t>(len & 0xFF);
    return result;
}

std::vector<uint8_t> Signcrypt::computeNonce(const std::vector<uint8_t>& c_kem) {
    shake256::shake256_t hasher;

    // 域前缀 "NONCE"
    const char domain[] = "NONCE";
    hasher.absorb(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(domain), 5));

    // 吸收 c_kem
    hasher.absorb(std::span<const uint8_t>(c_kem.data(), c_kem.size()));
    hasher.finalize();

    // 输出12字节nonce (96 bits for AES-GCM)
    std::vector<uint8_t> nonce(12);
    hasher.squeeze(std::span<uint8_t>(nonce.data(), nonce.size()));

    return nonce;
}

std::vector<uint8_t> Signcrypt::constructContext(
    const std::vector<Polynomial>& ring,
    const std::vector<uint8_t>& c_kem,
    const std::vector<uint8_t>& c_aead,
    const std::vector<uint8_t>& T,
    uint32_t timestamp,
    uint8_t version,
    const std::vector<uint8_t>& pp_ver)
{
    // ctx = len||L || len||c_kem || len||c_aead || T || ts || v || pp_ver
    std::vector<uint8_t> ctx;

    // len||L (环成员列表，这里简化为环大小)
    auto ring_len = encodeLength(ring.size());
    ctx.insert(ctx.end(), ring_len.begin(), ring_len.end());
    // TODO: 序列化完整的ring

    // len||c_kem
    auto kem_len = encodeLength(c_kem.size());
    ctx.insert(ctx.end(), kem_len.begin(), kem_len.end());
    ctx.insert(ctx.end(), c_kem.begin(), c_kem.end());

    // len||c_aead
    auto aead_len = encodeLength(c_aead.size());
    ctx.insert(ctx.end(), aead_len.begin(), aead_len.end());
    ctx.insert(ctx.end(), c_aead.begin(), c_aead.end());

    // T (33字节)
    ctx.insert(ctx.end(), T.begin(), T.end());

    // ts (4字节)
    ctx.push_back(static_cast<uint8_t>((timestamp >> 24) & 0xFF));
    ctx.push_back(static_cast<uint8_t>((timestamp >> 16) & 0xFF));
    ctx.push_back(static_cast<uint8_t>((timestamp >> 8) & 0xFF));
    ctx.push_back(static_cast<uint8_t>(timestamp & 0xFF));

    // v (1字节)
    ctx.push_back(version);

    // pp_ver (32字节)
    ctx.insert(ctx.end(), pp_ver.begin(), pp_ver.end());

    return ctx;
}

std::vector<uint8_t> Signcrypt::constructAD(
    const std::vector<Polynomial>& ring,
    uint32_t timestamp,
    const std::vector<uint8_t>& T,
    uint8_t version,
    const std::vector<uint8_t>& pp_ver)
{
    // AD = len||L || ts || T || v || pp_ver
    std::vector<uint8_t> ad;

    // len||L
    auto ring_len = encodeLength(ring.size());
    ad.insert(ad.end(), ring_len.begin(), ring_len.end());

    // ts
    ad.push_back(static_cast<uint8_t>((timestamp >> 24) & 0xFF));
    ad.push_back(static_cast<uint8_t>((timestamp >> 16) & 0xFF));
    ad.push_back(static_cast<uint8_t>((timestamp >> 8) & 0xFF));
    ad.push_back(static_cast<uint8_t>(timestamp & 0xFF));

    // T
    ad.insert(ad.end(), T.begin(), T.end());

    // v
    ad.push_back(version);

    // pp_ver
    ad.insert(ad.end(), pp_ver.begin(), pp_ver.end());

    return ad;
}

// ============================================================================
// Signcrypt
// ============================================================================

SigncryptionCiphertext Signcrypt::signcrypt(
    const std::vector<uint8_t>& message,
    const std::vector<Polynomial>& ring,
    size_t signerIndex,
    const NTRUKeyPair& signerSignKey,
    const std::vector<uint8_t>& seed_k,
    const std::vector<uint8_t>& receiverEncKey,
    uint32_t timestamp,
    uint8_t suite_id,
    const std::vector<uint8_t>& pp_ver,
    const NTRUParams& params)
{
    if (seed_k.size() != 32) {
        throw std::invalid_argument("seed_k must be 32 bytes");
    }
    if (pp_ver.size() != 32) {
        throw std::invalid_argument("pp_ver must be 32 bytes");
    }

    SigncryptionCiphertext result;
    result.ring = ring;
    result.pp_ver = pp_ver;
    result.suite_id = suite_id;
    result.timestamp = timestamp;

    // Step 1: 追溯标签
    constexpr uint32_t EPOCH_DURATION = 300;  // 5分钟 = 300秒
    uint32_t epoch = timestamp / EPOCH_DURATION;

    // 构造epoch字节
    std::vector<uint8_t> epoch_bytes(4);
    epoch_bytes[0] = static_cast<uint8_t>((epoch >> 24) & 0xFF);
    epoch_bytes[1] = static_cast<uint8_t>((epoch >> 16) & 0xFF);
    epoch_bytes[2] = static_cast<uint8_t>((epoch >> 8) & 0xFF);
    epoch_bytes[3] = static_cast<uint8_t>(epoch & 0xFF);

    // T = v || PRF(seed_k, "TAG" || epoch)
    auto tag = KMAC256::compute(seed_k, epoch_bytes, 32, "TAG");

    result.T.resize(33);
    result.T[0] = suite_id;  // 版本v = suite_id
    std::copy(tag.begin(), tag.end(), result.T.begin() + 1);

    // Step 2: 加密
    // 2.1 CTRU-KEM封装
    auto [c_kem, mu] = CTRU_KEM::encaps(receiverEncKey);
    result.c_kem = c_kem;

    // 2.2 确定性nonce
    auto nonce = computeNonce(result.c_kem);

    // 2.3 构造明文 P = m || π
    std::vector<uint8_t> P = message;
    P.push_back(static_cast<uint8_t>(signerIndex));  // π为1字节索引

    // 2.4 构造AD
    auto AD = constructAD(ring, timestamp, result.T, suite_id, pp_ver);

    // 2.5 AEAD加密
    result.c_aead = AEAD::encrypt(mu, nonce, P, AD);

    // Step 3: 链式环签名
    auto ctx = constructContext(ring, result.c_kem, result.c_aead,
                                result.T, timestamp, suite_id, pp_ver);

    result.sigma = ChainRingSignature::sign(
        message, ctx, ring, signerIndex, signerSignKey, params
    );

    return result;
}

// ============================================================================
// Unsigncrypt
// ============================================================================

std::pair<std::vector<uint8_t>, size_t> Signcrypt::unsigncrypt(
    const SigncryptionCiphertext& ciphertext,
    const std::vector<uint8_t>& receiverEncKey,
    uint32_t current_time,
    const NTRUParams& params)
{
    if (!ciphertext.isValid()) {
        throw std::invalid_argument("Invalid ciphertext");
    }

    // Step 1: 前置检查
    // 1.1 时间戳新鲜度
    constexpr uint32_t DELTA = 150;  // 150ms = 0.15秒（简化为秒）
    if (std::abs(static_cast<int64_t>(current_time) -
                 static_cast<int64_t>(ciphertext.timestamp)) > DELTA) {
        throw std::runtime_error("Timestamp out of freshness window");
    }

    // 1.2 Epoch一致性
    constexpr uint32_t EPOCH_DURATION = 300;
    uint32_t epoch = ciphertext.timestamp / EPOCH_DURATION;
    uint8_t version = ciphertext.T[0];
    // TODO: 验证epoch与T中的标签一致

    // Step 2: 环签名验证
    auto ctx = constructContext(
        ciphertext.ring, ciphertext.c_kem, ciphertext.c_aead,
        ciphertext.T, ciphertext.timestamp, version, ciphertext.pp_ver
    );

    bool sig_valid = ChainRingSignature::verify(
        ciphertext.sigma, std::vector<uint8_t>(), ctx,
        ciphertext.ring, params
    );

    if (!sig_valid) {
        throw std::runtime_error("Ring signature verification failed");
    }

    // Step 3: 解密
    // 3.1 KEM解封装
    auto mu = CTRU_KEM::decaps(receiverEncKey, ciphertext.c_kem);

    // 3.2 重新计算nonce
    auto nonce = computeNonce(ciphertext.c_kem);

    // 3.3 构造AD
    auto AD = constructAD(
        ciphertext.ring, ciphertext.timestamp, ciphertext.T,
        version, ciphertext.pp_ver
    );

    // 3.4 AEAD解密
    auto P = AEAD::decrypt(mu, nonce, ciphertext.c_aead, AD);

    // 3.5 解析 P = m || π
    if (P.empty()) {
        throw std::runtime_error("Empty plaintext");
    }

    size_t signerIndex = P.back();
    P.pop_back();

    std::vector<uint8_t> message = P;

    return {message, signerIndex};
}

// ============================================================================
// Trace
// ============================================================================

std::string Signcrypt::trace(
    const SigncryptionCiphertext& ciphertext,
    const std::vector<uint8_t>& msk,
    const std::vector<std::string>& registration_db)
{
    if (msk.size() != 32) {
        throw std::invalid_argument("msk must be 32 bytes");
    }

    if (ciphertext.T.size() != 33) {
        throw std::invalid_argument("Invalid traceable tag");
    }

    // 提取PRF标签
    std::vector<uint8_t> tag(ciphertext.T.begin() + 1, ciphertext.T.end());

    // 计算epoch
    constexpr uint32_t EPOCH_DURATION = 300;
    uint32_t epoch = ciphertext.timestamp / EPOCH_DURATION;

    std::vector<uint8_t> epoch_bytes(4);
    epoch_bytes[0] = static_cast<uint8_t>((epoch >> 24) & 0xFF);
    epoch_bytes[1] = static_cast<uint8_t>((epoch >> 16) & 0xFF);
    epoch_bytes[2] = static_cast<uint8_t>((epoch >> 8) & 0xFF);
    epoch_bytes[3] = static_cast<uint8_t>(epoch & 0xFF);

    // 穷举比对
    for (const auto& id_k : registration_db) {
        // seed_k ← PRF(msk, "SEED" || id_k)
        std::vector<uint8_t> id_bytes(id_k.begin(), id_k.end());
        auto seed_k = KMAC256::compute(msk, id_bytes, 32, "SEED");

        // tag' ← PRF(seed_k, "TAG" || epoch)
        auto computed_tag = KMAC256::compute(seed_k, epoch_bytes, 32, "TAG");

        // 比较
        if (computed_tag == tag) {
            return id_k;
        }
    }

    return "";  // 未找到
}

// ============================================================================
// Serialization (TODO)
// ============================================================================

std::vector<uint8_t> Signcrypt::serialize(const SigncryptionCiphertext& ct) {
    // TODO: 实现完整序列化
    std::vector<uint8_t> result;
    return result;
}

SigncryptionCiphertext Signcrypt::deserialize(
    const std::vector<uint8_t>& data,
    const std::vector<Polynomial>& ring,
    const std::vector<uint8_t>& pp_ver,
    uint8_t suite_id)
{
    // TODO: 实现完整反序列化
    SigncryptionCiphertext result;
    return result;
}

} // namespace veins
