//
// NTRU-VRSC: Signcrypt - Chain Ring Signcryption with CTRU-KEM
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "NTRUKeyGen.h"
#include "ChainRingSignature.h"
#include "KMAC256.h"
#include <vector>
#include <string>
#include <cstdint>

namespace veins {

/**
 * @brief Signcryption Ciphertext (新方案)
 *
 * CT = (c_kem, c_aead, T, ts, c_1, (z_i)_{i=1}^N) where:
 * - c_kem: CTRU-KEM密文 (960 B for n=768)
 * - c_aead: AEAD密文 (变长，包含16B tag)
 * - T: 追溯标签 (33 B = 1B版本 + 32B PRF标签)
 * - ts: 时间戳 (4 B)
 * - σ: 链式环签名 (c_1 + N×1250B)
 */
struct SigncryptionCiphertext {
    // 加密部分
    std::vector<uint8_t> c_kem;       // CTRU-KEM密文，960字节
    std::vector<uint8_t> c_aead;      // AEAD密文，变长（明文+16B tag）

    // 追溯标签
    std::vector<uint8_t> T;           // 33字节：v(1B) + PRF_tag(32B)
    uint32_t timestamp;               // 4字节时间戳

    // 链式环签名
    RingSignature sigma;              // 链式环签名

    // 元数据（不传输）
    std::vector<Polynomial> ring;     // 环成员公钥（签名用）
    std::vector<uint8_t> pp_ver;      // 参数摘要（32B）
    uint8_t suite_id;                 // 档位标识

    bool isValid() const {
        return !c_kem.empty() && !c_aead.empty() &&
               T.size() == 33 && sigma.isValid();
    }
};

/**
 * @brief NTRU-VRSC Chain Ring Signcryption
 *
 * 方案构造 (方案构造.md §3):
 *
 * Signcrypt:
 *   1. 追溯标签: e ← ⌊ts/|e|⌋, T ← v || PRF(seed_k, "TAG" || e)
 *   2. 加密: (c_kem, μ) ← CTRU.KEM.Encaps(h'_R)
 *            nonce ← H("NONCE" || c_kem)[0..11]
 *            P ← (m || π)
 *            AD ← (len||L || ts || T || v || pp_ver)
 *            c_aead ← AES-256-GCM.Enc(μ, nonce, P; AD)
 *   3. 环签名: ctx ← (len||L || len||c_kem || len||c_aead || T || ts || v || pp_ver)
 *              σ ← ChainRingSign(ctx, ring, π, sk_π, params)
 *   4. 输出: CT = (c_kem, c_aead, T, ts, σ)
 *
 * Unsigncrypt:
 *   1. 前置检查: |ts - now| ≤ Δ, 验证证书, CRL, Sybil频率
 *   2. 环签名验证: ChainRingVerify(σ, ctx, ring, params)
 *   3. 解密: μ ← CTRU.KEM.Decaps(sk'_R, c_kem)
 *            P ← AES-256-GCM.Dec(μ, nonce, c_aead; AD)
 *            (m, π) ← parse(P)
 *   4. 输出: (m, h_π)
 */
class Signcrypt {
public:
    /**
     * @brief Signcrypt message (新方案)
     *
     * @param message Plaintext message
     * @param ring Ring members' signing public keys h_1, ..., h_N
     * @param signerIndex Signer's index π in ring (0-based)
     * @param signerSignKey Signer's signing keypair (Falcon)
     * @param seed_k Signer's seed for tracing (256-bit)
     * @param receiverEncKey Receiver's encryption public key h'_R (CTRU)
     * @param timestamp Message timestamp (Unix time)
     * @param suite_id Security level (1=Level I, 5=Level V)
     * @param pp_ver Parameter digest (32 bytes)
     * @param params NTRU parameters
     * @return Signcryption ciphertext CT
     */
    static SigncryptionCiphertext signcrypt(
        const std::vector<uint8_t>& message,
        const std::vector<Polynomial>& ring,
        size_t signerIndex,
        const NTRUKeyPair& signerSignKey,
        const std::vector<uint8_t>& seed_k,
        const std::vector<uint8_t>& receiverEncKey,
        uint32_t timestamp,
        uint8_t suite_id,
        const std::vector<uint8_t>& pp_ver,
        const NTRUParams& params);

    /**
     * @brief Unsigncrypt (verify and decrypt)
     *
     * @param ciphertext Signcryption ciphertext CT
     * @param receiverEncKey Receiver's encryption keypair (CTRU)
     * @param current_time Current timestamp for freshness check
     * @param params NTRU parameters
     * @return Pair of (decrypted message, signer's public key index)
     */
    static std::pair<std::vector<uint8_t>, size_t> unsigncrypt(
        const SigncryptionCiphertext& ciphertext,
        const std::vector<uint8_t>& receiverEncKey,
        uint32_t current_time,
        const NTRUParams& params);

    /**
     * @brief Trace sender identity (TA only)
     *
     * @param ciphertext Signcryption ciphertext CT
     * @param msk TA's master secret key (256-bit)
     * @param registration_db Vehicle ID database
     * @return Sender's identity id_k, or empty if not found
     */
    static std::string trace(
        const SigncryptionCiphertext& ciphertext,
        const std::vector<uint8_t>& msk,
        const std::vector<std::string>& registration_db);

    /**
     * @brief Serialize ciphertext to bytes
     */
    static std::vector<uint8_t> serialize(const SigncryptionCiphertext& ct);

    /**
     * @brief Deserialize ciphertext from bytes
     */
    static SigncryptionCiphertext deserialize(
        const std::vector<uint8_t>& data,
        const std::vector<Polynomial>& ring,
        const std::vector<uint8_t>& pp_ver,
        uint8_t suite_id
    );

private:
    /**
     * @brief Construct context ctx
     * ctx = len||L || len||c_kem || len||c_aead || T || ts || v || pp_ver
     */
    static std::vector<uint8_t> constructContext(
        const std::vector<Polynomial>& ring,
        const std::vector<uint8_t>& c_kem,
        const std::vector<uint8_t>& c_aead,
        const std::vector<uint8_t>& T,
        uint32_t timestamp,
        uint8_t version,
        const std::vector<uint8_t>& pp_ver
    );

    /**
     * @brief Construct AD (Associated Data for AEAD)
     * AD = len||L || ts || T || v || pp_ver
     */
    static std::vector<uint8_t> constructAD(
        const std::vector<Polynomial>& ring,
        uint32_t timestamp,
        const std::vector<uint8_t>& T,
        uint8_t version,
        const std::vector<uint8_t>& pp_ver
    );

    /**
     * @brief Compute deterministic nonce
     * nonce = H("NONCE" || c_kem)[0..11]
     */
    static std::vector<uint8_t> computeNonce(const std::vector<uint8_t>& c_kem);

    /**
     * @brief Encode length prefix (4 bytes, big-endian)
     */
    static std::vector<uint8_t> encodeLength(size_t len);
};

} // namespace veins
