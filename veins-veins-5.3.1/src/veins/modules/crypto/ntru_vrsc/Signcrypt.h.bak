//
// NTRU-VRSC: Signcrypt - Top-level CtEtS signcryption API
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "NTRUKeyGen.h"
#include "NTRUEncrypt.h"
#include "RingSignature.h"
#include "HashFunctions.h"
#include <vector>
#include <string>

namespace veins {

/**
 * @brief Signcryption ciphertext
 *
 * CT = (C, T, σ) where:
 * - C: NTRU ciphertext (commitment || message)
 * - T: Traceable tag (encrypted sender identity)
 * - σ: Ring signature
 */
struct SigncryptionCiphertext {
    Polynomial ciphertext;        // C = r·h_R + encode(commit || m)
    Polynomial traceableTag;      // T = r_tag·h_TA + encode(id_k)
    RingSignature ringSignature;  // σ = ring signature

    // Metadata
    std::vector<Polynomial> ring; // Ring public keys h_1, ..., h_N
    Polynomial receiverPubKey;    // h_R
    Polynomial taPubKey;          // h_TA

    bool isValid() const {
        return !ciphertext.isZero() && !traceableTag.isZero() &&
               ringSignature.isValid() && !ring.empty();
    }
};

/**
 * @brief NTRU-VRSC Signcryption scheme
 *
 * Implements CtEtS (Commit-then-Encrypt-then-Sign) paradigm:
 * 1. Commit: commit = H_1(cert_k || m || L || pk_R || pk_TA)
 * 2. Encrypt: C = NTRU-PKE(commit || m, pk_R)
 * 3. Sign: σ = RingSign(C || T || commit)
 *
 * Security properties (under ROM):
 * - IND-CCA2 confidentiality (DNTRU assumption)
 * - EUF-CMA unforgeability (e-NTRU assumption)
 * - Ring anonymity (DNTRU + Gaussian indistinguishability)
 * - Traceability (TA can recover sender identity)
 */
class Signcrypt {
public:
    /**
     * @brief Signcrypt message
     *
     * @param message Plaintext message
     * @param ring Ring public keys (including signer's own key)
     * @param signerIndex Index of signer in ring (0-based)
     * @param signerKey Signer's NTRU keypair (f_k, g_k, F_k, G_k, h_k)
     * @param signerID Signer's long-term identity (for tracing)
     * @param receiverPubKey Receiver's public key h_R
     * @param taPubKey TA's public key h_TA
     * @param params NTRU parameters
     * @return Signcryption ciphertext CT = (C, T, σ)
     */
    static SigncryptionCiphertext signcrypt(
        const std::vector<uint8_t>& message,
        const std::vector<Polynomial>& ring,
        size_t signerIndex,
        const NTRUKeyPair& signerKey,
        const std::string& signerID,
        const Polynomial& receiverPubKey,
        const Polynomial& taPubKey,
        const NTRUParams& params);

    /**
     * @brief Unsigncrypt (verify and decrypt)
     *
     * @param ciphertext Signcryption ciphertext CT
     * @param receiverKey Receiver's NTRU keypair
     * @param params NTRU parameters
     * @return Decrypted message, or empty vector if verification fails
     */
    static std::vector<uint8_t> unsigncrypt(
        const SigncryptionCiphertext& ciphertext,
        const NTRUKeyPair& receiverKey,
        const NTRUParams& params);

    /**
     * @brief Trace sender identity (TA only)
     *
     * @param ciphertext Signcryption ciphertext CT
     * @param taKey TA's NTRU keypair
     * @return Sender's identity id_k
     */
    static std::string trace(
        const SigncryptionCiphertext& ciphertext,
        const NTRUKeyPair& taKey);

    /**
     * @brief Serialize ciphertext to bytes (for transmission)
     */
    static std::vector<uint8_t> serialize(const SigncryptionCiphertext& ct);

    /**
     * @brief Deserialize ciphertext from bytes
     */
    static SigncryptionCiphertext deserialize(const std::vector<uint8_t>& data,
                                              int32_t n, int32_t q);

private:
    /**
     * @brief Compute commitment
     * commit = H_1(cert_k || m || L || pk_R || pk_TA)
     */
    static Polynomial computeCommitment(
        const std::string& signerID,
        const std::vector<uint8_t>& message,
        const std::vector<Polynomial>& ring,
        const Polynomial& receiverPubKey,
        const Polynomial& taPubKey,
        int32_t n, int32_t q);

    /**
     * @brief Encrypt commitment and message
     * C = NTRU-PKE(commit || m, pk_R)
     */
    static Polynomial encryptCommitmentAndMessage(
        const Polynomial& commitment,
        const std::vector<uint8_t>& message,
        const Polynomial& receiverPubKey,
        double sigma);

    /**
     * @brief Create traceable tag
     * T = NTRU-PKE(id_k, pk_TA)
     */
    static Polynomial createTraceableTag(
        const std::string& signerID,
        const Polynomial& taPubKey,
        int32_t n, int32_t q,
        double sigma);

    /**
     * @brief Prepare message for ring signature
     * m' = C || T || commit
     */
    static std::vector<uint8_t> prepareSignatureMessage(
        const Polynomial& ciphertext,
        const Polynomial& traceableTag,
        const Polynomial& commitment);
};

} // namespace veins
