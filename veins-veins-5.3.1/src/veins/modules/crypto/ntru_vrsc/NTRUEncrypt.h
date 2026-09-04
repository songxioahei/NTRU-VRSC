//
// NTRU-VRSC: NTRUEncrypt - NTRU public-key encryption
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "PolynomialRing.h"
#include "NTRUKeyGen.h"
#include "GaussianSampler.h"
#include <vector>
#include <cstdint>

namespace veins {

/**
 * @brief NTRU public-key encryption (NTRUEncrypt)
 *
 * Classic NTRU encryption scheme (Hoffstein et al. ANTS 1998):
 * - Encryption: C = r·h + P (mod q)
 * - Decryption: P' = f·C (mod q), decode P from P'
 *
 * Used in NTRU-VRSC for:
 * - Encrypting commitment and message: C = r·h_R + encode(commit || m)
 * - Encrypting traceable tag: T = r_tag·h_TA + encode(id_k)
 */
class NTRUEncrypt {
public:
    /**
     * @brief Encrypt plaintext polynomial under public key h
     *
     * @param plaintext Plaintext polynomial P ∈ R_q
     * @param publicKey NTRU public key h = g·f^{-1} mod q
     * @param sigma Standard deviation for randomness r
     * @return Ciphertext C = r·h + P (mod q)
     */
    static Polynomial encrypt(const Polynomial& plaintext,
                              const Polynomial& publicKey,
                              double sigma);

    /**
     * @brief Decrypt ciphertext using private key (f, g)
     *
     * @param ciphertext Ciphertext C ∈ R_q
     * @param privateKey NTRU private key (f, g, F, G)
     * @return Plaintext polynomial P
     * @throws std::runtime_error if decryption fails (noise too large)
     */
    static Polynomial decrypt(const Polynomial& ciphertext,
                              const NTRUKeyPair& privateKey);

    /**
     * @brief Encode byte array to polynomial
     *
     * Maps bytes to polynomial coefficients in Z_q.
     * Multiple encoding schemes available:
     * - Binary: each bit → coefficient ∈ {0, 1}
     * - Ternary: pack into ternary digits
     * - Full range: use full Z_q range
     */
    static Polynomial encode(const std::vector<uint8_t>& data, int32_t n, int32_t q);

    /**
     * @brief Decode polynomial to byte array
     */
    static std::vector<uint8_t> decode(const Polynomial& poly);

    /**
     * @brief Encrypt byte array (convenience wrapper)
     */
    static Polynomial encryptBytes(const std::vector<uint8_t>& data,
                                    const Polynomial& publicKey,
                                    double sigma);

    /**
     * @brief Decrypt to byte array
     */
    static std::vector<uint8_t> decryptBytes(const Polynomial& ciphertext,
                                              const NTRUKeyPair& privateKey);

    /**
     * @brief Check if decryption will succeed (noise bounds)
     *
     * Decryption succeeds if ‖r·g‖_∞ < q/2 where r is encryption randomness.
     * This checks the expected noise level given sigma.
     */
    static bool checkNoiseLevel(int32_t n, int32_t q, double sigma);

private:
    /**
     * @brief Sample encryption randomness r from D_σ
     */
    static Polynomial sampleRandomness(int32_t n, int32_t q, double sigma);

    /**
     * @brief Center-lift: reduce mod q to range [-q/2, q/2)
     */
    static int32_t centerLift(int32_t value, int32_t q);
};

} // namespace veins
