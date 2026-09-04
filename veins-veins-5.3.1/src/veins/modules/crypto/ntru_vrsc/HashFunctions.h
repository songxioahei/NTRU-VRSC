//
// NTRU-VRSC: HashFunctions - Cryptographic hash functions H1, H2, H3
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include <vector>
#include <cstdint>
#include <string>
#include "PolynomialRing.h"

namespace veins {

/**
 * @brief Cryptographic hash functions for NTRU-VRSC
 *
 * Based on SHA-256 (or SHA-3 if available) for random oracle model.
 *
 * Hash functions used in the scheme:
 * - H1: {0,1}* → R_q  (commitment hash, maps to polynomial)
 * - H2: {0,1}* → {0,1}^λ (binding hash, outputs bit string)
 * - H3: R_q × {0,1}* → R_q (challenge hash for ring signature)
 */
class HashFunctions {
public:
    /**
     * @brief Initialize hash functions with security parameter
     * @param securityBits Security level (128, 192, or 256)
     */
    static void initialize(int securityBits = 128);

    /**
     * @brief H1: Commitment hash {0,1}* → R_q
     *
     * Maps arbitrary-length input to a polynomial in R_q.
     * Used for: commit = H1(cert_k || m || L || pk_R || pk_TA)
     *
     * @param input Arbitrary binary data
     * @param n Polynomial degree
     * @param q Modulus
     * @return Polynomial with coefficients in Z_q
     */
    static Polynomial H1(const std::vector<uint8_t>& input, int32_t n, int32_t q);

    /**
     * @brief H1 with string input (convenience wrapper)
     */
    static Polynomial H1(const std::string& input, int32_t n, int32_t q);

    /**
     * @brief H2: Binding hash {0,1}* → {0,1}^λ
     *
     * Standard cryptographic hash outputting fixed-length bit string.
     * Used for: binding signatures to ciphertexts
     *
     * @param input Arbitrary binary data
     * @return Hash digest (32 bytes for SHA-256, 64 bytes for SHA-512)
     */
    static std::vector<uint8_t> H2(const std::vector<uint8_t>& input);

    /**
     * @brief H2 with string input
     */
    static std::vector<uint8_t> H2(const std::string& input);

    /**
     * @brief H3: Challenge hash R_q × {0,1}* → R_q
     *
     * Ring signature challenge hash.
     * Used for: v = H3(Σ(r_i,0 + r_i,1·h_i), L, m', I)
     *
     * @param poly Polynomial input
     * @param data Additional binary data
     * @param n Output polynomial degree
     * @param q Output modulus
     * @return Challenge polynomial
     */
    static Polynomial H3(const Polynomial& poly, const std::vector<uint8_t>& data, int32_t n, int32_t q);

    /**
     * @brief H3 with string data
     */
    static Polynomial H3(const Polynomial& poly, const std::string& data, int32_t n, int32_t q);

    /**
     * @brief Generic hash: {0,1}* → {0,1}^λ (SHA-256 wrapper)
     */
    static std::vector<uint8_t> sha256(const std::vector<uint8_t>& input);
    static std::vector<uint8_t> sha256(const std::string& input);

    /**
     * @brief Encode polynomial to byte array
     */
    static std::vector<uint8_t> encodePolynomial(const Polynomial& poly);

    /**
     * @brief Decode byte array to polynomial
     */
    static Polynomial decodePolynomial(const std::vector<uint8_t>& bytes, int32_t n, int32_t q);

    /**
     * @brief Concatenate multiple byte vectors
     */
    static std::vector<uint8_t> concat(const std::vector<std::vector<uint8_t>>& parts);

private:
    static int securityLevel;

    /**
     * @brief Expand hash output to n coefficients mod q using SHAKE or repeated hashing
     */
    static std::vector<int32_t> expandHashToCoeffs(const std::vector<uint8_t>& hash, int32_t n, int32_t q);

    /**
     * @brief Simple SHA-256 implementation (internal, portable)
     * Uses standard algorithm - can be replaced with OpenSSL/libsodium if available
     */
    static void sha256Internal(const uint8_t* data, size_t len, uint8_t* output);
};

} // namespace veins
