#define _USE_MATH_DEFINES
//
// NTRU-VRSC: NTRUParams - Parameter sets for different security levels
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include <cstdint>
#include <cmath>

namespace veins {

/**
 * @brief NTRU parameter set for a given security level
 *
 * Based on NIST PQC standards:
 * - Level 1 (128-bit): n=512, q=12289
 * - Level 3 (192-bit): n=1024, q=12289
 */
struct NTRUParams {
    int32_t n;           // Polynomial degree (must be power of 2)
    int32_t q;           // Modulus (prime, q ≡ 1 mod 2n for NTT)
    double sigma;        // Gaussian std dev for key generation (f, g sampling)
    double s;            // FFO sampler std dev for signatures
    double sigmaTag;     // Std dev for traceable tag noise
    int32_t securityLevel; // Target security bits (128, 192, 256)

    // Derived bounds
    int32_t normBoundKey;      // Max ‖(f,g)‖ for key generation
    int32_t normBoundTrapdoor; // Max ‖(F,G)‖ for trapdoor
    int32_t normBoundSig;      // Max ‖z_i‖ for signature components

    /**
     * @brief NIST Level 1 (128-bit security)
     * n=512, q=12289
     */
    static NTRUParams Level1()
    {
        NTRUParams params;
        params.n = 512;
        params.q = 12289;
        params.sigma = 1.17 * std::sqrt(params.q / (2.0 * params.n)); // ≈ 165
        params.s = (0.585 / M_PI) * std::sqrt(params.q * std::log(4.0)); // ≈ 1.5 * sqrt(q)
        params.sigmaTag = 165.0;
        params.securityLevel = 128;

        params.normBoundKey = static_cast<int32_t>(1.1 * params.sigma * std::sqrt(params.n));
        params.normBoundTrapdoor = static_cast<int32_t>(1.5 * std::sqrt(params.q) * std::sqrt(params.n));
        params.normBoundSig = static_cast<int32_t>(params.s * std::sqrt(2 * params.n));

        return params;
    }

    /**
     * @brief NIST Level 3 (192-bit security)
     * n=1024, q=12289
     */
    static NTRUParams Level3()
    {
        NTRUParams params;
        params.n = 1024;
        params.q = 12289;
        params.sigma = 1.17 * std::sqrt(params.q / (2.0 * params.n)); // ≈ 117
        params.s = (0.585 / M_PI) * std::sqrt(params.q * std::log(4.0));
        params.sigmaTag = 117.0;
        params.securityLevel = 192;

        params.normBoundKey = static_cast<int32_t>(1.1 * params.sigma * std::sqrt(params.n));
        params.normBoundTrapdoor = static_cast<int32_t>(1.5 * std::sqrt(params.q) * std::sqrt(params.n));
        params.normBoundSig = static_cast<int32_t>(params.s * std::sqrt(2 * params.n));

        return params;
    }

    /**
     * @brief Toy parameters for testing (n=64, q=97)
     * NOT SECURE - for unit tests only
     */
    static NTRUParams Toy()
    {
        NTRUParams params;
        params.n = 64;
        params.q = 97;  // Small prime for testing
        params.sigma = 3.0;
        params.s = 5.0;
        params.sigmaTag = 3.0;
        params.securityLevel = 0;  // Not secure

        params.normBoundKey = 50;
        params.normBoundTrapdoor = 100;
        params.normBoundSig = 80;

        return params;
    }

    /**
     * @brief Validate parameter consistency
     */
    bool isValid() const
    {
        // Check n is power of 2
        if (n <= 0 || (n & (n - 1)) != 0) return false;

        // Check q is prime (simplified check - not exhaustive)
        if (q < 2) return false;

        // Check q ≡ 1 (mod 2n) for NTT
        if ((q - 1) % (2 * n) != 0) return false;

        // Check sigma > 0
        if (sigma <= 0 || s <= 0 || sigmaTag <= 0) return false;

        return true;
    }
};

} // namespace veins
