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
 * Based on the NTRU-VRSC guide §3.1:
 * - Level I: d=512, q_sig=12289, σ_sig=165.7, β²=43533782
 * - Level V: d=1024, q_sig=12289, σ_sig=168.4, β²=87067565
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
    int32_t normBoundSig;      // β = sqrt(β²), for signature components
    int64_t betaSquared;       // exact integer β² (paper's norm bound)

    /**
     * @brief NIST Level I
     * d=512, q_sig=12289, σ_sig=165.7, β²=43533782
     */
    static NTRUParams Level1()
    {
        NTRUParams params;
        params.n = 512;
        params.q = 12289;
        params.sigma = 1.17 * std::sqrt(params.q / (2.0 * params.n)); // σ_fg ≈ 4.053
        params.s = 165.736617183;        // σ_sig (Falcon-512)
        params.sigmaTag = 165.736617183;
        params.securityLevel = 128;

        params.normBoundKey = static_cast<int32_t>(1.1 * params.sigma * std::sqrt(params.n));
        params.normBoundTrapdoor = static_cast<int32_t>(1.5 * std::sqrt(params.q) * std::sqrt(params.n));
        params.normBoundSig = 6598;
        params.betaSquared = 43533782;   // exact integer, guide §3.1

        return params;
    }

    /**
     * @brief NIST Level V (formerly Level3)
     * d=1024, q_sig=12289, σ_sig=168.4, β²=87067565
     */
    static NTRUParams Level3()
    {
        NTRUParams params;
        params.n = 1024;
        params.q = 12289;
        params.sigma = 1.17 * std::sqrt(params.q / (2.0 * params.n)); // σ_fg ≈ 2.866
        params.s = 168.388571447;        // σ_sig (Falcon-1024)
        params.sigmaTag = 168.388571447;
        params.securityLevel = 256;

        params.normBoundKey = static_cast<int32_t>(1.1 * params.sigma * std::sqrt(params.n));
        params.normBoundTrapdoor = static_cast<int32_t>(1.5 * std::sqrt(params.q) * std::sqrt(params.n));
        params.normBoundSig = 9331;
        params.betaSquared = 87067565;   // exact integer, guide §3.1

        return params;
    }

    static NTRUParams Level5() { return Level3(); }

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
        params.betaSquared = 6400;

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
