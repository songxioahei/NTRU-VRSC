//
// NTRU-VRSC: RingSignature - NTRU lattice-based ring signature
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "PolynomialRing.h"
#include "NTRUKeyGen.h"
#include "FFOSampler.h"
#include "GaussianSampler.h"
#include "HashFunctions.h"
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
 * @brief Complete ring signature
 *
 * Signature σ = ((z_{i,0}, z_{i,1})_{i=1}^N, v, I) where:
 * - z_i: signature components for each ring member
 * - v: challenge hash
 * - I: linkable tag (for same-signer detection and tracing)
 */
struct RingSignature {
    std::vector<RingSignatureComponent> components;  // (z_{i,0}, z_{i,1}) for i=1..N
    Polynomial challenge;                             // v = H_3(...)
    Polynomial linkableTag;                          // I = f_k + g_k·h_k

    int32_t n;  // Polynomial degree
    int32_t q;  // Modulus

    RingSignature() : n(0), q(0) {}

    bool isValid() const {
        return !components.empty() && !challenge.isZero() && n > 0 && q > 0;
    }

    size_t ringSize() const { return components.size(); }
};

/**
 * @brief NTRU ring signature scheme
 *
 * Based on CIN2022 (Ye et al.) with Falcon-style FFO sampling.
 *
 * Algorithm (Section 4.2.4 of paper):
 * 1. Sample noise (r_{i,0}, r_{i,1}) for each ring member
 * 2. Compute challenge v = H_3(Σ(r_{i,0} + r_{i,1}·h_i), L, m, I)
 * 3. For signer k: compute z_k = (f_k·v + r_{k,0}, g_k·v + r_{k,1}) via FFO
 * 4. Apply rejection sampling to hide signer identity
 * 5. Output σ = (z_i, v, I)
 */
class RingSignatureScheme {
public:
    /**
     * @brief Sign message with ring signature
     *
     * @param message Message to sign
     * @param ring Public keys of all ring members h_1, ..., h_N
     * @param signerIndex Index k of actual signer (0-based)
     * @param signerKey Signer's private key (f_k, g_k, F_k, G_k)
     * @param params NTRU parameters
     * @return Ring signature σ
     */
    static RingSignature sign(const std::vector<uint8_t>& message,
                              const std::vector<Polynomial>& ring,
                              size_t signerIndex,
                              const NTRUKeyPair& signerKey,
                              const NTRUParams& params);

    /**
     * @brief Verify ring signature
     *
     * @param signature Ring signature σ
     * @param message Original message
     * @param ring Public keys h_1, ..., h_N
     * @param params NTRU parameters
     * @return true if signature is valid
     */
    static bool verify(const RingSignature& signature,
                       const std::vector<uint8_t>& message,
                       const std::vector<Polynomial>& ring,
                       const NTRUParams& params);

    /**
     * @brief Compute linkable tag I = f + g·h (mod q)
     *
     * Tag is deterministic for a given keypair, allowing same-signer detection.
     */
    static Polynomial computeLinkableTag(const NTRUKeyPair& keypair);

    /**
     * @brief Check if two signatures are from same signer (via linkable tag)
     */
    static bool isLinked(const RingSignature& sig1, const RingSignature& sig2);

private:
    /**
     * @brief Sample noise components (r_{i,0}, r_{i,1}) for all ring members
     */
    static std::vector<RingSignatureComponent> sampleNoise(size_t ringSize,
                                                            int32_t n,
                                                            int32_t q,
                                                            double sigma);

    /**
     * @brief Compute challenge hash v = H_3(Σ(r_{i,0} + r_{i,1}·h_i), L, m, I)
     */
    static Polynomial computeChallenge(const std::vector<RingSignatureComponent>& noise,
                                       const std::vector<Polynomial>& ring,
                                       const std::vector<uint8_t>& message,
                                       const Polynomial& linkableTag,
                                       int32_t n,
                                       int32_t q);

    /**
     * @brief Compute signer's response using FFO sampler
     *
     * z_k = (f_k·v + r_{k,0}, g_k·v + r_{k,1})
     * with rejection sampling to ensure distribution independence
     */
    static RingSignatureComponent computeSignerResponse(const Polynomial& challenge,
                                                         const RingSignatureComponent& noise,
                                                         const NTRUKeyPair& signerKey,
                                                         double sigma);

    /**
     * @brief Apply rejection sampling (Lyubashevsky's algorithm)
     *
     * Accept z with probability min(D_σ(z) / M·D_{s·v,σ}(z), 1)
     * to remove dependency on secret key (f, g)
     */
    static bool rejectionSample(const RingSignatureComponent& z,
                                 const RingSignatureComponent& center,
                                 double sigma);

    /**
     * @brief Verify ring equation: Σ(z_{i,0} + z_{i,1}·h_i) = I·v + Σ(r_{i,0} + r_{i,1}·h_i)
     *
     * Equivalent to: Σ(z_{i,0} + z_{i,1}·h_i) - I·v = H_3(...)
     */
    static bool verifyRingEquation(const RingSignature& signature,
                                    const std::vector<Polynomial>& ring);

    /**
     * @brief Check norm bound: ‖z_i‖ ≤ normBound for all i
     */
    static bool checkNormBounds(const RingSignature& signature, int32_t normBound);
};

} // namespace veins
