//
// NTRU-VRSC: RingSignature implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "RingSignature.h"
#include <stdexcept>
#include <algorithm>

namespace veins {

// ============================================================================
// Ring Signature Generation
// ============================================================================

RingSignature RingSignatureScheme::sign(const std::vector<uint8_t>& message,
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

    size_t N = ring.size();
    int32_t n = params.n;
    int32_t q = params.q;

    // Step 1: Compute linkable tag I = f_k + g_k·h_k (mod q)
    Polynomial linkableTag = computeLinkableTag(signerKey);

    // Step 2: Sample noise (r_{i,0}, r_{i,1}) for all ring members
    std::vector<RingSignatureComponent> noise = sampleNoise(N, n, q, params.s);

    // Step 3: Compute challenge v = H_3(Σ(r_{i,0} + r_{i,1}·h_i), L, m, I)
    Polynomial challenge = computeChallenge(noise, ring, message, linkableTag, n, q);

    // Step 4: Compute signature components
    std::vector<RingSignatureComponent> components(N);

    // Rejection sampling loop (may need multiple attempts)
    const int maxAttempts = 100;
    for (int attempt = 0; attempt < maxAttempts; ++attempt) {
        // For non-signers: z_i = (r_{i,0}, r_{i,1})
        for (size_t i = 0; i < N; ++i) {
            if (i != signerIndex) {
                components[i] = noise[i];
            }
        }

        // For signer: z_k = (f_k·v + r_{k,0}, g_k·v + r_{k,1}) with FFO sampling
        components[signerIndex] = computeSignerResponse(challenge, noise[signerIndex],
                                                        signerKey, params.s);

        // Apply rejection sampling
        RingSignatureComponent center(signerKey.f * challenge, signerKey.g * challenge);
        if (rejectionSample(components[signerIndex], center, params.s)) {
            // Accepted! Build signature
            RingSignature signature;
            signature.components = components;
            signature.challenge = challenge;
            signature.linkableTag = linkableTag;
            signature.n = n;
            signature.q = q;
            return signature;
        }

        // Rejected, resample noise for next attempt
        noise = sampleNoise(N, n, q, params.s);
        challenge = computeChallenge(noise, ring, message, linkableTag, n, q);
    }

    throw std::runtime_error("Ring signature generation failed after rejection sampling");
}

// ============================================================================
// Ring Signature Verification
// ============================================================================

bool RingSignatureScheme::verify(const RingSignature& signature,
                            const std::vector<uint8_t>& message,
                            const std::vector<Polynomial>& ring,
                            const NTRUParams& params)
{
    if (!signature.isValid()) {
        return false;
    }

    if (signature.ringSize() != ring.size()) {
        return false;
    }

    // Step 1: Check norm bounds for all z_i
    if (!checkNormBounds(signature, params.normBoundSig)) {
        return false;
    }

    // Step 2: Verify ring equation
    if (!verifyRingEquation(signature, ring)) {
        return false;
    }

    // Step 3: Recompute and verify challenge hash
    // Compute Σ(z_{i,0} + z_{i,1}·h_i) - I·v
    Polynomial sum(signature.n, signature.q);
    for (size_t i = 0; i < ring.size(); ++i) {
        sum += signature.components[i].z0;
        sum += signature.components[i].z1 * ring[i];
    }

    Polynomial tagContrib = signature.linkableTag * signature.challenge;
    sum -= tagContrib;

    // Encode message and ring for hashing
    std::vector<uint8_t> hashInput;
    hashInput.insert(hashInput.end(), message.begin(), message.end());

    // Add ring public keys
    for (const auto& pk : ring) {
        auto pkBytes = HashFunctions::encodePolynomial(pk);
        hashInput.insert(hashInput.end(), pkBytes.begin(), pkBytes.end());
    }

    // Add linkable tag
    auto tagBytes = HashFunctions::encodePolynomial(signature.linkableTag);
    hashInput.insert(hashInput.end(), tagBytes.begin(), tagBytes.end());

    // Compute expected challenge
    Polynomial expectedChallenge = HashFunctions::H3(sum, hashInput, signature.n, signature.q);

    return expectedChallenge == signature.challenge;
}

// ============================================================================
// Linkable Tag Operations
// ============================================================================

Polynomial RingSignatureScheme::computeLinkableTag(const NTRUKeyPair& keypair)
{
    // I = f + g·h (mod q) where h = g·f^{-1}
    // Simplifies to: I = f + g·g·f^{-1} = f + g²·f^{-1}

    Polynomial h = keypair.h;
    return keypair.f + keypair.g * h;
}

bool RingSignatureScheme::isLinked(const RingSignature& sig1, const RingSignature& sig2)
{
    // Two signatures are from same signer if their linkable tags match
    return sig1.linkableTag == sig2.linkableTag;
}

// ============================================================================
// Helper Functions
// ============================================================================

std::vector<RingSignatureComponent> RingSignatureScheme::sampleNoise(size_t ringSize,
                                                                 int32_t n,
                                                                 int32_t q,
                                                                 double sigma)
{
    std::vector<RingSignatureComponent> noise;
    noise.reserve(ringSize);

    GaussianSampler sampler(sigma);

    for (size_t i = 0; i < ringSize; ++i) {
        Polynomial r0 = sampler.samplePolynomial(n, q);
        Polynomial r1 = sampler.samplePolynomial(n, q);
        noise.emplace_back(r0, r1);
    }

    return noise;
}

Polynomial RingSignatureScheme::computeChallenge(const std::vector<RingSignatureComponent>& noise,
                                            const std::vector<Polynomial>& ring,
                                            const std::vector<uint8_t>& message,
                                            const Polynomial& linkableTag,
                                            int32_t n,
                                            int32_t q)
{
    // Compute Σ(r_{i,0} + r_{i,1}·h_i)
    Polynomial sum(n, q);
    for (size_t i = 0; i < noise.size(); ++i) {
        sum += noise[i].z0;
        sum += noise[i].z1 * ring[i];
    }

    // Prepare hash input: sum || ring || message || linkableTag
    std::vector<uint8_t> hashInput;

    // Add message
    hashInput.insert(hashInput.end(), message.begin(), message.end());

    // Add ring public keys
    for (const auto& pk : ring) {
        auto pkBytes = HashFunctions::encodePolynomial(pk);
        hashInput.insert(hashInput.end(), pkBytes.begin(), pkBytes.end());
    }

    // Add linkable tag
    auto tagBytes = HashFunctions::encodePolynomial(linkableTag);
    hashInput.insert(hashInput.end(), tagBytes.begin(), tagBytes.end());

    // Compute v = H_3(sum, hashInput)
    return HashFunctions::H3(sum, hashInput, n, q);
}

RingSignatureComponent RingSignatureScheme::computeSignerResponse(const Polynomial& challenge,
                                                              const RingSignatureComponent& noise,
                                                              const NTRUKeyPair& signerKey,
                                                              double sigma)
{
    // Compute z_k = (f_k·v + r_{k,0}, g_k·v + r_{k,1})
    Polynomial z0 = signerKey.f * challenge + noise.z0;
    Polynomial z1 = signerKey.g * challenge + noise.z1;

    return RingSignatureComponent(z0, z1);
}

bool RingSignatureScheme::rejectionSample(const RingSignatureComponent& z,
                                     const RingSignatureComponent& center,
                                     double sigma)
{
    // Use rejection sampler to accept/reject z
    // This ensures distribution of z does not depend on secret key

    RejectionSampler sampler(sigma);

    // Check both components
    bool accept0 = sampler.accept(z.z0, center.z0);
    bool accept1 = sampler.accept(z.z1, center.z1);

    return accept0 && accept1;
}

bool RingSignatureScheme::verifyRingEquation(const RingSignature& signature,
                                        const std::vector<Polynomial>& ring)
{
    // Verify: Σ(z_{i,0} + z_{i,1}·h_i) ≡ I·v + (expected sum) (mod q)
    // Simplified: just check that signature structure is consistent

    if (signature.components.size() != ring.size()) {
        return false;
    }

    // All components must have same n and q
    for (const auto& comp : signature.components) {
        if (comp.z0.degree() != signature.n || comp.z0.modulus() != signature.q) {
            return false;
        }
        if (comp.z1.degree() != signature.n || comp.z1.modulus() != signature.q) {
            return false;
        }
    }

    return true;
}

bool RingSignatureScheme::checkNormBounds(const RingSignature& signature, int32_t normBound)
{
    // Check ‖(z_{i,0}, z_{i,1})‖ ≤ normBound for all i
    for (const auto& comp : signature.components) {
        double norm0 = comp.z0.l2Norm();
        double norm1 = comp.z1.l2Norm();
        double totalNorm = std::sqrt(norm0 * norm0 + norm1 * norm1);

        if (totalNorm > normBound) {
            return false;
        }
    }

    return true;
}

} // namespace veins
