//
// NTRU-VRSC: NTRUEncrypt implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "NTRUEncrypt.h"
#include <stdexcept>
#include <algorithm>
#include <cmath>

namespace veins {

// ============================================================================
// Encryption
// ============================================================================

Polynomial NTRUEncrypt::encrypt(const Polynomial& plaintext,
                                 const Polynomial& publicKey,
                                 double sigma)
{
    if (plaintext.degree() != publicKey.degree() ||
        plaintext.modulus() != publicKey.modulus()) {
        throw std::invalid_argument("Plaintext and public key must have same n and q");
    }

    int32_t n = plaintext.degree();
    int32_t q = plaintext.modulus();

    // Sample randomness r from discrete Gaussian D_σ
    Polynomial r = sampleRandomness(n, q, sigma);

    // Compute C = r·h + P (mod q)
    Polynomial ciphertext = r * publicKey + plaintext;

    return ciphertext;
}

// ============================================================================
// Decryption
// ============================================================================

Polynomial NTRUEncrypt::decrypt(const Polynomial& ciphertext,
                                 const NTRUKeyPair& privateKey)
{
    int32_t n = ciphertext.degree();
    int32_t q = ciphertext.modulus();

    // Step 1: Multiply by private key f
    // P' = f·C = f·(r·h + P) = f·(r·g·f^{-1} + P) = r·g + f·P (mod q)
    Polynomial temp = privateKey.f * ciphertext;

    // Step 2: Center-lift coefficients to [-q/2, q/2)
    std::vector<int32_t> liftedCoeffs(n);
    for (int32_t i = 0; i < n; ++i) {
        liftedCoeffs[i] = centerLift(temp[i], q);
    }

    // Step 3: Divide by f to recover P
    // Since f·P has small coefficients and r·g is noise, we can recover P
    // by computing (f·C) · f^{-1} in Z[x] first, then reduce mod q

    // For simplified implementation: assume r·g is small enough that
    // center-lifted coefficients already give f·P in Z[x]

    Polynomial lifted(liftedCoeffs, q);

    // Multiply by f^{-1} mod q to get P
    Polynomial fInv = privateKey.f.inverse();
    Polynomial plaintext = lifted * fInv;

    return plaintext;
}

// ============================================================================
// Encoding/Decoding
// ============================================================================

Polynomial NTRUEncrypt::encode(const std::vector<uint8_t>& data, int32_t n, int32_t q)
{
    // Binary encoding: pack bits into coefficients {0, 1}
    // Each byte contributes 8 bits → 8 coefficients

    std::vector<int32_t> coeffs(n, 0);
    size_t bitIndex = 0;

    for (size_t i = 0; i < data.size() && bitIndex < static_cast<size_t>(n); ++i) {
        uint8_t byte = data[i];
        for (int bit = 0; bit < 8 && bitIndex < static_cast<size_t>(n); ++bit) {
            coeffs[bitIndex] = (byte >> bit) & 1;
            ++bitIndex;
        }
    }

    return Polynomial(coeffs, q);
}

std::vector<uint8_t> NTRUEncrypt::decode(const Polynomial& poly)
{
    // Extract bits from coefficients (inverse of encode)
    const auto& coeffs = poly.getCoeffs();
    std::vector<uint8_t> data;

    for (size_t i = 0; i < coeffs.size(); i += 8) {
        uint8_t byte = 0;
        for (int bit = 0; bit < 8 && i + bit < coeffs.size(); ++bit) {
            int32_t coeff = coeffs[i + bit];
            // Take LSB (assuming binary encoding)
            byte |= ((coeff & 1) << bit);
        }
        data.push_back(byte);
    }

    return data;
}

Polynomial NTRUEncrypt::encryptBytes(const std::vector<uint8_t>& data,
                                      const Polynomial& publicKey,
                                      double sigma)
{
    int32_t n = publicKey.degree();
    int32_t q = publicKey.modulus();

    // Encode data to polynomial
    Polynomial plaintext = encode(data, n, q);

    // Encrypt
    return encrypt(plaintext, publicKey, sigma);
}

std::vector<uint8_t> NTRUEncrypt::decryptBytes(const Polynomial& ciphertext,
                                                 const NTRUKeyPair& privateKey)
{
    // Decrypt to polynomial
    Polynomial plaintext = decrypt(ciphertext, privateKey);

    // Decode to bytes
    return decode(plaintext);
}

// ============================================================================
// Utility functions
// ============================================================================

Polynomial NTRUEncrypt::sampleRandomness(int32_t n, int32_t q, double sigma)
{
    GaussianSampler sampler(sigma);
    return sampler.samplePolynomial(n, q);
}

int32_t NTRUEncrypt::centerLift(int32_t value, int32_t q)
{
    // Reduce to [-q/2, q/2)
    value = ((value % q) + q) % q;
    if (value > q / 2) {
        value -= q;
    }
    return value;
}

bool NTRUEncrypt::checkNoiseLevel(int32_t n, int32_t q, double sigma)
{
    // Decryption succeeds if ‖r·g‖_∞ < q/2
    // For r, g ~ D_σ^n, expect ‖r·g‖_∞ ≈ σ²·sqrt(n) with high probability

    double expectedNoise = sigma * sigma * std::sqrt(static_cast<double>(n));

    // Add safety margin (6σ for high confidence)
    double maxNoise = expectedNoise * 6.0;

    return maxNoise < (q / 2.0);
}

} // namespace veins
