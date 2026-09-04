//
// NTRU-VRSC: HashFunctions implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "HashFunctions.h"
#include <cstring>
#include <sstream>
#include <iomanip>

namespace veins {

int HashFunctions::securityLevel = 128;

// ============================================================================
// Initialization
// ============================================================================

void HashFunctions::initialize(int securityBits)
{
    securityLevel = securityBits;
}

// ============================================================================
// H1: Commitment hash {0,1}* → R_q
// ============================================================================

Polynomial HashFunctions::H1(const std::vector<uint8_t>& input, int32_t n, int32_t q)
{
    // Hash input to get seed
    auto hash = sha256(input);

    // Expand to n coefficients mod q
    auto coeffs = expandHashToCoeffs(hash, n, q);

    return Polynomial(coeffs, q);
}

Polynomial HashFunctions::H1(const std::string& input, int32_t n, int32_t q)
{
    std::vector<uint8_t> bytes(input.begin(), input.end());
    return H1(bytes, n, q);
}

// ============================================================================
// H2: Binding hash {0,1}* → {0,1}^λ
// ============================================================================

std::vector<uint8_t> HashFunctions::H2(const std::vector<uint8_t>& input)
{
    return sha256(input);
}

std::vector<uint8_t> HashFunctions::H2(const std::string& input)
{
    std::vector<uint8_t> bytes(input.begin(), input.end());
    return sha256(bytes);
}

// ============================================================================
// H3: Challenge hash R_q × {0,1}* → R_q
// ============================================================================

Polynomial HashFunctions::H3(const Polynomial& poly, const std::vector<uint8_t>& data, int32_t n, int32_t q)
{
    // Encode polynomial
    auto polyBytes = encodePolynomial(poly);

    // Concatenate poly || data
    auto combined = concat({polyBytes, data});

    // Hash and expand to polynomial
    return H1(combined, n, q);
}

Polynomial HashFunctions::H3(const Polynomial& poly, const std::string& data, int32_t n, int32_t q)
{
    std::vector<uint8_t> dataBytes(data.begin(), data.end());
    return H3(poly, dataBytes, n, q);
}

// ============================================================================
// SHA-256 wrapper
// ============================================================================

std::vector<uint8_t> HashFunctions::sha256(const std::vector<uint8_t>& input)
{
    std::vector<uint8_t> output(32);
    sha256Internal(input.data(), input.size(), output.data());
    return output;
}

std::vector<uint8_t> HashFunctions::sha256(const std::string& input)
{
    std::vector<uint8_t> bytes(input.begin(), input.end());
    return sha256(bytes);
}

// ============================================================================
// Polynomial encoding/decoding
// ============================================================================

std::vector<uint8_t> HashFunctions::encodePolynomial(const Polynomial& poly)
{
    std::vector<uint8_t> bytes;
    const auto& coeffs = poly.getCoeffs();

    // Encode each coefficient as 4 bytes (int32_t)
    for (int32_t c : coeffs) {
        bytes.push_back((c >> 24) & 0xFF);
        bytes.push_back((c >> 16) & 0xFF);
        bytes.push_back((c >> 8) & 0xFF);
        bytes.push_back(c & 0xFF);
    }

    return bytes;
}

Polynomial HashFunctions::decodePolynomial(const std::vector<uint8_t>& bytes, int32_t n, int32_t q)
{
    if (bytes.size() < static_cast<size_t>(n * 4)) {
        throw std::invalid_argument("Insufficient bytes for polynomial");
    }

    std::vector<int32_t> coeffs(n);
    for (int32_t i = 0; i < n; ++i) {
        int32_t c = (static_cast<int32_t>(bytes[i * 4]) << 24) |
                    (static_cast<int32_t>(bytes[i * 4 + 1]) << 16) |
                    (static_cast<int32_t>(bytes[i * 4 + 2]) << 8) |
                    static_cast<int32_t>(bytes[i * 4 + 3]);
        coeffs[i] = c;
    }

    return Polynomial(coeffs, q);
}

// ============================================================================
// Utility functions
// ============================================================================

std::vector<uint8_t> HashFunctions::concat(const std::vector<std::vector<uint8_t>>& parts)
{
    size_t totalSize = 0;
    for (const auto& part : parts) {
        totalSize += part.size();
    }

    std::vector<uint8_t> result;
    result.reserve(totalSize);

    for (const auto& part : parts) {
        result.insert(result.end(), part.begin(), part.end());
    }

    return result;
}

std::vector<int32_t> HashFunctions::expandHashToCoeffs(const std::vector<uint8_t>& hash, int32_t n, int32_t q)
{
    // Use hash as seed for deterministic expansion
    // Repeatedly hash with counter until we have n coefficients

    std::vector<int32_t> coeffs;
    coeffs.reserve(n);

    uint32_t counter = 0;
    while (static_cast<int32_t>(coeffs.size()) < n) {
        // Hash || counter
        std::vector<uint8_t> input = hash;
        input.push_back((counter >> 24) & 0xFF);
        input.push_back((counter >> 16) & 0xFF);
        input.push_back((counter >> 8) & 0xFF);
        input.push_back(counter & 0xFF);

        auto digest = sha256(input);

        // Extract coefficients from digest
        for (size_t i = 0; i + 3 < digest.size() && static_cast<int32_t>(coeffs.size()) < n; i += 4) {
            uint32_t val = (static_cast<uint32_t>(digest[i]) << 24) |
                           (static_cast<uint32_t>(digest[i + 1]) << 16) |
                           (static_cast<uint32_t>(digest[i + 2]) << 8) |
                           static_cast<uint32_t>(digest[i + 3]);

            // Reduce mod q and center to [-q/2, q/2)
            int32_t coeff = static_cast<int32_t>(val % q);
            if (coeff > q / 2) {
                coeff -= q;
            }
            coeffs.push_back(coeff);
        }

        ++counter;
    }

    coeffs.resize(n);
    return coeffs;
}

// ============================================================================
// SHA-256 internal implementation (portable, self-contained)
// Based on FIPS 180-4 specification
// ============================================================================

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static inline uint32_t rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

static inline uint32_t ch(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (~x & z);
}

static inline uint32_t maj(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (x & z) ^ (y & z);
}

static inline uint32_t sigma0(uint32_t x) {
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22);
}

static inline uint32_t sigma1(uint32_t x) {
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25);
}

static inline uint32_t gamma0(uint32_t x) {
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3);
}

static inline uint32_t gamma1(uint32_t x) {
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10);
}

void HashFunctions::sha256Internal(const uint8_t* data, size_t len, uint8_t* output)
{
    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    // Padding
    size_t paddedLen = ((len + 8) / 64 + 1) * 64;
    std::vector<uint8_t> padded(paddedLen, 0);
    std::memcpy(padded.data(), data, len);
    padded[len] = 0x80;

    // Append length in bits (big-endian)
    uint64_t bitLen = len * 8;
    for (int i = 0; i < 8; ++i) {
        padded[paddedLen - 1 - i] = (bitLen >> (i * 8)) & 0xFF;
    }

    // Process blocks
    for (size_t offset = 0; offset < paddedLen; offset += 64) {
        uint32_t w[64];

        // Prepare message schedule
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(padded[offset + i * 4]) << 24) |
                   (static_cast<uint32_t>(padded[offset + i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(padded[offset + i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(padded[offset + i * 4 + 3]);
        }

        for (int i = 16; i < 64; ++i) {
            w[i] = gamma1(w[i - 2]) + w[i - 7] + gamma0(w[i - 15]) + w[i - 16];
        }

        // Initialize working variables
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], h7 = h[7];

        // Main loop
        for (int i = 0; i < 64; ++i) {
            uint32_t t1 = h7 + sigma1(e) + ch(e, f, g) + K[i] + w[i];
            uint32_t t2 = sigma0(a) + maj(a, b, c);
            h7 = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }

        // Update hash values
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += h7;
    }

    // Output hash (big-endian)
    for (int i = 0; i < 8; ++i) {
        output[i * 4] = (h[i] >> 24) & 0xFF;
        output[i * 4 + 1] = (h[i] >> 16) & 0xFF;
        output[i * 4 + 2] = (h[i] >> 8) & 0xFF;
        output[i * 4 + 3] = h[i] & 0xFF;
    }
}

} // namespace veins
