//
// NTRU-VRSC: KMAC256 - KECCAK Message Authentication Code
// Copyright (C) 2024
//
// Based on NIST SP 800-185
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include <vector>
#include <cstdint>
#include <string>

namespace veins {

/**
 * @brief KMAC256 - Keccak Message Authentication Code with 256-bit security
 *
 * Implements NIST SP 800-185 KMAC256 based on cSHAKE256.
 *
 * KMAC256(K, X, L, S) = cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L, "KMAC", S)
 */
class KMAC256 {
public:
    /**
     * @brief Compute KMAC256
     *
     * @param key Secret key (arbitrary length)
     * @param data Input data
     * @param output_len Output length in bytes
     * @param customization Customization string (e.g., "TAG", "SEED")
     * @return MAC tag of output_len bytes
     */
    static std::vector<uint8_t> compute(
        const std::vector<uint8_t>& key,
        const std::vector<uint8_t>& data,
        size_t output_len,
        const std::string& customization = ""
    );

    /**
     * @brief Compute KMAC256 with separate key and data inputs
     */
    static std::vector<uint8_t> compute(
        const uint8_t* key, size_t key_len,
        const uint8_t* data, size_t data_len,
        size_t output_len,
        const std::string& customization = ""
    );

private:
    // Helper functions for NIST encoding
    static std::vector<uint8_t> left_encode(size_t value);
    static std::vector<uint8_t> right_encode(size_t value);
    static std::vector<uint8_t> encode_string(const std::vector<uint8_t>& s);
    static std::vector<uint8_t> bytepad(const std::vector<uint8_t>& x, size_t w);
};

} // namespace veins
