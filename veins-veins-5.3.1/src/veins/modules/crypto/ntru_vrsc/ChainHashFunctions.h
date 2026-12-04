//
// NTRU-VRSC: Enhanced Hash Functions for Chain Ring Signature
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "HashFunctions.h"

namespace veins {

/**
 * @brief H_tgt: HashToPoint with rejection sampling
 *
 * Maps arbitrary input to R_q using 5q rejection sampling rule.
 * Ensures uniform distribution over R_q.
 *
 * @param input Input data
 * @param n Polynomial degree
 * @param q Modulus
 * @return Polynomial uniformly distributed in R_q
 */
Polynomial HashToPoint(const std::vector<uint8_t>& input, int32_t n, int32_t q,
                       size_t* wordsUsed = nullptr);

/**
 * @brief H_chn: Chain hash function
 *
 * Outputs 2λ = 32 bytes for chain signature.
 *
 * @param input Input data
 * @return 32-byte hash
 */
std::vector<uint8_t> H_chain(const std::vector<uint8_t>& input);

/**
 * @brief UniformRq: Uniform sampling in R_q
 *
 * Samples a polynomial uniformly from R_q using 5q rejection rule.
 *
 * @param seed Random seed
 * @param n Polynomial degree
 * @param q Modulus
 * @return Uniformly random polynomial in R_q
 */
Polynomial UniformRq(const std::vector<uint8_t>& seed, int32_t n, int32_t q);

/**
 * @brief Compute parameter digest pp_ver
 *
 * @param params_encoded Encoded parameters (62 bytes)
 * @return 32-byte digest
 */
std::vector<uint8_t> ComputeParamDigest(const std::vector<uint8_t>& params_encoded);

} // namespace veins
