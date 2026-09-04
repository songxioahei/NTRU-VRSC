//
// NTRU-VRSC: GaussianSampler - Discrete Gaussian sampling
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include <cstdint>
#include <random>
#include "PolynomialRing.h"

namespace veins {

/**
 * @brief Discrete Gaussian sampler D_σ
 *
 * Samples integers from discrete Gaussian distribution with standard deviation σ:
 * P(x) ∝ exp(-π·x²/σ²)
 *
 * Used for:
 * - NTRU key generation (sampling f, g)
 * - Ring signature noise (sampling r_i)
 * - Encryption randomness
 */
class GaussianSampler {
private:
    double sigma;                    // Standard deviation
    std::mt19937_64 rng;            // Random number generator
    std::normal_distribution<double> normalDist;

public:
    /**
     * @brief Constructor
     * @param sigma Standard deviation (σ > 0)
     * @param seed Random seed (0 = use random_device)
     */
    explicit GaussianSampler(double sigma, uint64_t seed = 0);

    /**
     * @brief Sample a single integer from D_σ centered at 0
     */
    int32_t sample();

    /**
     * @brief Sample a single integer from D_σ centered at c
     */
    int32_t sample(int32_t center);

    /**
     * @brief Sample n integers from D_σ (for polynomial coefficients)
     */
    std::vector<int32_t> sampleVector(int32_t n);

    /**
     * @brief Sample a polynomial with coefficients from D_σ
     */
    Polynomial samplePolynomial(int32_t n, int32_t q);

    /**
     * @brief Sample from discrete Gaussian using rejection sampling
     * More accurate but slower than Box-Muller transform
     */
    int32_t sampleRejection();

    /**
     * @brief Get probability density at x
     */
    double density(int32_t x) const;

    /**
     * @brief Get standard deviation
     */
    double getSigma() const { return sigma; }

    /**
     * @brief Reseed the RNG
     */
    void reseed(uint64_t seed);

private:
    /**
     * @brief Sample from continuous Gaussian using Box-Muller transform
     * Then round to nearest integer (simple discretization)
     */
    int32_t sampleBoxMuller();
};

/**
 * @brief Rejection sampler for removing secret key dependency
 *
 * Implements Lyubashevsky's rejection sampling (EUROCRYPT 2012):
 * Accept sample z with probability min(D_σ(z) / M·D_{v,σ}(z), 1)
 * where M = O(1) is a bound such that statistical distance < 2^{-λ}
 */
class RejectionSampler {
private:
    double sigma;
    double M;  // Rejection bound (typically e^{12/σ + 1/(2σ²)} for good parameters)
    std::mt19937_64 rng;
    std::uniform_real_distribution<double> uniformDist;

public:
    /**
     * @brief Constructor
     * @param sigma Standard deviation
     * @param M Rejection sampling constant (default computed from σ)
     */
    explicit RejectionSampler(double sigma, double M = 0.0, uint64_t seed = 0);

    /**
     * @brief Test if sample z should be accepted
     * @param z The candidate sample
     * @param v The secret-dependent center
     * @return true if accepted, false if rejected (resample)
     */
    bool accept(int32_t z, int32_t v);

    /**
     * @brief Test if polynomial sample z should be accepted
     */
    bool accept(const Polynomial& z, const Polynomial& v);

    /**
     * @brief Get expected number of iterations until acceptance
     */
    double expectedIterations() const { return M; }

private:
    /**
     * @brief Compute probability ratio D_σ(z) / D_{v,σ}(z)
     */
    double probabilityRatio(int32_t z, int32_t v) const;
};

} // namespace veins
