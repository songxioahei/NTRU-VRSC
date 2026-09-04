#define _USE_MATH_DEFINES
//
// NTRU-VRSC: GaussianSampler implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "GaussianSampler.h"
#include <cmath>
#include <stdexcept>

namespace veins {

// ============================================================================
// GaussianSampler
// ============================================================================

GaussianSampler::GaussianSampler(double sigma, uint64_t seed)
    : sigma(sigma), normalDist(0.0, sigma)
{
    if (sigma <= 0) {
        throw std::invalid_argument("sigma must be positive");
    }

    if (seed == 0) {
        std::random_device rd;
        seed = rd();
    }
    rng.seed(seed);
}

int32_t GaussianSampler::sample()
{
    return sampleBoxMuller();
}

int32_t GaussianSampler::sample(int32_t center)
{
    return center + sampleBoxMuller();
}

std::vector<int32_t> GaussianSampler::sampleVector(int32_t n)
{
    std::vector<int32_t> result(n);
    for (int32_t i = 0; i < n; ++i) {
        result[i] = sample();
    }
    return result;
}

Polynomial GaussianSampler::samplePolynomial(int32_t n, int32_t q)
{
    auto coeffs = sampleVector(n);
    return Polynomial(coeffs, q);
}

int32_t GaussianSampler::sampleBoxMuller()
{
    // Sample from continuous Gaussian N(0, σ²)
    double z = normalDist(rng);

    // Round to nearest integer for discrete Gaussian
    return static_cast<int32_t>(std::round(z));
}

int32_t GaussianSampler::sampleRejection()
{
    // More accurate discrete Gaussian using rejection sampling
    // Based on algorithm from "How to Sample from Discrete Gaussians" (Micciancio, Walter)

    const double tailCut = 6.0 * sigma;  // Cut at 6σ for practical purposes
    std::uniform_real_distribution<double> uniformDist(0.0, 1.0);

    while (true) {
        // Sample candidate from uniform distribution over [-tailCut, tailCut]
        double x = uniformDist(rng) * 2.0 * tailCut - tailCut;
        int32_t candidate = static_cast<int32_t>(std::round(x));

        // Accept with probability proportional to exp(-π·x²/σ²)
        double acceptProb = density(candidate);
        double maxDensity = density(0);  // Maximum at center

        if (uniformDist(rng) < acceptProb / maxDensity) {
            return candidate;
        }
    }
}

double GaussianSampler::density(int32_t x) const
{
    // ρ(x) = exp(-π·x²/σ²)
    double arg = M_PI * x * x / (sigma * sigma);
    return std::exp(-arg);
}

void GaussianSampler::reseed(uint64_t seed)
{
    if (seed == 0) {
        std::random_device rd;
        seed = rd();
    }
    rng.seed(seed);
}

// ============================================================================
// RejectionSampler
// ============================================================================

RejectionSampler::RejectionSampler(double sigma, double M, uint64_t seed)
    : sigma(sigma), uniformDist(0.0, 1.0)
{
    if (sigma <= 0) {
        throw std::invalid_argument("sigma must be positive");
    }

    // Compute M if not provided (Lyubashevsky's bound)
    if (M <= 0) {
        // M = exp(12/σ + 1/(2σ²)) is a safe upper bound
        this->M = std::exp(12.0 / sigma + 1.0 / (2.0 * sigma * sigma));
    }
    else {
        this->M = M;
    }

    if (seed == 0) {
        std::random_device rd;
        seed = rd();
    }
    rng.seed(seed);
}

bool RejectionSampler::accept(int32_t z, int32_t v)
{
    // Accept z with probability min(D_σ(z) / M·D_{v,σ}(z), 1)
    double ratio = probabilityRatio(z, v);
    double threshold = std::min(ratio / M, 1.0);

    double u = uniformDist(rng);
    return u < threshold;
}

bool RejectionSampler::accept(const Polynomial& z, const Polynomial& v)
{
    // For polynomial acceptance, check each coefficient independently
    // This is a simplification; full implementation would compute joint probability

    if (z.degree() != v.degree()) {
        throw std::invalid_argument("z and v must have same degree");
    }

    double totalLogRatio = 0.0;
    for (int32_t i = 0; i < z.degree(); ++i) {
        int32_t zi = z[i];
        int32_t vi = v[i];

        // Compute log of probability ratio to avoid overflow
        // log(D_σ(z) / D_{v,σ}(z)) = π/σ² · (2·v·z - v²)
        double logRatio = (M_PI / (sigma * sigma)) * (2.0 * vi * zi - vi * vi);
        totalLogRatio += logRatio;
    }

    // Accept with probability exp(totalLogRatio) / M
    double threshold = std::min(std::exp(totalLogRatio) / M, 1.0);
    double u = uniformDist(rng);
    return u < threshold;
}

double RejectionSampler::probabilityRatio(int32_t z, int32_t v) const
{
    // D_σ(z) / D_{v,σ}(z) = exp(-π·z²/σ²) / exp(-π·(z-v)²/σ²)
    //                     = exp(π/σ² · (2·v·z - v²))

    double exponent = (M_PI / (sigma * sigma)) * (2.0 * v * z - v * v);
    return std::exp(exponent);
}

} // namespace veins
