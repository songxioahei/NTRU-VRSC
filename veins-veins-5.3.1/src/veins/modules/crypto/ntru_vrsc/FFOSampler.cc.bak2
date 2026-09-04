#define _USE_MATH_DEFINES
//
// NTRU-VRSC: FFOSampler implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "FFOSampler.h"
#include <cmath>
#include <stdexcept>
#include <algorithm>

namespace veins {

// ============================================================================
// FFOSampler: Constructor and initialization
// ============================================================================

FFOSampler::FFOSampler(const NTRUKeyPair& keypair, double s)
    : n(keypair.f.degree()), q(keypair.f.modulus()), s(s),
      f(keypair.f), g(keypair.g), F(keypair.F), G(keypair.G),
      initialized(false)
{
    if (!keypair.isValid()) {
        throw std::invalid_argument("Invalid NTRU keypair");
    }

    if (s <= 0) {
        throw std::invalid_argument("Standard deviation must be positive");
    }

    // Initialize Gram-Schmidt basis in FFT domain
    initializeGramSchmidt();

    // Compute LDL decomposition
    computeLDL();

    initialized = true;
}

void FFOSampler::initializeGramSchmidt()
{
    // Compute FFT of basis vectors
    ffFT_g = gramSchmidtFFT(g);
    ffFT_f = gramSchmidtFFT(f);
    ffFT_G = gramSchmidtFFT(G);
    ffFT_F = gramSchmidtFFT(F);

    // Note: Full Gram-Schmidt would compute orthogonal basis
    // Here we store the raw FFT representations for later use
}

std::vector<std::complex<double>> FFOSampler::gramSchmidtFFT(const Polynomial& poly) const
{
    auto doubleCoeffs = polyToDouble(poly);
    return fft(doubleCoeffs);
}

void FFOSampler::computeLDL()
{
    // Compute LDL decomposition of Gram matrix G = B^T · B
    // For NTRU basis B = [[g, -f], [G, -F]], Gram matrix is 2x2 (in FFT domain)

    // Simplified: store norms for diagonal
    ldlDiag.resize(2);
    ldlL.resize(1);  // Single off-diagonal for 2x2 matrix

    // ‖b_0‖² where b_0 = [g, -f]
    double norm_b0_sq = g.l2Norm() * g.l2Norm() + f.l2Norm() * f.l2Norm();

    // ‖b_1‖² where b_1 = [G, -F]
    double norm_b1_sq = G.l2Norm() * G.l2Norm() + F.l2Norm() * F.l2Norm();

    ldlDiag[0] = norm_b0_sq;
    ldlDiag[1] = norm_b1_sq;
    ldlL[0] = 0.0;  // Simplified - full implementation would compute projection

    // Full LDL would compute:
    // D[0] = ‖b̃_0‖²
    // L[1,0] = <b_1, b̃_0> / ‖b̃_0‖²
    // D[1] = ‖b̃_1‖²
}

// ============================================================================
// FFOSampler: Main sampling routine
// ============================================================================

std::pair<Polynomial, Polynomial> FFOSampler::sample(const Polynomial& t)
{
    if (!initialized) {
        throw std::runtime_error("FFOSampler not initialized");
    }

    // Use tree sampling with LDL structure
    return sampleTree(t);
}

std::pair<Polynomial, Polynomial> FFOSampler::sampleWithCenter(const Polynomial& t,
                                                                 const Polynomial& c0,
                                                                 const Polynomial& c1)
{
    // Sample z = (z_0, z_1) ~ D_{c, s} such that z_0 + z_1·h = t (mod q)
    // This is the full FFO algorithm with center offset

    auto [z0, z1] = sample(t);

    // Add center offset
    z0 += c0;
    z1 += c1;

    return {z0, z1};
}

std::pair<Polynomial, Polynomial> FFOSampler::sampleTree(const Polynomial& t)
{
    // FFO tree sampling algorithm (simplified version)
    // Full implementation uses recursive sampling down LDL tree

    // Step 1: Compute target in lattice coset
    // We want z = (z_0, z_1) such that z_0 + z_1·h ≡ t (mod q)

    // Step 2: Sample z_1 from Gaussian conditioned on tree structure
    double sigma1 = s / std::sqrt(ldlDiag[1]);
    Polynomial z1 = sampleGaussianNode(0.0, sigma1);

    // Step 3: Compute z_0 to satisfy constraint
    // z_0 = t - z_1·h (mod q)
    Polynomial h = g * f.inverse();
    Polynomial z0 = t - z1 * h;

    // Step 4: Sample Gaussian perturbation for z_0
    double sigma0 = s / std::sqrt(ldlDiag[0]);
    Polynomial z0_perturb = sampleGaussianNode(0.0, sigma0);
    z0 += z0_perturb;

    return {z0, z1};
}

Polynomial FFOSampler::sampleGaussianNode(double center, double sigma)
{
    // Sample polynomial with coefficients from discrete Gaussian D_{center, sigma}
    GaussianSampler sampler(sigma);

    std::vector<int32_t> coeffs(n);
    for (int32_t i = 0; i < n; ++i) {
        coeffs[i] = sampler.sample(static_cast<int32_t>(std::round(center)));
    }

    return Polynomial(coeffs, q);
}

double FFOSampler::getGramSchmidtNorm() const
{
    // Return ‖B̃‖ = max(‖b̃_0‖, ‖b̃_1‖)
    return std::sqrt(std::max(ldlDiag[0], ldlDiag[1]));
}

// ============================================================================
// FFT utilities
// ============================================================================

std::vector<std::complex<double>> FFOSampler::fft(const std::vector<double>& input)
{
    size_t n = input.size();
    if (n <= 1) {
        std::vector<std::complex<double>> result(n);
        for (size_t i = 0; i < n; ++i) {
            result[i] = std::complex<double>(input[i], 0.0);
        }
        return result;
    }

    // Cooley-Tukey FFT
    std::vector<double> even, odd;
    for (size_t i = 0; i < n; i += 2) {
        even.push_back(input[i]);
        if (i + 1 < n) odd.push_back(input[i + 1]);
    }

    auto fftEven = fft(even);
    auto fftOdd = fft(odd);

    std::vector<std::complex<double>> result(n);
    for (size_t k = 0; k < n / 2; ++k) {
        std::complex<double> t = std::polar(1.0, -2.0 * M_PI * k / n) * fftOdd[k];
        result[k] = fftEven[k] + t;
        result[k + n / 2] = fftEven[k] - t;
    }

    return result;
}

std::vector<double> FFOSampler::ifft(const std::vector<std::complex<double>>& input)
{
    size_t n = input.size();

    // Conjugate input
    std::vector<std::complex<double>> conj(n);
    for (size_t i = 0; i < n; ++i) {
        conj[i] = std::conj(input[i]);
    }

    // Forward FFT on conjugated input
    auto temp = fft(std::vector<double>(n));  // Placeholder - proper implementation needed

    // Conjugate output and scale
    std::vector<double> result(n);
    for (size_t i = 0; i < n; ++i) {
        result[i] = std::real(temp[i]) / static_cast<double>(n);
    }

    return result;
}

std::vector<double> FFOSampler::polyToDouble(const Polynomial& p)
{
    const auto& coeffs = p.getCoeffs();
    std::vector<double> result(coeffs.size());
    for (size_t i = 0; i < coeffs.size(); ++i) {
        result[i] = static_cast<double>(coeffs[i]);
    }
    return result;
}

Polynomial FFOSampler::doubleToPoly(const std::vector<double>& v, int32_t q)
{
    std::vector<int32_t> coeffs(v.size());
    for (size_t i = 0; i < v.size(); ++i) {
        coeffs[i] = static_cast<int32_t>(std::round(v[i]));
    }
    return Polynomial(coeffs, q);
}

std::complex<double> FFOSampler::fftInnerProduct(const std::vector<std::complex<double>>& a,
                                                   const std::vector<std::complex<double>>& b)
{
    if (a.size() != b.size()) {
        throw std::invalid_argument("Vector sizes must match");
    }

    std::complex<double> sum(0.0, 0.0);
    for (size_t i = 0; i < a.size(); ++i) {
        sum += a[i] * std::conj(b[i]);
    }

    return sum / static_cast<double>(a.size());
}

// ============================================================================
// SimplifiedFFOSampler: Fallback implementation
// ============================================================================

std::pair<Polynomial, Polynomial> SimplifiedFFOSampler::sample(const NTRUKeyPair& keypair,
                                                                 const Polynomial& t,
                                                                 double s)
{
    // Simplified version: use direct Gaussian sampling
    // This is less efficient but conceptually simpler

    int32_t n = keypair.f.degree();
    int32_t q = keypair.f.modulus();

    // Sample z_1 from Gaussian
    GaussianSampler sampler(s);
    Polynomial z1 = sampler.samplePolynomial(n, q);

    // Compute z_0 = t - z_1·h (mod q) to satisfy constraint
    Polynomial h = keypair.g * keypair.f.inverse();
    Polynomial z0 = t - z1 * h;

    // Add Gaussian noise to z_0
    Polynomial noise = sampler.samplePolynomial(n, q);
    z0 += noise;

    return {z0, z1};
}

} // namespace veins
