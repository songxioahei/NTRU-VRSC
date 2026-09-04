//
// NTRU-VRSC: FFOSampler - Falcon-style FFO Gaussian preimage sampler
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "PolynomialRing.h"
#include "NTRUKeyGen.h"
#include "GaussianSampler.h"
#include <complex>

namespace veins {

/**
 * @brief FFO (Fast Fourier Orthogonalization) Gaussian sampler
 *
 * Implements Falcon-style trapdoor sampling for NTRU lattices.
 * Given NTRU trapdoor basis B = [[g, -f], [G, -F]] and target t ∈ R_q,
 * samples (z_0, z_1) from discrete Gaussian D_{Λ+c, s} such that:
 * z_0 + z_1·h ≡ t (mod q)
 *
 * Based on:
 * - Ducas et al. (ASIACRYPT 2014): NTRU IBE trapdoor sampling
 * - Prest et al. (FIPS 206 / Falcon): FFO implementation
 *
 * Algorithm uses:
 * 1. Gram-Schmidt orthogonalization in FFT domain
 * 2. LDL tree structure for efficient sampling
 * 3. Floating-point arithmetic with careful numerical stability
 */
class FFOSampler {
private:
    int32_t n;           // Polynomial degree
    int32_t q;           // Modulus
    double s;            // Target Gaussian standard deviation

    // NTRU trapdoor basis B = [[g, -f], [G, -F]]
    Polynomial f, g, F, G;

    // Gram-Schmidt orthogonalized basis (FFT representation)
    std::vector<std::complex<double>> ffFT_g;   // FFT(g̃)
    std::vector<std::complex<double>> ffFT_f;   // FFT(f̃)
    std::vector<std::complex<double>> ffFT_G;   // FFT(G̃)
    std::vector<std::complex<double>> ffFT_F;   // FFT(F̃)

    // LDL decomposition of Gram matrix (for efficient sampling)
    std::vector<double> ldlDiag;    // Diagonal of L·D·L^T
    std::vector<double> ldlL;       // Lower triangular L

    bool initialized;

public:
    /**
     * @brief Constructor
     * @param keypair NTRU keypair with trapdoor (f, g, F, G)
     * @param s Target standard deviation for sampling
     */
    FFOSampler(const NTRUKeyPair& keypair, double s);

    /**
     * @brief Sample preimage (z_0, z_1) such that z_0 + z_1·h ≡ t (mod q)
     * @param t Target value in R_q
     * @return (z_0, z_1) sampled from D_{Λ+c, s}
     */
    std::pair<Polynomial, Polynomial> sample(const Polynomial& t);

    /**
     * @brief Sample with center offset c
     * Returns z such that z ≈ c (mod lattice) and z ~ D_{c, s}
     */
    std::pair<Polynomial, Polynomial> sampleWithCenter(const Polynomial& t, const Polynomial& c0, const Polynomial& c1);

    /**
     * @brief Get Gram-Schmidt norm ‖B̃‖
     */
    double getGramSchmidtNorm() const;

private:
    /**
     * @brief Initialize Gram-Schmidt basis in FFT domain
     * Computes B̃ = Gram-Schmidt(B) using FFT for efficiency
     */
    void initializeGramSchmidt();

    /**
     * @brief Compute LDL decomposition of Gram matrix G = B^T · B
     * Returns L (lower triangular) and D (diagonal) such that G = L·D·L^T
     */
    void computeLDL();

    /**
     * @brief FFT-based Gram-Schmidt orthogonalization
     * For NTRU, uses fast convolution in FFT domain
     */
    std::vector<std::complex<double>> gramSchmidtFFT(const Polynomial& poly) const;

    /**
     * @brief Sample from tree of Gaussian distributions
     * Uses LDL structure for efficient sampling
     */
    std::pair<Polynomial, Polynomial> sampleTree(const Polynomial& t);

    /**
     * @brief Discrete Gaussian sampling conditioned on LDL tree node
     */
    Polynomial sampleGaussianNode(double center, double sigma);

    /**
     * @brief Fast Fourier Transform (forward)
     */
    static std::vector<std::complex<double>> fft(const std::vector<double>& input);

    /**
     * @brief Inverse Fast Fourier Transform
     */
    static std::vector<double> ifft(const std::vector<std::complex<double>>& input);

    /**
     * @brief Convert polynomial to double vector
     */
    static std::vector<double> polyToDouble(const Polynomial& p);

    /**
     * @brief Convert double vector to polynomial (with rounding)
     */
    static Polynomial doubleToPoly(const std::vector<double>& v, int32_t q);

    /**
     * @brief Compute inner product in FFT domain
     */
    static std::complex<double> fftInnerProduct(const std::vector<std::complex<double>>& a,
                                                  const std::vector<std::complex<double>>& b);
};

/**
 * @brief Simplified FFO sampler for testing/fallback
 *
 * Uses simple Gaussian sampling without full FFO tree structure.
 * Less efficient but easier to verify correctness.
 */
class SimplifiedFFOSampler {
public:
    /**
     * @brief Sample using direct Gaussian + rejection sampling
     */
    static std::pair<Polynomial, Polynomial> sample(const NTRUKeyPair& keypair,
                                                     const Polynomial& t,
                                                     double s);
};

} // namespace veins
