//
// NTRU-VRSC: NTRUKeyGen - NTRU key generation with trapdoor
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "PolynomialRing.h"
#include "NTRUParams.h"
#include "GaussianSampler.h"
#include "BigInteger.h"
#include <memory>

namespace veins {

/**
 * @brief NTRU public/private key pair
 */
struct NTRUKeyPair {
    // Public key
    Polynomial h;  // h = g·f^{-1} mod q

    // Private key (Falcon format trapdoor basis)
    Polynomial f;  // Short polynomial, invertible mod q
    Polynomial g;  // Short polynomial
    Polynomial F;  // Trapdoor component: f·G - g·F = q
    Polynomial G;  // Trapdoor component

    // Derived quantities
    double gramSchmidtNorm;  // ‖B̃‖ for FFO sampler

    NTRUKeyPair() : gramSchmidtNorm(0.0) {}

    bool isValid() const {
        return !h.isZero() && !f.isZero() && !g.isZero();
    }
};

/**
 * @brief NTRU key generation following Falcon FIPS 206 style
 *
 * Algorithm:
 * 1. Sample f, g ← D_σ^n
 * 2. Check f invertible mod q, retry if not
 * 3. Compute h = g·f^{-1} mod q
 * 4. Solve NTRU equation f·G - g·F = q for trapdoor (F, G)
 * 5. Verify norm bounds, retry if exceeded
 * 6. Output pk = h, sk = (f, g, F, G)
 */
class NTRUKeyGen {
public:
    /**
     * @brief Generate NTRU keypair
     * @param params Parameter set (n, q, σ, bounds)
     * @param maxRetries Maximum attempts for key generation (default 100)
     * @return NTRUKeyPair with public key h and private key (f, g, F, G)
     * @throws std::runtime_error if key generation fails after maxRetries
     */
    static NTRUKeyPair generate(const NTRUParams& params, int maxRetries = 100);

    /**
     * @brief Verify NTRU equation: f·G - g·F = q
     */
    static bool verifyNTRUEquation(const Polynomial& f, const Polynomial& g,
                                    const Polynomial& F, const Polynomial& G, int32_t q);

    /**
     * @brief Compute Gram-Schmidt norm of basis B = [[g, -f], [G, -F]]
     * Used to verify trapdoor quality
     */
    static double computeGramSchmidtNorm(const Polynomial& f, const Polynomial& g,
                                         const Polynomial& F, const Polynomial& G);

private:
    /**
     * @brief Sample short polynomial from discrete Gaussian D_σ^n
     */
    static Polynomial sampleShortPolynomial(int32_t n, int32_t q, double sigma);

    /**
     * @brief Check if polynomial is invertible mod q
     */
    static bool isInvertible(const Polynomial& f);
};

/**
 * @brief NTRU equation solver: given f, g, find F, G such that f·G - g·F = q
 *
 * This is the core of NTRU trapdoor generation and the most complex part.
 * Uses extended Euclidean algorithm in Z[x]/(x^n+1) with BigInteger arithmetic.
 */
class NTRUEquationSolver {
public:
    /**
     * @brief Solve f·G - g·F = q
     *
     * Algorithm outline:
     * 1. Lift f, g to Z[x]/(x^n+1) (polynomial ring over integers)
     * 2. Compute Res(f, x^n+1) and Res(g, x^n+1) using BigInteger
     * 3. Use extended GCD in Z to find u, v: u·Res(f) + v·Res(g) = q
     * 4. Lift back to polynomials: F, G via Bezout identity
     * 5. Verify norm bounds ‖(F, G)‖
     *
     * @param f First polynomial (must be invertible mod q)
     * @param g Second polynomial
     * @param q Modulus
     * @return (F, G) such that f·G - g·F = q
     * @throws std::runtime_error if no solution exists or norms too large
     */
    static std::pair<Polynomial, Polynomial> solve(const Polynomial& f, const Polynomial& g, int32_t q);

private:
    /**
     * @brief Extended Euclidean algorithm for polynomials over Z
     * Returns (gcd, s, t) such that gcd = s·a + t·b
     */
    static std::tuple<std::vector<BigInteger>, std::vector<BigInteger>, std::vector<BigInteger>>
    extendedGcdPoly(const std::vector<BigInteger>& a, const std::vector<BigInteger>& b);

    /**
     * @brief Compute resultant Res(f, x^n+1) using Sylvester matrix
     * This can be hundreds to thousands of bits for n=512/1024
     */
    static BigInteger computeResultant(const Polynomial& f);

    /**
     * @brief Polynomial division in Z[x]: returns (quotient, remainder)
     */
    static std::pair<std::vector<BigInteger>, std::vector<BigInteger>>
    dividePolyZ(const std::vector<BigInteger>& dividend, const std::vector<BigInteger>& divisor);

    /**
     * @brief Multiply polynomials in Z[x] (no modular reduction)
     */
    static std::vector<BigInteger> multiplyPolyZ(const std::vector<BigInteger>& a,
                                                  const std::vector<BigInteger>& b);

    /**
     * @brief Reduce polynomial mod (x^n+1): replace x^n → -1, x^{n+1} → -x, etc.
     */
    static std::vector<BigInteger> reduceModXnPlus1(const std::vector<BigInteger>& poly, int32_t n);

    /**
     * @brief Convert Polynomial to BigInteger coefficient vector
     */
    static std::vector<BigInteger> polynomialToBigInt(const Polynomial& p);

    /**
     * @brief Convert BigInteger coefficient vector to Polynomial (with mod q reduction)
     */
    static Polynomial bigIntToPolynomial(const std::vector<BigInteger>& coeffs, int32_t n, int32_t q);

    /**
     * @brief Check if polynomial coefficients fit in 32-bit range
     */
    static bool checkCoeffBounds(const std::vector<BigInteger>& coeffs, int32_t bound);
};

} // namespace veins
