//
// NTRU-VRSC: PolynomialRing - Operations in R_q = Z_q[x]/(x^n+1)
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include <vector>
#include <cstdint>
#include <string>
#include "BigInteger.h"
#include <tuple>

namespace veins {

/**
 * @brief Polynomial ring R_q = Z_q[x]/(x^n+1) operations
 *
 * Represents polynomials f = f_0 + f_1·x + ... + f_{n-1}·x^{n-1}
 * with coefficients in Z_q, reduced modulo x^n + 1.
 *
 * Key operations:
 * - Addition/subtraction: coefficient-wise mod q
 * - Multiplication: convolution with NTT optimization, reduction mod (x^n+1)
 * - Inversion: Extended Euclidean algorithm in polynomial ring
 */
class Polynomial {
private:
    std::vector<int32_t> coeffs;  // Coefficients f_0, ..., f_{n-1}
    int32_t q;                     // Modulus
    int32_t n;                     // Degree (must be power of 2 for NTT)

    void normalize();              // Reduce coefficients mod q to [-q/2, q/2)

public:
    // Constructors
    Polynomial() : coeffs(), q(0), n(0) {}  // Default for containers
    Polynomial(int32_t n, int32_t q);
    Polynomial(const std::vector<int32_t>& coeffs, int32_t q);

    // Equality comparison for signature verification
    bool operator==(const Polynomial& other) const {
        return coeffs == other.coeffs;
    }
    bool operator!=(const Polynomial& other) const {
        return !(*this == other);
    }

    // Accessors
    int32_t degree() const { return n; }
    int32_t modulus() const { return q; }
    const std::vector<int32_t>& getCoeffs() const { return coeffs; }
    int32_t operator[](size_t i) const { return i < coeffs.size() ? coeffs[i] : 0; }
    int32_t& operator[](size_t i);

    // Arithmetic
    Polynomial operator+(const Polynomial& other) const;
    Polynomial operator-(const Polynomial& other) const;
    Polynomial operator*(const Polynomial& other) const;
    Polynomial operator-() const;

    Polynomial& operator+=(const Polynomial& other);
    Polynomial& operator-=(const Polynomial& other);
    Polynomial& operator*=(const Polynomial& other);

    // Scalar operations
    Polynomial operator*(int32_t scalar) const;
    Polynomial& operator*=(int32_t scalar);

    // Modular inverse (if exists)
    Polynomial inverse() const;
    bool hasInverse() const;

    // Norms
    double l2Norm() const;
    int32_t lInfNorm() const;

    // Utility
    bool isZero() const;
    std::string toString() const;

    // NTT operations (public for testing)
    static std::vector<int32_t> ntt(const std::vector<int32_t>& poly, int32_t n, int32_t q, int32_t primitiveRoot);
    static std::vector<int32_t> inverseNtt(const std::vector<int32_t>& poly, int32_t n, int32_t q, int32_t primitiveRoot);
    static int32_t findPrimitiveRoot(int32_t n, int32_t q);
    static int32_t modPow(int64_t base, int64_t exp, int32_t mod);
    static int32_t modInverse(int32_t a, int32_t m);

public:
    // Polynomial multiplication methods
    Polynomial multiplyNaive(const Polynomial& other) const;  // O(n²) schoolbook
    Polynomial multiplyNTT(const Polynomial& other) const;     // O(n log n) NTT

    // Extended GCD for polynomial inversion
    static std::tuple<Polynomial, Polynomial, Polynomial> extendedGcd(const Polynomial& a, const Polynomial& b);
};

/**
 * @brief Polynomial ring utilities
 */
class PolynomialRing {
public:
    /**
     * @brief Reduce polynomial modulo x^n + 1
     *
     * For f(x) = f_0 + ... + f_{n-1}·x^{n-1} + f_n·x^n + ...
     * Compute f(x) mod (x^n + 1) by replacing x^n → -1, x^{n+1} → -x, etc.
     */
    static Polynomial reduce(const Polynomial& f);

    /**
     * @brief Compute resultant Res(f, x^n+1) using BigInteger arithmetic
     *
     * Used in NTRU trapdoor generation to solve f·G - g·F = q.
     * The resultant can be hundreds to thousands of bits for n=512/1024.
     */
    static BigInteger resultant(const Polynomial& f);

    /**
     * @brief Solve NTRU equation: given f, g, find F, G such that f·G - g·F = q
     *
     * Returns (F, G) as polynomials. Throws if no solution exists.
     * Uses extended Euclidean algorithm in Z[x]/(x^n+1) with BigInteger intermediate.
     */
    static std::pair<Polynomial, Polynomial> dividePolynomials(const Polynomial& dividend, const Polynomial& divisor);
    static std::pair<Polynomial, Polynomial> solveNTRUEquation(const Polynomial& f, const Polynomial& g, int32_t q);
};

} // namespace veins
