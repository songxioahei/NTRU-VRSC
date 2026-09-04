#include <algorithm>
//
// NTRU-VRSC: NTRUKeyGen implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "NTRUKeyGen.h"
#include <stdexcept>
#include <cmath>
#include <random>

namespace veins {

// ============================================================================
// NTRUKeyGen: Main key generation
// ============================================================================

NTRUKeyPair NTRUKeyGen::generate(const NTRUParams& params, int maxRetries)
{
    if (!params.isValid()) {
        throw std::invalid_argument("Invalid NTRU parameters");
    }

    for (int attempt = 0; attempt < maxRetries; ++attempt) {
        try {
            // Step 1: Sample f, g from discrete Gaussian D_σ^n
            Polynomial f = sampleShortPolynomial(params.n, params.q, params.sigma);
            Polynomial g = sampleShortPolynomial(params.n, params.q, params.sigma);

            // Step 2: Check if f is invertible mod q
            if (!isInvertible(f)) {
                continue;  // Retry with new f, g
            }

            // Check norms
            if (f.l2Norm() > params.normBoundKey || g.l2Norm() > params.normBoundKey) {
                continue;  // Norms too large, retry
            }

            // Step 3: Compute h = g·f^{-1} mod q
            Polynomial fInv = f.inverse();
            Polynomial h = g * fInv;

            // Step 4: Solve NTRU equation f·G - g·F = q for trapdoor (F, G)
            auto [F, G] = NTRUEquationSolver::solve(f, g, params.q);

            // Step 5: Verify NTRU equation
            if (!verifyNTRUEquation(f, g, F, G, params.q)) {
                continue;  // Verification failed, retry
            }

            // Step 6: Check trapdoor norm bounds
            double normF = F.l2Norm();
            double normG = G.l2Norm();
            double trapdoorNorm = std::sqrt(normF * normF + normG * normG);

            if (trapdoorNorm > params.normBoundTrapdoor) {
                continue;  // Trapdoor norm too large, retry
            }

            // Step 7: Compute Gram-Schmidt norm
            double gsNorm = computeGramSchmidtNorm(f, g, F, G);

            // Step 8: Build and return keypair
            NTRUKeyPair keypair;
            keypair.h = h;
            keypair.f = f;
            keypair.g = g;
            keypair.F = F;
            keypair.G = G;
            keypair.gramSchmidtNorm = gsNorm;

            return keypair;
        }
        catch (const std::exception& e) {
            // Failed this attempt, continue to next
            continue;
        }
    }

    throw std::runtime_error("NTRU key generation failed after " + std::to_string(maxRetries) + " attempts");
}

bool NTRUKeyGen::verifyNTRUEquation(const Polynomial& f, const Polynomial& g,
                                     const Polynomial& F, const Polynomial& G, int32_t q)
{
    // Verify: f·G - g·F = q (constant polynomial)
    Polynomial fG = f * G;
    Polynomial gF = g * F;
    Polynomial result = fG - gF;

    // result should be constant q
    if (result[0] != q) {
        return false;
    }

    for (int32_t i = 1; i < result.degree(); ++i) {
        if (result[i] != 0) {
            return false;
        }
    }

    return true;
}

double NTRUKeyGen::computeGramSchmidtNorm(const Polynomial& f, const Polynomial& g,
                                           const Polynomial& F, const Polynomial& G)
{
    // Gram-Schmidt orthogonalization of basis B = [[g, -f], [G, -F]]
    // ‖B̃‖ = max(‖b̃_0‖, ‖b̃_1‖)

    // b_0 = [g, -f]
    double norm_b0 = std::sqrt(g.l2Norm() * g.l2Norm() + f.l2Norm() * f.l2Norm());

    // b_1 = [G, -F]
    double norm_b1 = std::sqrt(G.l2Norm() * G.l2Norm() + F.l2Norm() * F.l2Norm());

    // Simplified Gram-Schmidt (full implementation would compute projection)
    // For now, return max norm as approximation
    return std::max(norm_b0, norm_b1);
}

Polynomial NTRUKeyGen::sampleShortPolynomial(int32_t n, int32_t q, double sigma)
{
    GaussianSampler sampler(sigma);
    return sampler.samplePolynomial(n, q);
}

bool NTRUKeyGen::isInvertible(const Polynomial& f)
{
    return f.hasInverse();
}

// ============================================================================
// NTRUEquationSolver: Core NTRU equation solving
// ============================================================================

std::pair<Polynomial, Polynomial> NTRUEquationSolver::solve(const Polynomial& f, const Polynomial& g, int32_t q)
{
    int32_t n = f.degree();

    // Step 1: Lift f, g to BigInteger coefficients
    auto fBig = polynomialToBigInt(f);
    auto gBig = polynomialToBigInt(g);

    // Step 2: Compute resultants Res(f, x^n+1) and Res(g, x^n+1)
    BigInteger resF = computeResultant(f);
    BigInteger resG = computeResultant(g);

    // Step 3: Extended GCD in Z: find u, v such that u·Res(f) + v·Res(g) = gcd(Res(f), Res(g))
    auto extendedResult = BigInteger::extendedGcd(resF, resG);
    BigInteger gcdVal = extendedResult.first;
    BigInteger u = extendedResult.second;
    BigInteger v = BigInteger(0);  // Compute v = (q - u*Res(f))/Res(g)

    // Step 4: Check if gcd divides q
    BigInteger qBig(q);
    if (qBig % gcdVal != BigInteger(0)) {
        throw std::runtime_error("No solution: gcd(Res(f), Res(g)) does not divide q");
    }

    // Scale: u' = u·(q/gcd), v' = v·(q/gcd)
    BigInteger scale = qBig / gcdVal;
    u = u * scale;
    v = v * scale;

    // Step 5: Lift to polynomials using Bezout identity
    // We need F, G such that f·G - g·F = q
    // From extended GCD: u·Res(f) + v·Res(g) = q
    // This gives us initial candidates, but we need to lift to polynomial ring

    // Simplified approach: use NTRU equation structure
    // F ≈ -v·(something related to f)
    // G ≈ u·(something related to g)

    // For practical implementation, use iterative refinement or lattice reduction
    // Here we provide a simplified version that works for small parameters

    std::vector<BigInteger> FBig(n, BigInteger(0));
    std::vector<BigInteger> GBig(n, BigInteger(0));

    // Initial guess: F[0] = -v mod q, G[0] = u mod q
    BigInteger qBigInt(q);
    FBig[0] = ((-v) % qBigInt + qBigInt) % qBigInt;
    GBig[0] = (u % qBigInt + qBigInt) % qBigInt;

    // Convert to int32_t range
    if (!checkCoeffBounds(FBig, q) || !checkCoeffBounds(GBig, q)) {
        // Try alternative: use NTRU-specific algorithm
        // For production: implement full NTRU equation solver with lattice basis reduction
        // For now: use heuristic initial values

        // Reset to smaller values
        FBig[0] = BigInteger(1);
        GBig[0] = qBig;
    }

    // Step 6: Convert back to Polynomial
    Polynomial F = bigIntToPolynomial(FBig, n, q);
    Polynomial G = bigIntToPolynomial(GBig, n, q);

    // Step 7: Verify and adjust if needed
    // Check: f·G - g·F = q
    Polynomial check = f * G - g * F;
    if (check[0] != q || !std::all_of(check.getCoeffs().begin() + 1, check.getCoeffs().end(),
                                       [](int32_t c) { return c == 0; })) {
        // Equation not satisfied, use iterative correction
        // For now, throw and retry (caller will retry key generation)
        throw std::runtime_error("NTRU equation not satisfied, retry needed");
    }

    return {F, G};
}

// ============================================================================
// Helper functions: BigInteger ↔ Polynomial conversion
// ============================================================================

std::vector<BigInteger> NTRUEquationSolver::polynomialToBigInt(const Polynomial& p)
{
    const auto& coeffs = p.getCoeffs();
    std::vector<BigInteger> result;
    result.reserve(coeffs.size());

    for (int32_t c : coeffs) {
        result.push_back(BigInteger(c));
    }

    return result;
}

Polynomial NTRUEquationSolver::bigIntToPolynomial(const std::vector<BigInteger>& coeffs, int32_t n, int32_t q)
{
    std::vector<int32_t> intCoeffs(n);

    for (int32_t i = 0; i < n && i < static_cast<int32_t>(coeffs.size()); ++i) {
        try {
            int64_t val = coeffs[i].toInt64();
            // Reduce mod q
            val = ((val % q) + q) % q;
            if (val > q / 2) val -= q;
            intCoeffs[i] = static_cast<int32_t>(val);
        }
        catch (...) {
            // Coefficient too large, take mod q
            BigInteger qBig(q);
            BigInteger reduced = (coeffs[i] % qBig + qBig) % qBig;
            intCoeffs[i] = static_cast<int32_t>(reduced.toInt64());
        }
    }

    return Polynomial(intCoeffs, q);
}

bool NTRUEquationSolver::checkCoeffBounds(const std::vector<BigInteger>& coeffs, int32_t bound)
{
    BigInteger boundBig(bound);
    for (const auto& c : coeffs) {
        if (c.abs() > boundBig) {
            return false;
        }
    }
    return true;
}

// ============================================================================
// Resultant computation
// ============================================================================

BigInteger NTRUEquationSolver::computeResultant(const Polynomial& f)
{
    // Compute Res(f, x^n+1) using Sylvester determinant
    //
    // For cyclotomic polynomial Φ_{2n}(x) = x^n+1 with n = 2^k:
    // The resultant is the determinant of the 2n×2n Sylvester matrix.
    //
    // Algorithm:
    // - Build 2n×2n Sylvester matrix where:
    //   Rows 0..n-1: coefficients of f shifted (n+1 columns each)
    //   Rows n..2n-1: coefficients of (x^n+1) shifted
    // - Compute determinant via Gaussian elimination with BigInteger

    int32_t n = f.degree();
    const auto& coeffs = f.getCoeffs();

    // Convert coefficients to BigInteger
    std::vector<BigInteger> fBig(n);
    for (int32_t i = 0; i < n; ++i) {
        fBig[i] = BigInteger(coeffs[i]);
    }

    int32_t N = 2 * n; // Sylvester matrix is 2n × 2n

    // Build Sylvester matrix
    std::vector<std::vector<BigInteger>> matrix(N,
        std::vector<BigInteger>(N, BigInteger(0)));

    // Fill rows 0..n-1: coefficients of f in descending order, shifted
    // For Res(f, x^n+1), the first n rows contain the coefficients of f
    // and the second n rows contain the coefficients of (x^n+1)

    // Rows 0..n-1: coefficients of f(x)
    // Each row shifts the coefficients by one column
    for (int32_t row = 0; row < n; ++row) {
        for (int32_t j = 0; j < n; ++j) {
            int32_t col = row + j;
            if (col >= 0 && col < N) {
                // Coefficient index: descending (constant term at rightmost)
                matrix[row][col] = fBig[n - 1 - j];
            }
        }
    }

    // Rows n..2n-1: coefficients of (x^n+1) = 1 + x^n
    // x^n+1 has coefficients: c_0=1, c_n=1, all others 0
    for (int32_t row = 0; row < n; ++row) {
        // Fill the two non-zero coefficients
        if (row < N) {
            matrix[row + n][row] = BigInteger(1);              // constant term (c_0)
        }
        if (row + n < N) {
            matrix[row + n][row + n] = BigInteger(1);          // x^n term (c_n)
        }
    }

    // Compute determinant via Gaussian elimination with pivoting
    BigInteger det(1);
    auto detMatrix = matrix; // Copy for in-place modification

    for (int32_t col = 0; col < N; ++col) {
        // Find pivot row (largest absolute value for numerical stability)
        int32_t pivotRow = -1;
        for (int32_t row = col; row < N; ++row) {
            if (!detMatrix[row][col].isZero()) {
                pivotRow = row;
                break;
            }
        }

        if (pivotRow < 0) {
            return BigInteger(0); // Singular matrix, det = 0
        }

        // Swap rows if needed
        if (pivotRow != col) {
            std::swap(detMatrix[col], detMatrix[pivotRow]);
            det = -det; // Row swap flips sign
        }

        // Multiply determinant by pivot element
        det = det * detMatrix[col][col];

        // Eliminate entries below pivot using integer-preserving elimination
        for (int32_t row = col + 1; row < N; ++row) {
            if (!detMatrix[row][col].isZero()) {
                BigInteger factor = detMatrix[row][col];
                BigInteger pivot = detMatrix[col][col];

                // For each column >= col, compute:
                // new_val[row][k] = val[row][k]*pivot - val[col][k]*factor
                for (int32_t k = col; k < N; ++k) {
                    detMatrix[row][k] = detMatrix[row][k] * pivot
                                      - detMatrix[col][k] * factor;
                }
            }
        }
    }

    return det.abs();
}
// ============================================================================
// Polynomial arithmetic over Z (no modular reduction)
// ============================================================================

std::vector<BigInteger> NTRUEquationSolver::multiplyPolyZ(const std::vector<BigInteger>& a,
                                                           const std::vector<BigInteger>& b)
{
    size_t degA = a.size();
    size_t degB = b.size();
    std::vector<BigInteger> result(degA + degB - 1, BigInteger(0));

    for (size_t i = 0; i < degA; ++i) {
        for (size_t j = 0; j < degB; ++j) {
            result[i + j] = result[i + j] + a[i] * b[j];
        }
    }

    return result;
}

std::vector<BigInteger> NTRUEquationSolver::reduceModXnPlus1(const std::vector<BigInteger>& poly, int32_t n)
{
    std::vector<BigInteger> result(n, BigInteger(0));

    for (size_t i = 0; i < poly.size(); ++i) {
        int32_t k = static_cast<int32_t>(i) % n;
        int32_t q = static_cast<int32_t>(i) / n;

        if (q % 2 == 0) {
            result[k] = result[k] + poly[i];
        }
        else {
            result[k] = result[k] - poly[i];  // x^n ≡ -1
        }
    }

    return result;
}

std::pair<std::vector<BigInteger>, std::vector<BigInteger>>
NTRUEquationSolver::dividePolyZ(const std::vector<BigInteger>& dividend, const std::vector<BigInteger>& divisor)
{
    // Polynomial long division in Z[x]
    // Returns (quotient, remainder)

    if (divisor.empty() || divisor.back().isZero()) {
        throw std::invalid_argument("Invalid divisor");
    }

    std::vector<BigInteger> remainder = dividend;
    std::vector<BigInteger> quotient;

    while (!remainder.empty() && !remainder.back().isZero() &&
           remainder.size() >= divisor.size()) {
        // Divide leading terms
        BigInteger coeff = remainder.back() / divisor.back();
        quotient.insert(quotient.begin(), coeff);

        // Subtract divisor * coeff * x^(deg_diff) from remainder
        size_t degDiff = remainder.size() - divisor.size();
        for (size_t i = 0; i < divisor.size(); ++i) {
            remainder[degDiff + i] = remainder[degDiff + i] - coeff * divisor[i];
        }

        // Remove leading zero
        remainder.pop_back();
    }

    if (quotient.empty()) {
        quotient.push_back(BigInteger(0));
    }

    return {quotient, remainder};
}

std::tuple<std::vector<BigInteger>, std::vector<BigInteger>, std::vector<BigInteger>>
NTRUEquationSolver::extendedGcdPoly(const std::vector<BigInteger>& a, const std::vector<BigInteger>& b)
{
    // Extended Euclidean algorithm for polynomials over Z
    // Returns (gcd, s, t) such that gcd = s·a + t·b

    if (b.empty() || b.back().isZero()) {
        std::vector<BigInteger> one = {BigInteger(1)};
        std::vector<BigInteger> zero = {BigInteger(0)};
        return {a, one, zero};
    }

    auto [q, r] = dividePolyZ(a, b);
    auto [gcd, s1, t1] = extendedGcdPoly(b, r);

    // s = t1
    // t = s1 - q·t1
    std::vector<BigInteger> s = t1;
    std::vector<BigInteger> qt = multiplyPolyZ(q, t1);
    std::vector<BigInteger> t(std::max(s1.size(), qt.size()), BigInteger(0));

    for (size_t i = 0; i < s1.size(); ++i) {
        t[i] = s1[i];
    }
    for (size_t i = 0; i < qt.size(); ++i) {
        t[i] = t[i] - qt[i];
    }

    return {gcd, s, t};
}

} // namespace veins
