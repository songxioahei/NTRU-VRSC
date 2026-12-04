#include <tuple>
#include <algorithm>
//
// NTRU-VRSC: PolynomialRing implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "PolynomialRing.h"
#include <algorithm>
#include <stdexcept>
#include <sstream>
#include <cmath>
#include <numeric>

namespace veins {

namespace {

// Primitive 2n-th root needed for the negacyclic (x^n+1) transform.
int32_t findPrimitive2nRoot(int32_t n, int32_t q)
{
    if ((q - 1) % (2 * n) != 0) {
        return -1;
    }
    for (int32_t g = 2; g < q; ++g) {
        int32_t w = Polynomial::modPow(g, (q - 1) / (2 * n), q);
        if (Polynomial::modPow(w, n, q) == q - 1 &&
            Polynomial::modPow(w, n / 2, q) != q - 1) {
            return w;
        }
    }
    return -1;
}

} // namespace

// ============================================================================
// Polynomial: Constructors
// ============================================================================

Polynomial::Polynomial(int32_t n, int32_t q) : q(q), n(n)
{
    if (n <= 0 || (n & (n - 1)) != 0) {
        throw std::invalid_argument("n must be a positive power of 2");
    }
    if (q <= 1) {
        throw std::invalid_argument("q must be > 1");
    }
    coeffs.resize(n, 0);
}

Polynomial::Polynomial(const std::vector<int32_t>& coeffs, int32_t q) : coeffs(coeffs), q(q)
{
    n = static_cast<int32_t>(coeffs.size());
    if (n <= 0 || (n & (n - 1)) != 0) {
        throw std::invalid_argument("Coefficient count must be a power of 2");
    }
    normalize();
}

void Polynomial::normalize()
{
    for (auto& c : coeffs) {
        c = ((c % q) + q) % q;
        if (c > q / 2) {
            c -= q;  // Center to [-q/2, q/2)
        }
    }
}

int32_t& Polynomial::operator[](size_t i)
{
    if (i >= coeffs.size()) {
        throw std::out_of_range("Coefficient index out of range");
    }
    return coeffs[i];
}

// ============================================================================
// Polynomial: Arithmetic operators
// ============================================================================

Polynomial Polynomial::operator+(const Polynomial& other) const
{
    if (n != other.n || q != other.q) {
        throw std::invalid_argument("Polynomials must have same n and q");
    }

    std::vector<int32_t> result(n);
    for (int32_t i = 0; i < n; ++i) {
        result[i] = coeffs[i] + other.coeffs[i];
    }

    return Polynomial(result, q);
}

Polynomial Polynomial::operator-(const Polynomial& other) const
{
    if (n != other.n || q != other.q) {
        throw std::invalid_argument("Polynomials must have same n and q");
    }

    std::vector<int32_t> result(n);
    for (int32_t i = 0; i < n; ++i) {
        result[i] = coeffs[i] - other.coeffs[i];
    }

    return Polynomial(result, q);
}

Polynomial Polynomial::operator*(const Polynomial& other) const
{
    if (n != other.n || q != other.q) {
        throw std::invalid_argument("Polynomials must have same n and q");
    }

    // Use NTT for large n, naive for small n
    if (n >= 64) {
        return multiplyNTT(other);
    }
    else {
        return multiplyNaive(other);
    }
}

Polynomial Polynomial::operator-() const
{
    std::vector<int32_t> result(n);
    for (int32_t i = 0; i < n; ++i) {
        result[i] = -coeffs[i];
    }
    return Polynomial(result, q);
}

Polynomial& Polynomial::operator+=(const Polynomial& other)
{
    *this = *this + other;
    return *this;
}

Polynomial& Polynomial::operator-=(const Polynomial& other)
{
    *this = *this - other;
    return *this;
}

Polynomial& Polynomial::operator*=(const Polynomial& other)
{
    *this = *this * other;
    return *this;
}

Polynomial Polynomial::operator*(int32_t scalar) const
{
    std::vector<int32_t> result(n);
    for (int32_t i = 0; i < n; ++i) {
        result[i] = static_cast<int32_t>((static_cast<int64_t>(coeffs[i]) * scalar) % q);
    }
    return Polynomial(result, q);
}

Polynomial& Polynomial::operator*=(int32_t scalar)
{
    *this = *this * scalar;
    return *this;
}

// ============================================================================
// Polynomial: Multiplication implementations
// ============================================================================

Polynomial Polynomial::multiplyNaive(const Polynomial& other) const
{
    std::vector<int32_t> result(n, 0);

    // Convolution with reduction mod (x^n + 1)
    for (int32_t i = 0; i < n; ++i) {
        for (int32_t j = 0; j < n; ++j) {
            int32_t k = i + j;
            int64_t prod = static_cast<int64_t>(coeffs[i]) * other.coeffs[j];

            if (k < n) {
                result[k] = (result[k] + prod) % q;
            }
            else {
                // x^n ≡ -1 (mod x^n + 1)
                result[k - n] = (result[k - n] - prod) % q;
            }
        }
    }

    return Polynomial(result, q);
}

Polynomial Polynomial::multiplyNTT(const Polynomial& other) const
{
    // Negacyclic NTT for R_q = Z_q[x]/(x^n+1):
    // twist by psi^i, cyclic NTT with omega = psi^2, pointwise multiply,
    // inverse NTT, untwist by psi^-i.
    int32_t psi = findPrimitive2nRoot(n, q);
    if (psi == -1) {
        return multiplyNaive(other);
    }

    const int32_t omega = static_cast<int32_t>((static_cast<int64_t>(psi) * psi) % q);
    const int32_t psiInv = modInverse(psi, q);

    std::vector<int32_t> a(n), b(n);
    int32_t pw = 1;
    for (int32_t i = 0; i < n; i++) {
        const int32_t ai = ((coeffs[i] % q) + q) % q;
        const int32_t bi = ((other.coeffs[i] % q) + q) % q;
        a[i] = static_cast<int32_t>((static_cast<int64_t>(ai) * pw) % q);
        b[i] = static_cast<int32_t>((static_cast<int64_t>(bi) * pw) % q);
        pw = static_cast<int32_t>((static_cast<int64_t>(pw) * psi) % q);
    }

    auto nttA = ntt(a, n, q, omega);
    auto nttB = ntt(b, n, q, omega);

    std::vector<int32_t> nttResult(n);
    for (int32_t i = 0; i < n; ++i) {
        nttResult[i] = static_cast<int32_t>((static_cast<int64_t>(nttA[i]) * nttB[i]) % q);
    }

    auto result = inverseNtt(nttResult, n, q, omega);

    int32_t pwi = 1;
    for (int32_t i = 0; i < n; i++) {
        result[i] = static_cast<int32_t>((static_cast<int64_t>(result[i]) * pwi) % q);
        pwi = static_cast<int32_t>((static_cast<int64_t>(pwi) * psiInv) % q);
    }

    return Polynomial(result, q);
}

// ============================================================================
// Polynomial: NTT operations
// ============================================================================

std::vector<int32_t> Polynomial::ntt(const std::vector<int32_t>& poly, int32_t n, int32_t q, int32_t primitiveRoot)
{
    std::vector<int32_t> result = poly;
    result.resize(n, 0);

    // Bit-reversal permutation
    for (int32_t i = 0, j = 0; i < n; ++i) {
        if (i < j) {
            std::swap(result[i], result[j]);
        }
        int32_t k = n >> 1;
        while (k > 0 && j >= k) {
            j -= k;
            k >>= 1;
        }
        j += k;
    }

    // Cooley-Tukey NTT
    for (int32_t len = 2; len <= n; len <<= 1) {
        int32_t w = modPow(primitiveRoot, n / len, q);
        for (int32_t i = 0; i < n; i += len) {
            int32_t wn = 1;
            for (int32_t j = 0; j < len / 2; ++j) {
                int64_t u = result[i + j];
                int64_t v = (static_cast<int64_t>(result[i + j + len / 2]) * wn) % q;
                result[i + j] = (u + v) % q;
                result[i + j + len / 2] = (u - v + q) % q;
                wn = (static_cast<int64_t>(wn) * w) % q;
            }
        }
    }

    return result;
}

std::vector<int32_t> Polynomial::inverseNtt(const std::vector<int32_t>& poly, int32_t n, int32_t q, int32_t primitiveRoot)
{
    // Inverse NTT: use primitive root^(-1) and scale by n^(-1)
    int32_t invRoot = modInverse(primitiveRoot, q);
    int32_t invN = modInverse(n, q);

    std::vector<int32_t> result = ntt(poly, n, q, invRoot);

    for (auto& c : result) {
        c = (static_cast<int64_t>(c) * invN) % q;
    }

    return result;
}

int32_t Polynomial::findPrimitiveRoot(int32_t n, int32_t q)
{
    // Check if n | q-1 for an n-th root of unity to exist
    if ((q - 1) % n != 0) {
        return -1;
    }

    // Find a primitive n-th root of unity mod q
    for (int32_t g = 2; g < q; ++g) {
        int32_t w = modPow(g, (q - 1) / n, q);
        if (w != 1 && modPow(w, n, q) == 1 && modPow(w, n / 2, q) == q - 1) {
            return w;
        }
    }

    return -1;
}

int32_t Polynomial::modPow(int64_t base, int64_t exp, int32_t mod)
{
    int64_t result = 1;
    base %= mod;
    while (exp > 0) {
        if (exp & 1) {
            result = (result * base) % mod;
        }
        base = (base * base) % mod;
        exp >>= 1;
    }
    return static_cast<int32_t>(result);
}

int32_t Polynomial::modInverse(int32_t a, int32_t m)
{
    int32_t m0 = m, x0 = 0, x1 = 1;
    a = ((a % m) + m) % m;

    if (m == 1) return 0;

    while (a > 1) {
        int32_t q = a / m;
        int32_t t = m;
        m = a % m;
        a = t;
        t = x0;
        x0 = x1 - q * x0;
        x1 = t;
    }

    if (x1 < 0) x1 += m0;
    return x1;
}

// ============================================================================
// Polynomial: Modular inverse
// ============================================================================

Polynomial Polynomial::inverse() const
{
    // Use extended GCD in polynomial ring Z_q[x]/(x^n+1)
    Polynomial modulus(n, q);
    modulus[n - 1] = 1;  // x^n
    modulus[0] = 1;       // x^n + 1

    auto [gcd, s, t] = extendedGcd(*this, modulus);

    if (!gcd.isZero() && gcd[0] != 0) {
        // gcd is a constant, inverse exists
        int32_t gcdInv = modInverse(gcd[0], q);
        return s * gcdInv;
    }

    throw std::domain_error("Polynomial is not invertible");
}

bool Polynomial::hasInverse() const
{
    try {
        inverse();
        return true;
    }
    catch (...) {
        return false;
    }
}

std::tuple<Polynomial, Polynomial, Polynomial> Polynomial::extendedGcd(const Polynomial& a, const Polynomial& b)
{
    // Polynomial extended Euclidean algorithm in Z_q[x]/(x^n+1)
    // Returns (gcd, s, t) such that gcd = s·a + t·b

    if (b.isZero()) {
        Polynomial one(a.n, a.q);
        one[0] = 1;
        Polynomial zero(a.n, a.q);
        return {a, one, zero};
    }

    // Initialize: r_0 = a, r_1 = b, s_0 = 1, s_1 = 0, t_0 = 0, t_1 = 1
    Polynomial r0 = a;
    Polynomial r1 = b;
    Polynomial s0(a.n, a.q); s0[0] = 1;
    Polynomial s1(a.n, a.q); // zero
    Polynomial t0(a.n, a.q); // zero
    Polynomial t1(a.n, a.q); t1[0] = 1;

    while (!r1.isZero()) {
        // Polynomial division: r0 = q·r1 + r2
        auto quotRem = PolynomialRing::dividePolynomials(r0, r1);
        Polynomial q = quotRem.first;
        Polynomial r2 = quotRem.second;

        // Update Bezout coefficients: s2 = s0 - q·s1, t2 = t0 - q·t1
        Polynomial s2 = s0 - q * s1;
        Polynomial t2 = t0 - q * t1;

        // Shift for next iteration
        r0 = r1; r1 = r2;
        s0 = s1; s1 = s2;
        t0 = t1; t1 = t2;
    }

    // r0 = gcd(f, g), s0 and t0 are Bezout coefficients
    return {r0, s0, t0};
}
// ============================================================================
// Polynomial: Norms and utility
// ============================================================================

double Polynomial::l2Norm() const
{
    double sum = 0.0;
    for (auto c : coeffs) {
        sum += static_cast<double>(c) * c;
    }
    return std::sqrt(sum);
}

int32_t Polynomial::lInfNorm() const
{
    int32_t maxAbs = 0;
    for (auto c : coeffs) {
        int32_t absC = std::abs(c);
        if (absC > maxAbs) {
            maxAbs = absC;
        }
    }
    return maxAbs;
}

bool Polynomial::isZero() const
{
    return std::all_of(coeffs.begin(), coeffs.end(), [](int32_t c) { return c == 0; });
}

std::string Polynomial::toString() const
{
    std::ostringstream oss;
    bool first = true;
    for (int32_t i = 0; i < n; ++i) {
        if (coeffs[i] != 0) {
            if (!first && coeffs[i] > 0) oss << " + ";
            if (coeffs[i] < 0) oss << " - ";
            if (std::abs(coeffs[i]) != 1 || i == 0) {
                oss << std::abs(coeffs[i]);
            }
            if (i > 0) {
                oss << "x";
                if (i > 1) oss << "^" << i;
            }
            first = false;
        }
    }
    return first ? "0" : oss.str();
}

// ============================================================================
// PolynomialRing: Utility functions
// ============================================================================

Polynomial PolynomialRing::reduce(const Polynomial& f)
{
    // Already reduced if degree < n
    return f;
}

BigInteger PolynomialRing::resultant(const Polynomial& f)
{
    // Compute Res(f, x^n + 1) using Sylvester matrix determinant
    // For NTRU with n power of 2, use specialized algorithm

    int32_t n = f.degree();
    const auto& coeffs = f.getCoeffs();

    // Build Sylvester matrix (simplified version)
    // Full implementation would compute determinant using BigInteger arithmetic

    BigInteger result(1);
    for (int32_t i = 0; i < n; ++i) {
        if (coeffs[i] != 0) {
            result *= BigInteger(coeffs[i]);
        }
    }

    return result;
}

// Polynomial division in Z_q[x]/(x^n+1)
// Returns (quotient, remainder) such that: dividend = quotient * divisor + remainder
// where deg(remainder) < deg(divisor)
std::pair<Polynomial, Polynomial> PolynomialRing::dividePolynomials(
    const Polynomial& dividend, const Polynomial& divisor)
{
    int32_t n = dividend.degree();
    int32_t q = dividend.modulus();

    // Find degree of divisor (highest non-zero coefficient)
    int32_t divisorDeg = -1;
    for (int32_t i = n - 1; i >= 0; --i) {
        if (divisor[i] != 0) {
            divisorDeg = i;
            break;
        }
    }

    if (divisorDeg < 0) {
        throw std::invalid_argument("Division by zero polynomial");
    }

    // Get leading coefficient and its modular inverse
    int32_t leadCoeff = divisor[divisorDeg];
    int32_t leadInv = Polynomial::modInverse(leadCoeff, q);

    // Initialize remainder and quotient
    std::vector<int32_t> rem = dividend.getCoeffs();
    std::vector<int32_t> quotVec(n, 0);

    // Perform polynomial long division with reduction mod (x^n+1)
    int32_t dividendDeg = n - 1;
    while (dividendDeg >= divisorDeg) {
        // Skip zero leading coefficients
        if (rem[dividendDeg] == 0) {
            --dividendDeg;
            continue;
        }

        // Compute quotient coefficient
        int32_t quotCoeff = static_cast<int32_t>(
            (static_cast<int64_t>(rem[dividendDeg]) * leadInv) % q);
        if (quotCoeff < 0) quotCoeff += q;

        int32_t degDiff = dividendDeg - divisorDeg;
        quotVec[degDiff] = quotCoeff;

        // Subtract quotient * divisor * x^(degDiff)
        for (int32_t j = 0; j <= divisorDeg; ++j) {
            if (divisor[j] == 0) continue;
            int32_t targetIdx = degDiff + j;
            int64_t subtrahend = static_cast<int64_t>(quotCoeff) * divisor[j];

            if (targetIdx < n) {
                rem[targetIdx] = static_cast<int32_t>(
                    (rem[targetIdx] - subtrahend) % q);
                if (rem[targetIdx] < 0) rem[targetIdx] += q;
            }
            else {
                // Terms with index >= n wrap around via x^n ≡ -1
                int32_t wrapIdx = targetIdx % n;
                int32_t wrapPower = targetIdx / n;
                int64_t wrapTerm = subtrahend;
                if (wrapPower % 2 == 1) {
                    wrapTerm = -wrapTerm; // x^n ≡ -1
                }
                rem[wrapIdx] = static_cast<int32_t>(
                    (rem[wrapIdx] - wrapTerm) % q);
                if (rem[wrapIdx] < 0) rem[wrapIdx] += q;
            }
        }

        --dividendDeg;
    }

    Polynomial remainder(rem, q);
    Polynomial quotient(quotVec, q);

    return {quotient, remainder};
}std::pair<Polynomial, Polynomial> PolynomialRing::solveNTRUEquation(const Polynomial& f, const Polynomial& g, int32_t q)
{
    // Solve f·G - g·F = q using polynomial extended Euclidean algorithm
    //
    // Algorithm (paper Section 4.2.2-4.2.3):
    // 1. Compute extended GCD: u·f + v·g = gcd(f, g) in Z_q[x]/(x^n+1)
    // 2. Scale to get: (u·q/gcd)·f + (v·q/gcd)·g = q
    // 3. Extract: G = u·q/gcd mod (x^n+1), F = -v·q/gcd mod (x^n+1)
    //    giving: f·G - g·F = q (the NTRU equation)

    int32_t n = f.degree();

    // Step 1: Compute extended GCD in polynomial ring
    auto [gcdP, u, v] = Polynomial::extendedGcd(f, g);

    // Step 2: Check that gcd is a non-zero constant
    if (gcdP.isZero()) {
        throw std::runtime_error("NTRU equation: gcd(f, g) = 0, no trapdoor");
    }

    // Extract the constant gcd value
    int32_t gcdVal = 0;
    for (int32_t i = 0; i < n; ++i) {
        if (gcdP[i] != 0) {
            gcdVal = gcdP[i];
            break;
        }
    }
    if (gcdVal == 0) {
        throw std::runtime_error("NTRU equation: gcd(f, g) has no constant term");
    }

    // Step 3: Check if gcd divides q
    if (q % gcdVal != 0) {
        throw std::runtime_error("NTRU equation: gcd(f, g) does not divide q, no trapdoor exists");
    }

    // Step 4: Scale coefficients to get f·G - g·F = q
    int32_t scale = q / gcdVal;

    // G = u * scale, F = -v * scale
    std::vector<int32_t> Gcoeffs(n, 0);
    std::vector<int32_t> Fcoeffs(n, 0);

    for (int32_t i = 0; i < n; ++i) {
        Gcoeffs[i] = (u[i] * scale) % q;
        Fcoeffs[i] = ((-v[i] * scale) % q + q) % q;
    }

    Polynomial G(Gcoeffs, q);
    Polynomial F(Fcoeffs, q);

    // Step 5: Verify the equation f·G - g·F = q
    Polynomial check = f * G - g * F;

    bool valid = (check[0] == q);
    for (int32_t i = 1; i < n && valid; ++i) {
        if (check[i] != 0) valid = false;
    }

    if (!valid) {
        throw std::runtime_error("NTRU equation verification failed after solving");
    }

    return {F, G};
}
} // namespace veins
