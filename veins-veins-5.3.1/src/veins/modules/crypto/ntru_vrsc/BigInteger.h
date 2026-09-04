//
// NTRU-VRSC: BigInteger - Arbitrary precision integer arithmetic
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include <vector>
#include <cstdint>
#include <string>
#include <iostream>

namespace veins {

/**
 * @brief Minimal arbitrary-precision integer class for NTRU trapdoor solving
 *
 * Used only for NTRU equation f·G - g·F = q solving where intermediate
 * resultants can exceed 64-bit range. All other crypto operations use
 * native int32_t/int64_t arithmetic.
 *
 * Storage: limbs in base 2^64 (little-endian, limbs[0] = LSB)
 * Sign: separate boolean flag (true = negative)
 */
class BigInteger {
private:
    std::vector<uint64_t> limbs;  // Magnitude in base 2^64, little-endian
    bool negative;                 // Sign flag

    void normalize();              // Remove leading zero limbs

public:
    // Constructors
    BigInteger();
    explicit BigInteger(int64_t value);
    explicit BigInteger(const std::string& decimalStr);
    BigInteger(const std::vector<uint64_t>& limbs, bool negative);

    // Comparison
    bool operator==(const BigInteger& other) const;
    bool operator!=(const BigInteger& other) const;
    bool operator<(const BigInteger& other) const;
    bool operator<=(const BigInteger& other) const;
    bool operator>(const BigInteger& other) const;
    bool operator>=(const BigInteger& other) const;

    // Arithmetic
    BigInteger operator+(const BigInteger& other) const;
    BigInteger operator-(const BigInteger& other) const;
    BigInteger operator*(const BigInteger& other) const;
    BigInteger operator/(const BigInteger& other) const;
    BigInteger operator%(const BigInteger& other) const;

    BigInteger& operator+=(const BigInteger& other);
    BigInteger& operator-=(const BigInteger& other);
    BigInteger& operator*=(const BigInteger& other);
    BigInteger& operator/=(const BigInteger& other);
    BigInteger& operator%=(const BigInteger& other);

    BigInteger operator-() const;  // Unary negation

    // Bitwise operations
    BigInteger operator<<(size_t shift) const;
    BigInteger operator>>(size_t shift) const;
    BigInteger& operator<<=(size_t shift);
    BigInteger& operator>>=(size_t shift);

    // Number-theoretic algorithms
    static BigInteger gcd(const BigInteger& a, const BigInteger& b);
    static std::pair<BigInteger, BigInteger> extendedGcd(const BigInteger& a, const BigInteger& b);
    BigInteger modInverse(const BigInteger& modulus) const;
    BigInteger modPow(const BigInteger& exponent, const BigInteger& modulus) const;

    // Query methods
    bool isZero() const;
    bool isNegative() const { return negative && !isZero(); }
    bool isEven() const { return limbs.empty() || (limbs[0] & 1) == 0; }
    bool isOdd() const { return !isEven(); }
    size_t bitLength() const;

    // Conversion
    int64_t toInt64() const;
    std::string toString() const;

    // I/O
    friend std::ostream& operator<<(std::ostream& os, const BigInteger& num);

    // Internal helpers (public for testing)
    BigInteger abs() const;
    static BigInteger addMagnitude(const BigInteger& a, const BigInteger& b);
    static BigInteger subtractMagnitude(const BigInteger& a, const BigInteger& b);
    static BigInteger multiplyMagnitude(const BigInteger& a, const BigInteger& b);
    static std::pair<BigInteger, BigInteger> divideMagnitude(const BigInteger& dividend, const BigInteger& divisor);
};

} // namespace veins
