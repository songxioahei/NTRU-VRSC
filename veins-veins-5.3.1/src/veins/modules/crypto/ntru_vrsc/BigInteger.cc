//
// NTRU-VRSC: BigInteger implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "BigInteger.h"
#include <algorithm>
#include <stdexcept>
#include <sstream>
#include <iomanip>

namespace veins {

// ============================================================================
// Constructors
// ============================================================================

BigInteger::BigInteger() : negative(false) {}

BigInteger::BigInteger(int64_t value) : negative(value < 0)
{
    uint64_t absValue = (value < 0) ? static_cast<uint64_t>(-(value + 1)) + 1 : static_cast<uint64_t>(value);
    if (absValue != 0) {
        limbs.push_back(absValue);
    }
}

BigInteger::BigInteger(const std::vector<uint64_t>& limbs, bool negative)
    : limbs(limbs), negative(negative)
{
    normalize();
}

BigInteger::BigInteger(const std::string& decimalStr)
{
    if (decimalStr.empty()) {
        throw std::invalid_argument("Empty string");
    }

    size_t start = 0;
    negative = false;
    if (decimalStr[0] == '-') {
        negative = true;
        start = 1;
    }
    else if (decimalStr[0] == '+') {
        start = 1;
    }

    *this = BigInteger(0);
    BigInteger ten(10);

    for (size_t i = start; i < decimalStr.size(); ++i) {
        if (decimalStr[i] < '0' || decimalStr[i] > '9') {
            throw std::invalid_argument("Invalid decimal digit");
        }
        *this = (*this) * ten + BigInteger(decimalStr[i] - '0');
    }

    if (negative && isZero()) {
        negative = false;  // -0 = 0
    }
}

void BigInteger::normalize()
{
    while (!limbs.empty() && limbs.back() == 0) {
        limbs.pop_back();
    }
    if (limbs.empty()) {
        negative = false;
    }
}

// ============================================================================
// Comparison operators
// ============================================================================

bool BigInteger::operator==(const BigInteger& other) const
{
    return negative == other.negative && limbs == other.limbs;
}

bool BigInteger::operator!=(const BigInteger& other) const
{
    return !(*this == other);
}

bool BigInteger::operator<(const BigInteger& other) const
{
    if (isNegative() != other.isNegative()) {
        return isNegative();
    }

    bool result;
    if (limbs.size() != other.limbs.size()) {
        result = limbs.size() < other.limbs.size();
    }
    else {
        result = false;
        for (size_t i = limbs.size(); i > 0; --i) {
            if (limbs[i - 1] != other.limbs[i - 1]) {
                result = limbs[i - 1] < other.limbs[i - 1];
                break;
            }
        }
    }

    return isNegative() ? !result : result;
}

bool BigInteger::operator<=(const BigInteger& other) const
{
    return *this < other || *this == other;
}

bool BigInteger::operator>(const BigInteger& other) const
{
    return !(*this <= other);
}

bool BigInteger::operator>=(const BigInteger& other) const
{
    return !(*this < other);
}

// ============================================================================
// Arithmetic operators
// ============================================================================

BigInteger BigInteger::operator+(const BigInteger& other) const
{
    if (negative == other.negative) {
        return BigInteger(addMagnitude(*this, other).limbs, negative);
    }
    else {
        BigInteger result = subtractMagnitude(*this, other);
        if (!result.isZero()) {
            result.negative = (abs() >= other.abs()) ? negative : other.negative;
        }
        return result;
    }
}

BigInteger BigInteger::operator-(const BigInteger& other) const
{
    return *this + (-other);
}

BigInteger BigInteger::operator*(const BigInteger& other) const
{
    BigInteger result = multiplyMagnitude(*this, other);
    result.negative = (negative != other.negative) && !result.isZero();
    return result;
}

BigInteger BigInteger::operator/(const BigInteger& other) const
{
    if (other.isZero()) {
        throw std::domain_error("Division by zero");
    }
    auto [quotient, remainder] = divideMagnitude(*this, other);
    quotient.negative = (negative != other.negative) && !quotient.isZero();
    return quotient;
}

BigInteger BigInteger::operator%(const BigInteger& other) const
{
    if (other.isZero()) {
        throw std::domain_error("Modulo by zero");
    }
    auto [quotient, remainder] = divideMagnitude(*this, other);
    remainder.negative = negative && !remainder.isZero();
    return remainder;
}

BigInteger& BigInteger::operator+=(const BigInteger& other)
{
    *this = *this + other;
    return *this;
}

BigInteger& BigInteger::operator-=(const BigInteger& other)
{
    *this = *this - other;
    return *this;
}

BigInteger& BigInteger::operator*=(const BigInteger& other)
{
    *this = *this * other;
    return *this;
}

BigInteger& BigInteger::operator/=(const BigInteger& other)
{
    *this = *this / other;
    return *this;
}

BigInteger& BigInteger::operator%=(const BigInteger& other)
{
    *this = *this % other;
    return *this;
}

BigInteger BigInteger::operator-() const
{
    BigInteger result = *this;
    if (!isZero()) {
        result.negative = !negative;
    }
    return result;
}

// ============================================================================
// Bitwise shift operators
// ============================================================================

BigInteger BigInteger::operator<<(size_t shift) const
{
    if (isZero() || shift == 0) return *this;

    size_t limbShift = shift / 64;
    size_t bitShift = shift % 64;

    std::vector<uint64_t> newLimbs(limbs.size() + limbShift + 1, 0);

    if (bitShift == 0) {
        std::copy(limbs.begin(), limbs.end(), newLimbs.begin() + limbShift);
    }
    else {
        uint64_t carry = 0;
        for (size_t i = 0; i < limbs.size(); ++i) {
            uint64_t val = limbs[i];
            newLimbs[i + limbShift] = (val << bitShift) | carry;
            carry = val >> (64 - bitShift);
        }
        if (carry != 0) {
            newLimbs[limbs.size() + limbShift] = carry;
        }
    }

    return BigInteger(newLimbs, negative);
}

BigInteger BigInteger::operator>>(size_t shift) const
{
    if (isZero() || shift == 0) return *this;

    size_t limbShift = shift / 64;
    size_t bitShift = shift % 64;

    if (limbShift >= limbs.size()) {
        return BigInteger(0);
    }

    std::vector<uint64_t> newLimbs;
    if (bitShift == 0) {
        newLimbs.assign(limbs.begin() + limbShift, limbs.end());
    }
    else {
        newLimbs.resize(limbs.size() - limbShift);
        for (size_t i = limbShift; i < limbs.size(); ++i) {
            newLimbs[i - limbShift] = limbs[i] >> bitShift;
            if (i + 1 < limbs.size()) {
                newLimbs[i - limbShift] |= limbs[i + 1] << (64 - bitShift);
            }
        }
    }

    return BigInteger(newLimbs, negative);
}

BigInteger& BigInteger::operator<<=(size_t shift)
{
    *this = *this << shift;
    return *this;
}

BigInteger& BigInteger::operator>>=(size_t shift)
{
    *this = *this >> shift;
    return *this;
}

// ============================================================================
// Magnitude arithmetic helpers
// ============================================================================

BigInteger BigInteger::addMagnitude(const BigInteger& a, const BigInteger& b)
{
    const std::vector<uint64_t>& larger = (a.limbs.size() >= b.limbs.size()) ? a.limbs : b.limbs;
    const std::vector<uint64_t>& smaller = (a.limbs.size() < b.limbs.size()) ? a.limbs : b.limbs;

    std::vector<uint64_t> result;
    result.reserve(larger.size() + 1);

    uint64_t carry = 0;
    for (size_t i = 0; i < larger.size(); ++i) {
        uint64_t aVal = i < smaller.size() ? smaller[i] : 0;
        uint64_t sum = larger[i] + aVal + carry;
        carry = (sum < larger[i] || (sum == larger[i] && (aVal > 0 || carry > 0))) ? 1 : 0;
        result.push_back(sum);
    }
    if (carry) {
        result.push_back(carry);
    }

    return BigInteger(result, false);
}

BigInteger BigInteger::subtractMagnitude(const BigInteger& a, const BigInteger& b)
{
    if (a.abs() < b.abs()) {
        return subtractMagnitude(b, a);
    }

    std::vector<uint64_t> result = a.limbs;
    uint64_t borrow = 0;

    for (size_t i = 0; i < result.size(); ++i) {
        uint64_t bVal = i < b.limbs.size() ? b.limbs[i] : 0;
        uint64_t newBorrow = (result[i] < bVal + borrow) ? 1 : 0;
        result[i] = result[i] - bVal - borrow;
        borrow = newBorrow;
    }

    return BigInteger(result, false);
}

BigInteger BigInteger::multiplyMagnitude(const BigInteger& a, const BigInteger& b)
{
    if (a.isZero() || b.isZero()) {
        return BigInteger(0);
    }

    std::vector<uint64_t> result(a.limbs.size() + b.limbs.size(), 0);

    for (size_t i = 0; i < a.limbs.size(); ++i) {
        uint64_t carry = 0;
        for (size_t j = 0; j < b.limbs.size(); ++j) {
            __uint128_t product = static_cast<__uint128_t>(a.limbs[i]) * b.limbs[j];
            __uint128_t sum = result[i + j] + static_cast<uint64_t>(product) + carry;
            result[i + j] = static_cast<uint64_t>(sum);
            carry = static_cast<uint64_t>(product >> 64) + static_cast<uint64_t>(sum >> 64);
        }
        result[i + b.limbs.size()] += carry;
    }

    return BigInteger(result, false);
}

std::pair<BigInteger, BigInteger> BigInteger::divideMagnitude(const BigInteger& dividend, const BigInteger& divisor)
{
    if (divisor.isZero()) {
        throw std::domain_error("Division by zero");
    }

    BigInteger a = dividend.abs();
    BigInteger b = divisor.abs();

    if (a < b) {
        return {BigInteger(0), a};
    }

    BigInteger quotient(0);
    BigInteger remainder(0);

    for (int i = static_cast<int>(a.bitLength()) - 1; i >= 0; --i) {
        remainder <<= 1;
        if ((a.limbs[i / 64] >> (i % 64)) & 1) {
            remainder += BigInteger(1);
        }
        if (remainder >= b) {
            remainder -= b;
            quotient += BigInteger(1) << i;
        }
    }

    return {quotient, remainder};
}

// ============================================================================
// Number-theoretic algorithms
// ============================================================================

BigInteger BigInteger::gcd(const BigInteger& a, const BigInteger& b)
{
    BigInteger x = a.abs();
    BigInteger y = b.abs();

    while (!y.isZero()) {
        BigInteger temp = y;
        y = x % y;
        x = temp;
    }

    return x;
}

std::pair<BigInteger, BigInteger> BigInteger::extendedGcd(const BigInteger& a, const BigInteger& b)
{
    if (b.isZero()) {
        return {BigInteger(1), BigInteger(0)};
    }

    auto [x1, y1] = extendedGcd(b, a % b);
    BigInteger x = y1;
    BigInteger y = x1 - (a / b) * y1;

    return {x, y};
}

BigInteger BigInteger::modInverse(const BigInteger& modulus) const
{
    auto [x, y] = extendedGcd(*this, modulus);
    if (gcd(*this, modulus) != BigInteger(1)) {
        throw std::domain_error("Modular inverse does not exist");
    }
    return (x % modulus + modulus) % modulus;
}

BigInteger BigInteger::modPow(const BigInteger& exponent, const BigInteger& modulus) const
{
    if (modulus == BigInteger(1)) return BigInteger(0);

    BigInteger result(1);
    BigInteger base = (*this) % modulus;
    BigInteger exp = exponent;

    while (!exp.isZero()) {
        if (exp.isOdd()) {
            result = (result * base) % modulus;
        }
        base = (base * base) % modulus;
        exp >>= 1;
    }

    return result;
}

// ============================================================================
// Query methods
// ============================================================================

bool BigInteger::isZero() const
{
    return limbs.empty();
}

size_t BigInteger::bitLength() const
{
    if (isZero()) return 0;

    size_t bits = (limbs.size() - 1) * 64;
    uint64_t topLimb = limbs.back();

    while (topLimb > 0) {
        ++bits;
        topLimb >>= 1;
    }

    return bits;
}

BigInteger BigInteger::abs() const
{
    BigInteger result = *this;
    result.negative = false;
    return result;
}

// ============================================================================
// Conversion
// ============================================================================

int64_t BigInteger::toInt64() const
{
    if (limbs.empty()) return 0;
    if (limbs.size() > 1 || limbs[0] > static_cast<uint64_t>(INT64_MAX) + (negative ? 1 : 0)) {
        throw std::overflow_error("BigInteger too large for int64_t");
    }

    int64_t result = static_cast<int64_t>(limbs[0]);
    return negative ? -result : result;
}

std::string BigInteger::toString() const
{
    if (isZero()) return "0";

    std::string result;
    BigInteger temp = abs();
    BigInteger ten(10);

    while (!temp.isZero()) {
        BigInteger remainder = temp % ten;
        result.push_back('0' + static_cast<char>(remainder.limbs.empty() ? 0 : remainder.limbs[0]));
        temp /= ten;
    }

    if (negative) {
        result.push_back('-');
    }

    std::reverse(result.begin(), result.end());
    return result;
}

std::ostream& operator<<(std::ostream& os, const BigInteger& num)
{
    os << num.toString();
    return os;
}

} // namespace veins
