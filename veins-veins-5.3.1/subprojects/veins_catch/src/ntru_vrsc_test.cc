#define _USE_MATH_DEFINES
#include "catch2/catch.hpp"
#include "veins/modules/crypto/ntru_vrsc/BigInteger.h"
#include "veins/modules/crypto/ntru_vrsc/NTRUParams.h"

using namespace veins;

TEST_CASE("BigInteger basic arithmetic", "[crypto]") {
    SECTION("construction and addition") {
        BigInteger a(42);
        BigInteger b(58);
        BigInteger c = a + b;
        REQUIRE(c == BigInteger(100));
    }
    SECTION("multiplication") {
        BigInteger a(123);
        BigInteger b(456);
        REQUIRE(a * b == BigInteger(56088));
    }
}

TEST_CASE("NTRU Parameters", "[crypto]") {
    SECTION("Level 1 parameters are valid") {
        auto params = NTRUParams::Level1();
        REQUIRE(params.n == 512);
        REQUIRE(params.q == 12289);
        REQUIRE(params.securityLevel == 128);
    }
    SECTION("Toy parameters") {
        auto params = NTRUParams::Toy();
        REQUIRE(params.n == 64);
        REQUIRE(params.q == 97);
    }
}
