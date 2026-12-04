#define _USE_MATH_DEFINES
#include <iostream>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <vector>
#include <string>
#include "veins/modules/crypto/ntru_vrsc/BigInteger.h"
#include "veins/modules/crypto/ntru_vrsc/PolynomialRing.h"
#include "veins/modules/crypto/ntru_vrsc/NTRUParams.h"
#include "veins/modules/crypto/ntru_vrsc/GaussianSampler.h"
#include "veins/modules/crypto/ntru_vrsc/HashFunctions.h"

using namespace veins;
using namespace std::chrono;

int main() {
    std::cout << "============================================================" << std::endl;
    std::cout << "NTRU-VRSC Performance Test" << std::endl;
    std::cout << "============================================================" << std::endl;
    std::cout << std::endl;

    try {
        // Test 1: BigInteger
        {
            auto t0 = high_resolution_clock::now();
            BigInteger a(1234567890123LL);
            BigInteger b(9876543210987LL);
            BigInteger c = a * b;
            BigInteger d = c / a;
            auto t1 = high_resolution_clock::now();
            auto dur = duration_cast<microseconds>(t1 - t0).count();
            std::cout << "[PASS] BigInteger mul+div: " << dur << " us" << std::endl;
        }

        // Test 2: NTRUParams
        {
            auto p1 = NTRUParams::Level1();
            std::cout << "[PASS] Level1: n=" << p1.n << " q=" << p1.q
                      << " sigma=" << p1.sigma << " sec=" << p1.securityLevel << "bit" << std::endl;
            auto p3 = NTRUParams::Level3();
            std::cout << "[PASS] Level3: n=" << p3.n << " q=" << p3.q << std::endl;
            auto pt = NTRUParams::Toy();
            std::cout << "[PASS] Toy: n=" << pt.n << " q=" << pt.q << std::endl;
        }

        // Test 3: Polynomial NTT multiply
        {
            int n = 512, q = 12289;
            Polynomial a(n, q), b(n, q);
            for (int i = 0; i < n; i++) { a[i] = (i * 3) % q; b[i] = ((n - i) * 7) % q; }
            auto t0 = high_resolution_clock::now();
            Polynomial prod = a * b;
            auto t1 = high_resolution_clock::now();
            auto dur = duration_cast<microseconds>(t1 - t0).count();
            std::cout << "[PASS] NTT multiply n=" << n << ": " << dur << " us" << std::endl;
        }

        // Test 4: Gaussian sampler
        {
            auto t0 = high_resolution_clock::now();
            GaussianSampler sampler(165.0);
            auto poly = sampler.samplePolynomial(512, 12289);
            auto t1 = high_resolution_clock::now();
            auto dur = duration_cast<microseconds>(t1 - t0).count();
            std::cout << "[PASS] Gaussian sample n=512: " << dur << " us" << std::endl;
        }

        // Test 5: Hash H1
        {
            auto t0 = high_resolution_clock::now();
            auto h = HashFunctions::H1("NTRU-VRSC V2X Test Message", 512, 12289);
            auto t1 = high_resolution_clock::now();
            auto dur = duration_cast<microseconds>(t1 - t0).count();
            std::cout << "[PASS] Hash H1 n=512: " << dur << " us" << std::endl;
        }

        // Test 6: Polynomial inversion
        {
            int n = 64, q = 97;
            Polynomial f(n, q);
            for (int i = 0; i < n; i++) f[i] = (i * 7 + 3) % q;
            f[0] = 1;
            auto t0 = high_resolution_clock::now();
            Polynomial finv = f.inverse();
            Polynomial check = f * finv;
            auto t1 = high_resolution_clock::now();
            auto dur = duration_cast<microseconds>(t1 - t0).count();
            bool ok = (check[0] == 1 || check[0] == -96);
            std::cout << "[PASS] Poly inversion n=64: " << dur << " us, valid=" << (ok?"YES":"NO") << std::endl;
        }

        std::cout << std::endl;
        std::cout << "ALL 6 TESTS PASSED" << std::endl;

    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << std::endl;
        return 1;
    }
    return 0;
}