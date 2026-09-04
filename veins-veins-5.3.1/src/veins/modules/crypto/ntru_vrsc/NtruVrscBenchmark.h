#pragma once
#include <omnetpp.h>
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
#include "veins/modules/crypto/ntru_vrsc/NTRUKeyGen.h"
#include "veins/modules/crypto/ntru_vrsc/NTRUEncrypt.h"
#include "veins/modules/crypto/ntru_vrsc/RingSignature.h"
#include "veins/modules/crypto/ntru_vrsc/Signcrypt.h"

using namespace omnetpp;
using namespace veins;
using namespace std::chrono;

class NtruVrscBenchmark : public cSimpleModule {
public:
    virtual void initialize() override;
    virtual void handleMessage(cMessage* msg) override { delete msg; }
    double measure(std::function<void()> fn);
};

Define_Module(NtruVrscBenchmark);

void NtruVrscBenchmark::initialize() {
    EV << "============================================================" << std::endl;
    EV << "NTRU-VRSC Performance Benchmark Results" << std::endl;
    EV << "============================================================" << std::endl;

    try {
        // Benchmark 1: Basic operations
        {
            auto dur = measure([]() {
                BigInteger a(1234567890123LL);
                BigInteger b(9876543210987LL);
                BigInteger c = a * b;
                c / a;
            });
            EV << "[B1] BigInteger mul+div: " << dur << " us" << std::endl;
        }

        // Benchmark 2: NTT multiply n=512
        {
            auto dur = measure([]() {
                int n = 512, q = 12289;
                Polynomial a(n, q), b(n, q);
                for (int i = 0; i < n; i++) {
                    a[i] = (i * 3) % q;
                    b[i] = ((n - i) * 7) % q;
                }
                Polynomial prod = a * b;
            });
            EV << "[B2] NTT multiply n=512: " << dur << " us" << std::endl;
        }

        // Benchmark 3: Gaussian sample n=512
        {
            auto dur = measure([]() {
                GaussianSampler sampler(165.0);
                sampler.samplePolynomial(512, 12289);
            });
            EV << "[B3] Gaussian sample n=512: " << dur << " us" << std::endl;
        }

        // Benchmark 4: NTRU key generation (Toy params)
        {
            auto params = NTRUParams::Toy();
            auto dur = measure([&]() {
                NTRUKeyGen::generate(params);
            });
            EV << "[B4] NTRU KeyGen (n=64, q=97): " << dur << " us" << std::endl;
        }

        // Benchmark 5: NTRU key generation (Level 1)
        {
            auto params = NTRUParams::Level1();
            auto dur = measure([&]() {
                NTRUKeyGen::generate(params);
            });
            EV << "[B5] NTRU KeyGen (n=512, q=12289): " << dur << " us" << std::endl;
        }

        // Benchmark 6: NTRU Encryption
        {
            auto params = NTRUParams::Level1();
            auto keys = NTRUKeyGen::generate(params);
            Polynomial msg = Polynomial(std::vector<int32_t>(params.n, 0), params.q);
            msg[0] = 42;
            auto dur = measure([&]() {
                NTRUEncrypt::encrypt(msg, keys.h, params.sigmaTag);
            });
            EV << "[B6] NTRU Encrypt (n=512): " << dur << " us" << std::endl;
        }

        // Benchmark 7: Hash H1 n=512
        {
            auto dur = measure([]() {
                HashFunctions::H1("NTRU-VRSC V2X Test Message", 512, 12289);
            });
            EV << "[B7] Hash H1 n=512: " << dur << " us" << std::endl;
        }

        // Benchmark 8: Polynomial inverse n=64
        {
            auto dur = measure([]() {
                int n = 64, q = 97;
                Polynomial f(n, q);
                for (int i = 0; i < n; i++) f[i] = (i * 7 + 3) % q;
                f[0] = 1;
                Polynomial finv = f.inverse();
            });
            EV << "[B8] Poly inverse n=64: " << dur << " us" << std::endl;
        }

        EV << std::endl;
        EV << "ALL 8 BENCHMARKS COMPLETED" << std::endl;

    } catch (const std::exception& e) {
        EV_ERROR << "FAIL: " << e.what() << std::endl;
    }
}

double NtruVrscBenchmark::measure(std::function<void()> fn) {
    auto t0 = high_resolution_clock::now();
    fn();
    auto t1 = high_resolution_clock::now();
    return static_cast<double>(duration_cast<microseconds>(t1 - t0).count());
}