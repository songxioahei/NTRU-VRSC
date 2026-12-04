//
// NTRU-VRSC: chain signcrypt / unsigncrypt correctness test
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "../ChainSigncrypt.h"
#include "../CTRUWrapper.h"
#include "../KMAC256.h"
#include "../NTRUKeyGen.h"
#include "../NTRUParams.h"

#include <cstdio>
#include <cstdlib>
#include <vector>

using namespace veins;

static std::vector<uint8_t> rnd(size_t n)
{
    std::vector<uint8_t> v(n);
    for (auto& x : v) {
        x = static_cast<uint8_t>(rand() & 0xFF);
    }
    return v;
}

int main()
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    srand(12345);

    const NTRUParams params = NTRUParams::Level1();

    // Ring of N=2 Falcon keys (also exercises the chain closure).
    const size_t N = 2;
    std::vector<NTRUKeyPair> keys;
    std::vector<Polynomial> ring;
    for (size_t i = 0; i < N; i++) {
        printf("keygen %zu...\n", i);
        keys.push_back(NTRUKeyGen::generate(params));
        ring.push_back(keys[i].h);
    }
    printf("keygen done\n");

    auto [receiver_pk, receiver_sk] = CTRU_KEM::keygen();

    std::vector<uint8_t> msk = rnd(32);
    std::string id = "vehicle-7";
    std::vector<uint8_t> id_bytes(id.begin(), id.end());
    std::vector<uint8_t> seed_k = KMAC256::compute(msk, id_bytes, 32, "SEED");
    std::vector<uint8_t> pp_ver = rnd(32);
    std::vector<uint8_t> msg = {'h', 'e', 'l', 'l', 'o'};
    const uint32_t ts = 1000;

    std::vector<uint64_t> ringIds;
    for (size_t i = 0; i < N; i++) ringIds.push_back(static_cast<uint64_t>(i));

    for (size_t pi = 0; pi < N; pi++) {
        printf("signer %zu: signcrypt...\n", pi);
        auto ct = Signcrypt::signcrypt(msg, ring, ringIds, pi, keys[pi], seed_k,
                                       receiver_pk, ts, 1, pp_ver, params);
        printf("  ct: kem=%zu aead=%zu T=%zu reps=%zu\n",
               ct.c_kem.size(), ct.c_aead.size(), ct.T.size(), ct.sigma.components.size());

        auto out = Signcrypt::unsigncrypt(ct, receiver_sk, ts, params);
        if (out.first != msg || out.second != pi) {
            printf("  unsigncrypt MISMATCH\n");
            return 1;
        }
        printf("  unsigncrypt ok\n");

        auto wire = Signcrypt::serialize(ct);
        auto ct2 = Signcrypt::deserialize(wire, ring, pp_ver, 1);
        auto out2 = Signcrypt::unsigncrypt(ct2, receiver_sk, ts, params);
        if (out2.first != msg || out2.second != pi) {
            printf("  wire MISMATCH\n");
            return 1;
        }
        printf("  wire ok (%zu bytes)\n", wire.size());

        if (Signcrypt::trace(ct, msk, {id}) != id) {
            printf("  trace MISMATCH\n");
            return 1;
        }
        printf("  trace ok\n");
    }

    printf("ALL CHAIN SIGNCRYPT TESTS PASSED\n");
    return 0;
}
