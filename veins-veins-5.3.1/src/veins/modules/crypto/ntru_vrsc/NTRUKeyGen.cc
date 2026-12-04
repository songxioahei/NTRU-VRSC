//
// NTRU-VRSC: NTRUKeyGen - Falcon keygen + FFO trapdoor
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "NTRUKeyGen.h"
#include "falcon/include/falcon.hpp"
#include <stdexcept>

namespace veins {

namespace {

template<size_t N>
NTRUKeyPair generateFalcon(const NTRUParams& params)
{
    fft::cmplx B[4 * N];
    fft::cmplx T[N * (log2<N>() + 1)];
    ff::ff_t h[N];

    prng::prng_t rng;
    keygen::keygen<N>(B, T, h, params.s, rng);

    std::vector<int32_t> hc(N);
    for (size_t i = 0; i < N; i++) {
        hc[i] = static_cast<int32_t>(h[i].v);
    }

    NTRUKeyPair kp;
    kp.n = static_cast<int32_t>(N);
    kp.h = Polynomial(hc, params.q);
    kp.falconB.assign(B, B + 4 * N);
    kp.falconT.assign(T, T + N * (log2<N>() + 1));
    return kp;
}

} // namespace

NTRUKeyPair NTRUKeyGen::generate(const NTRUParams& params)
{
    switch (params.n) {
    case 512:
        return generateFalcon<512>(params);
    case 1024:
        return generateFalcon<1024>(params);
    default:
        throw std::invalid_argument("Falcon keygen supports d = 512 or 1024");
    }
}

} // namespace veins
