//
// NTRU-VRSC: FFOSampler - Falcon FFO preimage sampler
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "FFOSampler.h"
#include "falcon/include/ffsampling.hpp"
#include "falcon/include/fft.hpp"
#include "falcon/include/polynomial.hpp"
#include <cmath>
#include <stdexcept>

namespace veins {

FFOSampler::FFOSampler(const NTRUKeyPair& keypair, double sigma)
    : n(keypair.n), q(keypair.h.modulus()), sigma(sigma),
      B(keypair.falconB), T(keypair.falconT)
{
    if (!keypair.isValid()) {
        throw std::invalid_argument("Invalid Falcon keypair");
    }
}

template<size_t N>
std::pair<Polynomial, Polynomial> FFOSampler::sampleImpl(const Polynomial& t)
{
    // c = FFT(t), then the same target transformation as Falcon signing:
    //   t0 = c * B[3], t1 = -(c * B[1]) / q
    fft::cmplx c[N];
    for (size_t i = 0; i < N; i++) {
        c[i] = fft::cmplx{ static_cast<double>(t[i]) };
    }
    fft::fft<log2<N>()>(c);

    fft::cmplx Bfft[4 * N];
    for (size_t i = 0; i < 4 * N; i++) {
        Bfft[i] = fft::cmplx{ B[i] };
    }

    const fft::cmplx qc{ static_cast<double>(ff::Q) };
    fft::cmplx t0[N];
    fft::cmplx t1[N];
    polynomial::mul<log2<N>()>(c, Bfft + 3 * N, t0);
    polynomial::mul<log2<N>()>(c, Bfft + N, t1);

    for (size_t i = 0; i < N; i++) {
        t0[i] /= qc;
        t1[i] = -(t1[i] / qc);
    }

    constexpr double sigma_min = (N == 1024) ? 1.298280334 : 1.277833697;
    fft::cmplx z0[N];
    fft::cmplx z1[N];
    prng::prng_t rng;
    ffsampling::ff_sampling<N, 0, log2<N>()>(t0, t1, T.data(), sigma_min, z0, z1, rng);

    // Falcon Algorithm 10: tz = (t0-z0, t1-z1), s = tz * B.
    // The pair (s0, s1) is the signature pair satisfying s0 + s1*h = target.
    fft::cmplx tz0[N];
    fft::cmplx tz1[N];
    fft::cmplx s0[N];
    fft::cmplx s1[N];
    fft::cmplx tmp[N];

    polynomial::sub<log2<N>()>(t0, z0, tz0);
    polynomial::sub<log2<N>()>(t1, z1, tz1);

    polynomial::mul<log2<N>()>(tz0, Bfft, s0);
    polynomial::mul<log2<N>()>(tz1, Bfft + 2 * N, tmp);
    polynomial::add_to<log2<N>()>(s0, tmp);

    polynomial::mul<log2<N>()>(tz0, Bfft + N, s1);
    polynomial::mul<log2<N>()>(tz1, Bfft + 3 * N, tmp);
    polynomial::add_to<log2<N>()>(s1, tmp);

    fft::ifft<log2<N>()>(s0);
    fft::ifft<log2<N>()>(s1);

    std::vector<int32_t> c0(N), c1(N);
    for (size_t i = 0; i < N; i++) {
        c0[i] = static_cast<int32_t>(std::llround(s0[i].real()));
        c1[i] = static_cast<int32_t>(std::llround(s1[i].real()));
    }

    return { Polynomial(c0, q), Polynomial(c1, q) };
}

std::pair<Polynomial, Polynomial> FFOSampler::sample(const Polynomial& t)
{
    switch (n) {
    case 512:
        return sampleImpl<512>(t);
    case 1024:
        return sampleImpl<1024>(t);
    default:
        throw std::invalid_argument("FFOSampler supports d = 512 or 1024");
    }
}

} // namespace veins
