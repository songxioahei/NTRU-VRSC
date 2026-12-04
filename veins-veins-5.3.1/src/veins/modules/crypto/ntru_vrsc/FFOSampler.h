//
// NTRU-VRSC: FFOSampler - Falcon arbitrary-target FFO sampler
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Wraps Falcon's internal ffSampling routine (guide §7): given a target
// t ∈ R_q, output (z0,z1) with z0 + z1*h = t, sampled from the FFO
// distribution.  The high-level Falcon sign/verify API is not used.
//

#pragma once

#include "NTRUKeyGen.h"
#include <complex>
#include <utility>
#include <vector>

namespace veins {

class FFOSampler {
public:
    FFOSampler(const NTRUKeyPair& keypair, double sigma);

    /**
     * @brief Sample (z0,z1) such that z0 + z1*h = t (mod q_sig)
     */
    std::pair<Polynomial, Polynomial> sample(const Polynomial& t);

    double getGramSchmidtNorm() const { return 0.0; }

private:
    int32_t n;
    int32_t q;
    double sigma;
    std::vector<std::complex<double>> B;  // 4 * d
    std::vector<std::complex<double>> T;  // d * (log2(d)+1)

    template<size_t N>
    std::pair<Polynomial, Polynomial> sampleImpl(const Polynomial& t);
};

} // namespace veins
