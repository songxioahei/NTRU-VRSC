//
// NTRU-VRSC: NTRUKeyGen - Falcon trapdoor key generation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The paper reuses Falcon's key generation and FFO sampler (guide §7).
// We therefore keep the Falcon FFT-domain trapdoor basis B and tree T,
// plus the public polynomial h = g*f^-1 mod q_sig.
//

#pragma once

#include "PolynomialRing.h"
#include "NTRUParams.h"
#include <complex>
#include <vector>

namespace veins {

/**
 * @brief Falcon keypair in the form needed by the chain ring signature
 */
struct NTRUKeyPair {
    Polynomial h;              // public key h = g*f^-1 mod q_sig

    // Legacy fields kept for source compatibility; Falcon keygen does not
    // expose the coefficient-domain trapdoor through its public API.
    Polynomial f, g, F, G;

    double gramSchmidtNorm;

    // Falcon FFT-domain trapdoor: B = [[g,-f],[G,-F]] and tree T
    std::vector<std::complex<double>> falconB;  // 4 * d
    std::vector<std::complex<double>> falconT;  // d * (log2(d)+1)
    int32_t n;

    NTRUKeyPair() : gramSchmidtNorm(0.0), n(0) {}

    bool isValid() const {
        return n > 0 && !h.isZero() && !falconB.empty() && !falconT.empty();
    }
};

class NTRUKeyGen {
public:
    /**
     * @brief Generate a Falcon-512/1024 trapdoor keypair
     * @param params Level I (d=512) or Level V (d=1024)
     */
    static NTRUKeyPair generate(const NTRUParams& params);
};

} // namespace veins
