//
// NTRU-VRSC: Chain Signcryption Implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Implements guide §9 (Signcrypt), §10 (Unsigncrypt), §11 (Trace) and
// §12 (ciphertext layout).  The chain ring signature itself is in
// ChainRingSignature.cc; this file fixes the byte-level encodings.
//

#include "ChainSigncrypt.h"
#include "ChainHashFunctions.h"
#include "AEAD.h"
#include "CTRUWrapper.h"
#include "KMAC256.h"
#include "sha3/shake256.hpp"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace veins {

namespace {

constexpr uint32_t EPOCH_DURATION = 300000; // 300 s, timestamp is in ms
constexpr uint32_t FRESHNESS_MS = 150;      // guide §3.1, |ts-now| <= 150 ms

std::vector<uint8_t> u32le(uint32_t v)
{
    return { static_cast<uint8_t>(v & 0xFF), static_cast<uint8_t>((v >> 8) & 0xFF),
             static_cast<uint8_t>((v >> 16) & 0xFF), static_cast<uint8_t>((v >> 24) & 0xFF) };
}

std::vector<uint8_t> u64le(uint64_t v)
{
    std::vector<uint8_t> out(8);
    for (int i = 0; i < 8; i++) {
        out[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
    }
    return out;
}

void append(std::vector<uint8_t>& dst, const std::vector<uint8_t>& src)
{
    dst.insert(dst.end(), src.begin(), src.end());
}

// Deterministic 2-byte little-endian encoding of a ring polynomial.
std::vector<uint8_t> encodeRingPolynomial(const Polynomial& p)
{
    const int32_t q = p.modulus();
    std::vector<uint8_t> out(static_cast<size_t>(p.degree()) * 2);
    for (int32_t i = 0; i < p.degree(); i++) {
        const int32_t c = ((p[i] % q) + q) % q;
        const uint16_t v = static_cast<uint16_t>(c);
        out[2 * i] = static_cast<uint8_t>(v & 0xFF);
        out[2 * i + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    }
    return out;
}

std::vector<uint8_t> encodeRing(const std::vector<Polynomial>& ring)
{
    std::vector<uint8_t> out;
    for (const auto& h : ring) {
        append(out, encodeRingPolynomial(h));
    }
    return out;
}

// H(c_aead) = SHAKE256(c_aead)[0..31] (guide §6.2)
std::vector<uint8_t> hashCiphertext(const std::vector<uint8_t>& c_aead)
{
    shake256::shake256_t hasher;
    hasher.absorb(std::span<const uint8_t>(c_aead.data(), c_aead.size()));
    hasher.finalize();

    std::vector<uint8_t> out(32);
    hasher.squeeze(std::span<uint8_t>(out.data(), out.size()));
    return out;
}

// Lossless Golomb-Rice coding of signed Gaussian coefficients (guide §6.4).
// The budget check (625 B per polynomial) is done by the caller/benchmark;
// the wire format itself is variable length.

struct BitWriter {
    std::vector<uint8_t> bytes;
    size_t bitpos = 0;

    void putBit(int b)
    {
        if ((bitpos & 7) == 0) {
            bytes.push_back(0);
        }
        if (b) {
            bytes.back() |= static_cast<uint8_t>(1u << (7 - (bitpos & 7)));
        }
        bitpos++;
    }

    void putBits(uint64_t v, int n)
    {
        for (int i = n - 1; i >= 0; i--) {
            putBit(static_cast<int>((v >> i) & 1u));
        }
    }

    void pad()
    {
        while (bitpos & 7) {
            putBit(0);
        }
    }
};

struct BitReader {
    const uint8_t* data;
    size_t bitpos = 0;

    int getBit()
    {
        const int b = (data[bitpos >> 3] >> (7 - (bitpos & 7))) & 1;
        bitpos++;
        return b;
    }

    uint64_t getBits(int n)
    {
        uint64_t v = 0;
        for (int i = 0; i < n; i++) {
            v = (v << 1) | static_cast<uint64_t>(getBit());
        }
        return v;
    }
};

uint64_t zigzag(int32_t v)
{
    return v >= 0 ? 2ull * static_cast<uint64_t>(v)
                  : 2ull * static_cast<uint64_t>(-static_cast<int64_t>(v)) - 1ull;
}

int32_t unzigzag(uint64_t u)
{
    return (u & 1) ? -static_cast<int32_t>((u + 1) >> 1)
                   : static_cast<int32_t>(u >> 1);
}

void encodeRice(BitWriter& bw, int32_t v)
{
    const uint64_t u = zigzag(v);
    const uint64_t q = u >> Signcrypt::RICE_K;
    for (uint64_t i = 0; i < q; i++) {
        bw.putBit(1);
    }
    bw.putBit(0);
    bw.putBits(u & ((1ull << Signcrypt::RICE_K) - 1ull), Signcrypt::RICE_K);
}

int32_t decodeRice(BitReader& br)
{
    uint64_t q = 0;
    while (br.getBit()) {
        q++;
    }
    const uint64_t rem = br.getBits(Signcrypt::RICE_K);
    return unzigzag((q << Signcrypt::RICE_K) | rem);
}

void encodeResponse(BitWriter& bw, const Polynomial& p)
{
    for (int32_t i = 0; i < p.degree(); i++) {
        encodeRice(bw, p[i]);
    }
}

Polynomial decodeResponse(BitReader& br, int32_t n, int32_t q)
{
    std::vector<int32_t> coeffs(n);
    for (int32_t i = 0; i < n; i++) {
        coeffs[i] = decodeRice(br);
    }
    return Polynomial(coeffs, q);
}

} // namespace

// ============================================================================
// Helpers
// ============================================================================

std::vector<uint8_t> Signcrypt::encodeLength(size_t len)
{
    // 2-byte little-endian length prefix (guide §3.2)
    return { static_cast<uint8_t>(len & 0xFF),
             static_cast<uint8_t>((len >> 8) & 0xFF) };
}

std::vector<uint8_t> Signcrypt::computeNonce(const std::vector<uint8_t>& c_kem)
{
    shake256::shake256_t hasher;

    const char domain[] = "NONCE";
    hasher.absorb(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(domain), 5));
    hasher.absorb(std::span<const uint8_t>(c_kem.data(), c_kem.size()));
    hasher.finalize();

    std::vector<uint8_t> nonce(12);
    hasher.squeeze(std::span<uint8_t>(nonce.data(), nonce.size()));
    return nonce;
}

std::vector<uint8_t> Signcrypt::constructContext(
    const std::vector<Polynomial>& ring,
    const std::vector<uint8_t>& c_kem,
    const std::vector<uint8_t>& c_aead,
    const std::vector<uint8_t>& T,
    uint32_t timestamp,
    uint8_t version,
    const std::vector<uint8_t>& pp_ver)
{
    // ctx = len||L || len||c_kem || len||c_aead || T || ts || v || pp_ver
    std::vector<uint8_t> ctx;

    std::vector<uint8_t> ring_bytes = encodeRing(ring);
    append(ctx, encodeLength(ring_bytes.size()));
    append(ctx, ring_bytes);

    append(ctx, encodeLength(c_kem.size()));
    append(ctx, c_kem);

    append(ctx, encodeLength(c_aead.size()));
    append(ctx, c_aead);

    append(ctx, T);
    append(ctx, u32le(timestamp));
    ctx.push_back(version);
    append(ctx, pp_ver);

    return ctx;
}

std::vector<uint8_t> Signcrypt::constructAD(
    const std::vector<Polynomial>& ring,
    uint32_t timestamp,
    uint8_t version,
    const std::vector<uint8_t>& pp_ver)
{
    // AD = len||L || ts || v || pp_ver   (T is NOT in AD; guide §9 step 3)
    std::vector<uint8_t> ad;

    std::vector<uint8_t> ring_bytes = encodeRing(ring);
    append(ad, encodeLength(ring_bytes.size()));
    append(ad, ring_bytes);

    append(ad, u32le(timestamp));
    ad.push_back(version);
    append(ad, pp_ver);

    return ad;
}

// ============================================================================
// Signcrypt (guide §9)
// ============================================================================

SigncryptionCiphertext Signcrypt::signcrypt(
    const std::vector<uint8_t>& message,
    const std::vector<Polynomial>& ring,
    const std::vector<uint64_t>& ringIds,
    size_t signerIndex,
    const NTRUKeyPair& signerSignKey,
    const std::vector<uint8_t>& seed_k,
    const std::vector<uint8_t>& receiverEncKey,
    uint32_t timestamp,
    uint8_t suite_id,
    const std::vector<uint8_t>& pp_ver,
    const NTRUParams& params)
{
    if (seed_k.size() != 32) {
        throw std::invalid_argument("seed_k must be 32 bytes");
    }
    if (pp_ver.size() != 32) {
        throw std::invalid_argument("pp_ver must be 32 bytes");
    }
    if (ringIds.size() != ring.size()) {
        throw std::invalid_argument("ringIds must match ring size");
    }

    SigncryptionCiphertext result;
    result.ring = ring;
    result.ringIds = ringIds;
    result.pp_ver = pp_ver;
    result.suite_id = suite_id;
    result.timestamp = timestamp;

    const uint32_t epoch = timestamp / EPOCH_DURATION;
    const std::vector<uint8_t> epoch_bytes = u32le(epoch);

    // 1. CTRU-KEM encapsulation
    auto kem_result = CTRU_KEM::encaps(receiverEncKey);
    result.c_kem = kem_result.first;
    const std::vector<uint8_t>& mu = kem_result.second;

    // 2. Deterministic nonce = trunc_96(H("NONCE" || c_kem))
    const std::vector<uint8_t> nonce = computeNonce(result.c_kem);

    // 3. AEAD with AD = len||L || ts || v || pp_ver
    std::vector<uint8_t> P = message;
    P.push_back(static_cast<uint8_t>(signerIndex));
    const std::vector<uint8_t> AD = constructAD(ring, timestamp, suite_id, pp_ver);
    result.c_aead = AEAD::encrypt(mu, nonce, P, AD);

    // 4. T = v || PRF(seed_k,"RL"||e) || PRF(seed_k,"TRACE"||e||H(c_aead))
    const std::vector<uint8_t> h_caead = hashCiphertext(result.c_aead);
    const std::vector<uint8_t> t_rl = KMAC256::compute(seed_k, epoch_bytes, 32, "RL");

    std::vector<uint8_t> tag_input = epoch_bytes;
    append(tag_input, h_caead);
    const std::vector<uint8_t> tag = KMAC256::compute(seed_k, tag_input, 32, "TRACE");

    result.T.resize(65);
    result.T[0] = suite_id;
    std::copy(t_rl.begin(), t_rl.end(), result.T.begin() + 1);
    std::copy(tag.begin(), tag.end(), result.T.begin() + 33);

    // 5. Chain ring signature over ctx (which binds L, c_kem, c_aead, T)
    const std::vector<uint8_t> ctx =
        constructContext(ring, result.c_kem, result.c_aead, result.T, timestamp, suite_id, pp_ver);
    result.sigma = ChainRingSignature::sign(message, ctx, ring, signerIndex, signerSignKey, params);

    return result;
}

// ============================================================================
// Unsigncrypt (guide §10)
// ============================================================================

std::pair<std::vector<uint8_t>, size_t> Signcrypt::unsigncrypt(
    const SigncryptionCiphertext& ciphertext,
    const std::vector<uint8_t>& receiverEncKey,
    uint32_t current_time,
    const NTRUParams& params)
{
    if (!ciphertext.isValid()) {
        throw std::invalid_argument("Invalid ciphertext");
    }

    // Freshness: |ts - now| <= 150 ms
    const int64_t dt = static_cast<int64_t>(current_time) -
                       static_cast<int64_t>(ciphertext.timestamp);
    if (dt > FRESHNESS_MS || dt < -static_cast<int64_t>(FRESHNESS_MS)) {
        throw std::runtime_error("Timestamp out of freshness window");
    }

    // Verify chain ring signature before decrypting (guide §10 order)
    const uint8_t version = ciphertext.T[0];
    const std::vector<uint8_t> ctx = constructContext(
        ciphertext.ring, ciphertext.c_kem, ciphertext.c_aead, ciphertext.T,
        ciphertext.timestamp, version, ciphertext.pp_ver);

    if (!ChainRingSignature::verify(ciphertext.sigma, std::vector<uint8_t>(), ctx,
                                    ciphertext.ring, params)) {
        throw std::runtime_error("Ring signature verification failed");
    }

    // KEM decapsulation and AEAD decryption
    const std::vector<uint8_t> mu = CTRU_KEM::decaps(receiverEncKey, ciphertext.c_kem);
    const std::vector<uint8_t> nonce = computeNonce(ciphertext.c_kem);
    const std::vector<uint8_t> AD =
        constructAD(ciphertext.ring, ciphertext.timestamp, version, ciphertext.pp_ver);
    const std::vector<uint8_t> P = AEAD::decrypt(mu, nonce, ciphertext.c_aead, AD);

    if (P.empty()) {
        throw std::runtime_error("Empty plaintext");
    }

    std::vector<uint8_t> message = P;
    const size_t signerIndex = message.back();
    message.pop_back();
    return { message, signerIndex };
}

// ============================================================================
// Trace (guide §11)
// ============================================================================

std::string Signcrypt::trace(
    const SigncryptionCiphertext& ciphertext,
    const std::vector<uint8_t>& msk,
    const std::vector<std::string>& registration_db)
{
    if (msk.size() != 32) {
        throw std::invalid_argument("msk must be 32 bytes");
    }
    if (ciphertext.T.size() != 65) {
        throw std::invalid_argument("Invalid traceable tag");
    }

    const uint32_t epoch = ciphertext.timestamp / EPOCH_DURATION;
    const std::vector<uint8_t> epoch_bytes = u32le(epoch);
    const std::vector<uint8_t> h_caead = hashCiphertext(ciphertext.c_aead);

    std::vector<uint8_t> tag_input = epoch_bytes;
    append(tag_input, h_caead);

    const std::vector<uint8_t> tag(ciphertext.T.begin() + 33, ciphertext.T.end());

    for (const auto& id_k : registration_db) {
        const std::vector<uint8_t> id_bytes(id_k.begin(), id_k.end());
        const std::vector<uint8_t> seed_k = KMAC256::compute(msk, id_bytes, 32, "SEED");
        const std::vector<uint8_t> computed_tag =
            KMAC256::compute(seed_k, tag_input, 32, "TRACE");
        if (computed_tag == tag) {
            return id_k;
        }
    }
    return "";
}

// ============================================================================
// Serialization (guide §12)
// ============================================================================

size_t Signcrypt::responseEncodedBits(const Polynomial& p)
{
    size_t bits = 0;
    for (int32_t i = 0; i < p.degree(); i++) {
        const uint64_t u = zigzag(p[i]);
        bits += static_cast<size_t>((u >> RICE_K) + 1 + RICE_K);
    }
    return bits;
}

std::vector<uint8_t> Signcrypt::serialize(const SigncryptionCiphertext& ct)
{
    std::vector<uint8_t> out;
    append(out, ct.sigma.c1);              // 32
    append(out, u32le(ct.timestamp));      // 4
    append(out, ct.T);                     // 65
    append(out, ct.c_kem);                 // CTRU_KEM::CT_BYTES
    append(out, encodeLength(ct.c_aead.size()));
    append(out, ct.c_aead);

    // Responses: Golomb-Rice bitstream, one byte-aligned block for the whole CT.
    BitWriter bw;
    for (const auto& comp : ct.sigma.components) {
        encodeResponse(bw, comp.z0);
        encodeResponse(bw, comp.z1);
    }
    bw.pad();
    append(out, bw.bytes);

    // Guide §12: CT ends with ids[8·N] (8-byte truncated member identifiers).
    for (uint64_t id : ct.ringIds) {
        append(out, u64le(id));
    }

    return out;
}

SigncryptionCiphertext Signcrypt::deserialize(
    const std::vector<uint8_t>& data,
    const std::vector<Polynomial>& ring,
    const std::vector<uint8_t>& pp_ver,
    uint8_t suite_id)
{
    SigncryptionCiphertext result;
    result.ring = ring;
    result.pp_ver = pp_ver;
    result.suite_id = suite_id;

    const int32_t n = ring.empty() ? 0 : ring[0].degree();
    const int32_t q = ring.empty() ? 0 : ring[0].modulus();
    const size_t N = ring.size();
    if (n <= 0 || N == 0) {
        return result;
    }

    size_t pos = 0;
    result.sigma.c1.assign(data.begin(), data.begin() + 32);
    pos += 32;

    result.timestamp = static_cast<uint32_t>(data[pos]) |
                       (static_cast<uint32_t>(data[pos + 1]) << 8) |
                       (static_cast<uint32_t>(data[pos + 2]) << 16) |
                       (static_cast<uint32_t>(data[pos + 3]) << 24);
    pos += 4;

    result.T.assign(data.begin() + pos, data.begin() + pos + 65);
    pos += 65;

    result.c_kem.assign(data.begin() + pos, data.begin() + pos + CTRU_KEM::CT_BYTES);
    pos += CTRU_KEM::CT_BYTES;

    const size_t c_aead_len = data[pos] | (static_cast<size_t>(data[pos + 1]) << 8);
    pos += 2;
    result.c_aead.assign(data.begin() + pos, data.begin() + pos + c_aead_len);
    pos += c_aead_len;

    result.sigma.components.resize(N);
    result.sigma.n = n;
    result.sigma.q = q;

    BitReader br{data.data() + pos};
    for (size_t i = 0; i < N; i++) {
        // Decode in a fixed order: z0 first, then z1.
        Polynomial z0 = decodeResponse(br, n, q);
        Polynomial z1 = decodeResponse(br, n, q);
        result.sigma.components[i] = RingSignatureComponent(z0, z1);
    }

    // ids[8·N] start at the next byte boundary after the response bitstream.
    const size_t respBytes = (br.bitpos + 7) / 8;
    const size_t idsPos = pos + respBytes;
    result.ringIds.resize(N);
    for (size_t i = 0; i < N; i++) {
        uint64_t id = 0;
        for (size_t b = 0; b < 8; b++) {
            id |= static_cast<uint64_t>(data[idsPos + 8 * i + b]) << (8 * b);
        }
        result.ringIds[i] = id;
    }

    return result;
}

} // namespace veins
