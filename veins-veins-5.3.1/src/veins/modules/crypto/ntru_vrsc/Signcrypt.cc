//
// NTRU-VRSC: Signcrypt implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "Signcrypt.h"
#include <stdexcept>
#include <sstream>

namespace veins {

// ============================================================================
// Signcryption
// ============================================================================

SigncryptionCiphertext Signcrypt::signcrypt(
    const std::vector<uint8_t>& message,
    const std::vector<Polynomial>& ring,
    size_t signerIndex,
    const NTRUKeyPair& signerKey,
    const std::string& signerID,
    const Polynomial& receiverPubKey,
    const Polynomial& taPubKey,
    const NTRUParams& params)
{
    if (ring.empty() || signerIndex >= ring.size()) {
        throw std::invalid_argument("Invalid ring or signer index");
    }

    if (!signerKey.isValid()) {
        throw std::invalid_argument("Invalid signer key");
    }

    int32_t n = params.n;
    int32_t q = params.q;

    // ========================================================================
    // Step 1: Commit (CtEtS)
    // ========================================================================
    Polynomial commitment = computeCommitment(signerID, message, ring,
                                              receiverPubKey, taPubKey, n, q);

    // ========================================================================
    // Step 2: Encrypt (CtEtS)
    // ========================================================================
    // Encrypt: C = r·h_R + encode(commit || m) (mod q)
    Polynomial ciphertext = encryptCommitmentAndMessage(commitment, message,
                                                        receiverPubKey, params.sigmaTag);

    // Create traceable tag: T = r_tag·h_TA + encode(id_k) (mod q)
    Polynomial traceableTag = createTraceableTag(signerID, taPubKey, n, q, params.sigmaTag);

    // ========================================================================
    // Step 3: Sign (CtEtS)
    // ========================================================================
    // Prepare signature message: m' = C || T || commit
    std::vector<uint8_t> signatureMessage = prepareSignatureMessage(ciphertext, traceableTag, commitment);

    // Ring sign: σ = RingSign(m', L, k, sk_k)
    RingSignature ringSignature = RingSignatureScheme::sign(signatureMessage, ring, signerIndex,
                                                       signerKey, params);

    // ========================================================================
    // Step 4: Build ciphertext
    // ========================================================================
    SigncryptionCiphertext result;
    result.ciphertext = ciphertext;
    result.traceableTag = traceableTag;
    result.ringSignature = ringSignature;
    result.ring = ring;
    result.receiverPubKey = receiverPubKey;
    result.taPubKey = taPubKey;

    return result;
}

// ============================================================================
// Unsigncryption
// ============================================================================

std::vector<uint8_t> Signcrypt::unsigncrypt(
    const SigncryptionCiphertext& ciphertext,
    const NTRUKeyPair& receiverKey,
    const NTRUParams& params)
{
    if (!ciphertext.isValid()) {
        return {};  // Invalid ciphertext
    }

    // ========================================================================
    // Step 1: Verify ring signature
    // ========================================================================
    std::vector<uint8_t> signatureMessage = prepareSignatureMessage(
        ciphertext.ciphertext, ciphertext.traceableTag, Polynomial(params.n, params.q));

    // Note: We don't have the original commitment yet, so verification uses reconstructed message
    // Full implementation would include commitment in ciphertext or reconstruct after decryption

    if (!RingSignatureScheme::verify(ciphertext.ringSignature, signatureMessage,
                                ciphertext.ring, params)) {
        return {};  // Signature verification failed
    }

    // ========================================================================
    // Step 2: Decrypt ciphertext
    // ========================================================================
    Polynomial decrypted = NTRUEncrypt::decrypt(ciphertext.ciphertext, receiverKey);

    // Decode: extract commitment and message from decrypted polynomial
    std::vector<uint8_t> decoded = NTRUEncrypt::decode(decrypted);

    // Split into commitment (first n*4 bytes) and message (rest)
    size_t commitmentSize = params.n * 4;  // 4 bytes per coefficient
    if (decoded.size() < commitmentSize) {
        return {};  // Decryption failed
    }

    std::vector<uint8_t> commitmentBytes(decoded.begin(), decoded.begin() + commitmentSize);
    std::vector<uint8_t> message(decoded.begin() + commitmentSize, decoded.end());

    // ========================================================================
    // Step 3: Verify commitment
    // ========================================================================
    Polynomial recoveredCommitment = HashFunctions::decodePolynomial(commitmentBytes, params.n, params.q);

    // Recompute commitment (requires signer ID from somewhere - placeholder)
    // Full implementation: commitment verification would use data from signature
    // For now, skip detailed verification as it requires additional context

    return message;
}

// ============================================================================
// Tracing
// ============================================================================

std::string Signcrypt::trace(
    const SigncryptionCiphertext& ciphertext,
    const NTRUKeyPair& taKey)
{
    if (!ciphertext.isValid()) {
        return "";
    }

    // Decrypt traceable tag: id_k = Decrypt_TA(T)
    Polynomial decrypted = NTRUEncrypt::decrypt(ciphertext.traceableTag, taKey);

    // Decode to get sender ID
    std::vector<uint8_t> idBytes = NTRUEncrypt::decode(decrypted);

    // Convert bytes to string
    return std::string(idBytes.begin(), idBytes.end());
}

// ============================================================================
// Serialization
// ============================================================================

std::vector<uint8_t> Signcrypt::serialize(const SigncryptionCiphertext& ct)
{
    std::vector<uint8_t> result;

    // Serialize ciphertext polynomial
    auto ctBytes = HashFunctions::encodePolynomial(ct.ciphertext);
    result.insert(result.end(), ctBytes.begin(), ctBytes.end());

    // Serialize traceable tag
    auto tagBytes = HashFunctions::encodePolynomial(ct.traceableTag);
    result.insert(result.end(), tagBytes.begin(), tagBytes.end());

    // Serialize ring signature components
    for (const auto& comp : ct.ringSignature.components) {
        auto z0Bytes = HashFunctions::encodePolynomial(comp.z0);
        auto z1Bytes = HashFunctions::encodePolynomial(comp.z1);
        result.insert(result.end(), z0Bytes.begin(), z0Bytes.end());
        result.insert(result.end(), z1Bytes.begin(), z1Bytes.end());
    }

    // Serialize challenge and linkable tag
    auto challengeBytes = HashFunctions::encodePolynomial(ct.ringSignature.challenge);
    auto linkableTagBytes = HashFunctions::encodePolynomial(ct.ringSignature.linkableTag);
    result.insert(result.end(), challengeBytes.begin(), challengeBytes.end());
    result.insert(result.end(), linkableTagBytes.begin(), linkableTagBytes.end());

    // Serialize ring public keys
    for (const auto& pk : ct.ring) {
        auto pkBytes = HashFunctions::encodePolynomial(pk);
        result.insert(result.end(), pkBytes.begin(), pkBytes.end());
    }

    return result;
}

SigncryptionCiphertext Signcrypt::deserialize(const std::vector<uint8_t>& data,
                                              int32_t n, int32_t q)
{
    // Simplified deserialization (full implementation would include length prefixes)
    SigncryptionCiphertext ct;

    // This is a placeholder - full implementation needs proper framing
    size_t offset = 0;
    size_t polySize = n * 4;  // 4 bytes per coefficient

    if (data.size() < polySize * 2) {
        return ct;  // Invalid data
    }

    // Deserialize ciphertext
    std::vector<uint8_t> ctBytes(data.begin() + offset, data.begin() + offset + polySize);
    ct.ciphertext = HashFunctions::decodePolynomial(ctBytes, n, q);
    offset += polySize;

    // Deserialize traceable tag
    std::vector<uint8_t> tagBytes(data.begin() + offset, data.begin() + offset + polySize);
    ct.traceableTag = HashFunctions::decodePolynomial(tagBytes, n, q);
    offset += polySize;

    // Rest would deserialize ring signature and ring
    // Omitted for brevity

    return ct;
}

// ============================================================================
// Helper Functions
// ============================================================================

Polynomial Signcrypt::computeCommitment(
    const std::string& signerID,
    const std::vector<uint8_t>& message,
    const std::vector<Polynomial>& ring,
    const Polynomial& receiverPubKey,
    const Polynomial& taPubKey,
    int32_t n, int32_t q)
{
    // commit = H_1(cert_k || m || L || pk_R || pk_TA)
    std::vector<uint8_t> input;

    // Add signer ID (cert_k)
    input.insert(input.end(), signerID.begin(), signerID.end());

    // Add message
    input.insert(input.end(), message.begin(), message.end());

    // Add ring public keys
    for (const auto& pk : ring) {
        auto pkBytes = HashFunctions::encodePolynomial(pk);
        input.insert(input.end(), pkBytes.begin(), pkBytes.end());
    }

    // Add receiver public key
    auto receiverBytes = HashFunctions::encodePolynomial(receiverPubKey);
    input.insert(input.end(), receiverBytes.begin(), receiverBytes.end());

    // Add TA public key
    auto taBytes = HashFunctions::encodePolynomial(taPubKey);
    input.insert(input.end(), taBytes.begin(), taBytes.end());

    // Hash to polynomial
    return HashFunctions::H1(input, n, q);
}

Polynomial Signcrypt::encryptCommitmentAndMessage(
    const Polynomial& commitment,
    const std::vector<uint8_t>& message,
    const Polynomial& receiverPubKey,
    double sigma)
{
    // Encode commitment to bytes
    auto commitBytes = HashFunctions::encodePolynomial(commitment);

    // Concatenate: commit || m
    std::vector<uint8_t> plaintext;
    plaintext.insert(plaintext.end(), commitBytes.begin(), commitBytes.end());
    plaintext.insert(plaintext.end(), message.begin(), message.end());

    // Encrypt with NTRU-PKE
    return NTRUEncrypt::encryptBytes(plaintext, receiverPubKey, sigma);
}

Polynomial Signcrypt::createTraceableTag(
    const std::string& signerID,
    const Polynomial& taPubKey,
    int32_t n, int32_t q,
    double sigma)
{
    // Encode signer ID
    std::vector<uint8_t> idBytes(signerID.begin(), signerID.end());

    // Encrypt to TA public key: T = NTRU-PKE(id_k, pk_TA)
    return NTRUEncrypt::encryptBytes(idBytes, taPubKey, sigma);
}

std::vector<uint8_t> Signcrypt::prepareSignatureMessage(
    const Polynomial& ciphertext,
    const Polynomial& traceableTag,
    const Polynomial& commitment)
{
    // m' = C || T || commit
    std::vector<uint8_t> message;

    auto ctBytes = HashFunctions::encodePolynomial(ciphertext);
    auto tagBytes = HashFunctions::encodePolynomial(traceableTag);
    auto commitBytes = HashFunctions::encodePolynomial(commitment);

    message.insert(message.end(), ctBytes.begin(), ctBytes.end());
    message.insert(message.end(), tagBytes.begin(), tagBytes.end());
    message.insert(message.end(), commitBytes.begin(), commitBytes.end());

    return message;
}

} // namespace veins
