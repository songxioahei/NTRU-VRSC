//
// NTRU-VRSC: NtruVrscMessage - OMNeT++ message definition
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

import veins.modules.messages.BaseFrame1609_4;

namespace veins;

//
// NTRU-VRSC signcryption message
//
// Contains the complete signcryption ciphertext CT = (C, T, σ)
// transmitted over V2X wireless channel.
//
packet NtruVrscMessage extends BaseFrame1609_4 {
    // Ciphertext C = r·h_R + encode(commit || m) (mod q)
    string ciphertext;           // Hex-encoded NTRU ciphertext polynomial

    // Traceable tag T = r_tag·h_TA + encode(id_k) (mod q)
    string traceableTag;         // Hex-encoded encrypted sender identity

    // Ring signature σ = ((z_{i,0}, z_{i,1})_{i=1}^N, v, I)
    string ringSignatureZ0[];    // z_{i,0} components (hex-encoded)
    string ringSignatureZ1[];    // z_{i,1} components (hex-encoded)
    string ringSignatureChallenge; // Challenge v (hex-encoded)
    string ringSignatureLinkableTag; // Linkable tag I (hex-encoded)

    // Ring metadata
    string ringPublicKeys[];     // h_1, ..., h_N (hex-encoded)
    int ringSize;                // N = number of ring members

    // Receiver and TA public keys (for verification)
    string receiverPubKey;       // h_R (hex-encoded)
    string taPubKey;             // h_TA (hex-encoded)

    // NTRU parameters
    int ntruN;                   // Polynomial degree (512 or 1024)
    int ntruQ;                   // Modulus (typically 12289)

    // Performance measurement
    simtime_t signcryptTime;     // Time spent on signcryption (sender side)
    simtime_t unsigncryptTime;   // Time spent on unsigncryption (receiver side)

    // Message metadata
    int messageLength;           // Original plaintext length in bytes
    LAddress::L2Type senderAddress = -1;
    string messageHash;          // SHA-256 hash of plaintext (for verification)
}
