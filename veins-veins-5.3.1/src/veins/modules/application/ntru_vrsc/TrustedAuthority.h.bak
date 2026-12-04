//
// NTRU-VRSC: TrustedAuthority - TA module for identity tracing
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "veins/veins.h"
#include <omnetpp.h>
#include "veins/modules/application/ntru_vrsc/NtruVrscMessage_m.h"
#include "veins/modules/crypto/ntru_vrsc/Signcrypt.h"
#include "veins/modules/crypto/ntru_vrsc/NTRUKeyGen.h"
#include "veins/modules/crypto/ntru_vrsc/NTRUParams.h"
#include <map>
#include <string>

using namespace omnetpp;

namespace veins {

/**
 * @brief Trusted Authority (TA) module
 *
 * The TA performs the following functions:
 * 1. Key distribution: Generates and distributes TA public key to all vehicles
 * 2. Registration: Maintains registry of vehicle IDs → public keys
 * 3. Tracing: Decrypts traceable tags to reveal sender identity
 * 4. Auditing: Logs all tracing operations for accountability
 *
 * Security properties:
 * - TA knows master keypair (f_TA, g_TA, F_TA, G_TA, h_TA)
 * - Only TA can decrypt traceable tags T
 * - TA cannot forge signatures (does not know vehicle private keys)
 * - Tracing is logged and auditable
 */
class VEINS_API TrustedAuthority : public cSimpleModule {
public:
    void initialize(int stage) override;
    int numInitStages() const override { return 2; }
    void finish() override;
    void handleMessage(cMessage* msg) override;

    // Public API for vehicles
    Polynomial getTAPublicKey() const { return taKeys.h; }
    void registerVehicle(const std::string& vehicleId, const Polynomial& publicKey);
    std::string getVehicleId(LAddress::L2Type address) const;
    Polynomial getVehiclePublicKey(const std::string& vehicleId) const;

    // Tracing API
    std::string traceSender(NtruVrscMessage* msg);

protected:
    // TA cryptographic state
    NTRUKeyPair taKeys;          // TA's NTRU keypair
    NTRUParams params;           // NTRU parameters

    // Vehicle registry
    struct VehicleRecord {
        std::string vehicleId;
        Polynomial publicKey;
        simtime_t registrationTime;
        LAddress::L2Type address;
    };
    std::map<std::string, VehicleRecord> vehicleRegistry;
    std::map<LAddress::L2Type, std::string> addressToId;

    // Tracing log
    struct TraceRecord {
        simtime_t traceTime;
        std::string vehicleId;
        LAddress::L2Type messageSource;
        std::string messageHash;
    };
    std::vector<TraceRecord> traceLog;

    // Configuration
    int ntruN;
    int ntruQ;
    double ntruSigma;
    bool enableTracing;
    bool logTraces;
    std::string logFilename;

    // Statistics
    simsignal_t vehicleRegisteredSignal;
    simsignal_t tracePerformedSignal;
    uint32_t vehiclesRegistered;
    uint32_t tracesPerformed;
    uint32_t traceFailures;

    // Helper methods
    void initializeTACrypto();
    void exportTAPublicKey();
    void saveTraceLog();
};

} // namespace veins
