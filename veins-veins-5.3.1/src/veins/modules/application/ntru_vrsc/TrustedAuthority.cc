//
// NTRU-VRSC: TrustedAuthority implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "veins/modules/application/ntru_vrsc/TrustedAuthority.h"
#include <fstream>

using namespace veins;

Define_Module(veins::TrustedAuthority);

// ============================================================================
// Initialization
// ============================================================================

void TrustedAuthority::initialize(int stage)
{
    cSimpleModule::initialize(stage);

    if (stage == 0) {
        // Read parameters
        ntruN = par("ntruN");
        ntruQ = par("ntruQ");
        ntruSigma = par("ntruSigma");
        enableTracing = par("enableTracing");
        logTraces = par("logTraces");
        logFilename = par("logFilename").stdstringValue();

        // Initialize statistics
        vehicleRegisteredSignal = registerSignal("vehicleRegistered");
        tracePerformedSignal = registerSignal("tracePerformed");

        vehiclesRegistered = 0;
        tracesPerformed = 0;
        traceFailures = 0;

        EV_INFO << "Trusted Authority initializing..." << std::endl;
    }
    else if (stage == 1) {
        // Generate TA keypair
        initializeTACrypto();

        // Export public key for vehicles
        exportTAPublicKey();
    }
}

void TrustedAuthority::initializeTACrypto()
{
    EV_INFO << "Generating TA NTRU keypair..." << std::endl;

    // Set up NTRU parameters
    if (ntruN == 512) {
        params = NTRUParams::Level1();
    }
    else if (ntruN == 1024) {
        params = NTRUParams::Level3();
    }
    else {
        params = NTRUParams::Toy();
    }

    params.n = ntruN;
    params.q = ntruQ;
    params.sigma = ntruSigma;

    // Generate TA keypair
    try {
        taKeys = NTRUKeyGen::generate(params);
        EV_INFO << "TA keypair generated successfully" << std::endl;
        EV_INFO << "TA public key h_TA has " << taKeys.h.degree() << " coefficients" << std::endl;
    }
    catch (const std::exception& e) {
        EV_ERROR << "Failed to generate TA keypair: " << e.what() << std::endl;
        error("TA key generation failed");
    }
}

void TrustedAuthority::exportTAPublicKey()
{
    // In real deployment, publish TA public key via secure channel
    // For simulation, it's accessible via getTAPublicKey() method

    EV_INFO << "TA public key is available for distribution" << std::endl;
}

void TrustedAuthority::finish()
{
    cSimpleModule::finish();

    // Save trace log
    if (logTraces && !traceLog.empty()) {
        saveTraceLog();
    }

    // Record statistics
    recordScalar("vehiclesRegistered", vehiclesRegistered);
    recordScalar("tracesPerformed", tracesPerformed);
    recordScalar("traceFailures", traceFailures);
}

void TrustedAuthority::handleMessage(cMessage* msg)
{
    // TA is passive module, doesn't handle network messages directly
    // Vehicles call TA methods via direct method invocation
    delete msg;
}

// ============================================================================
// Vehicle Registration
// ============================================================================

void TrustedAuthority::registerVehicle(const std::string& vehicleId, const Polynomial& publicKey)
{
    EV_INFO << "Registering vehicle: " << vehicleId << std::endl;

    VehicleRecord record;
    record.vehicleId = vehicleId;
    record.publicKey = publicKey;
    record.registrationTime = simTime();
    record.address = 0;  // Will be updated on first message

    vehicleRegistry.insert_or_assign(vehicleId, record);

    vehiclesRegistered++;
    emit(vehicleRegisteredSignal, 1L);

    EV_INFO << "Vehicle registered. Total vehicles: " << vehiclesRegistered << std::endl;
}

std::string TrustedAuthority::getVehicleId(LAddress::L2Type address) const
{
    auto it = addressToId.find(address);
    if (it != addressToId.end()) {
        return it->second;
    }
    return "";
}

Polynomial TrustedAuthority::getVehiclePublicKey(const std::string& vehicleId) const
{
    auto it = vehicleRegistry.find(vehicleId);
    if (it != vehicleRegistry.end()) {
        return it->second.publicKey;
    }
    return Polynomial(params.n, params.q);  // Return zero polynomial if not found
}

// ============================================================================
// Identity Tracing
// ============================================================================

std::string TrustedAuthority::traceSender(NtruVrscMessage* msg)
{
    if (!enableTracing) {
        EV_WARN << "Tracing is disabled" << std::endl;
        return "";
    }

    EV_INFO << "Tracing sender of message from " << msg->getSenderAddress() << std::endl;

    try {
        // Deserialize ciphertext
        SigncryptionCiphertext ct;

        // Deserialize traceable tag
        std::vector<uint8_t> tagBytes;
        std::string tagHex = msg->getTraceableTag();
        for (size_t i = 0; i + 1 < tagHex.length(); i += 2) {
            std::string byteStr = tagHex.substr(i, 2);
            uint8_t byte = static_cast<uint8_t>(std::strtoul(byteStr.c_str(), nullptr, 16));
            tagBytes.push_back(byte);
        }

        ct.traceableTag = HashFunctions::decodePolynomial(tagBytes, params.n, params.q);

        // Trace sender identity
        std::string vehicleId = Signcrypt::trace(ct, taKeys);

        if (!vehicleId.empty()) {
            EV_INFO << "Traced sender: " << vehicleId << std::endl;

            // Log trace operation
            TraceRecord record;
            record.traceTime = simTime();
            record.vehicleId = vehicleId;
            record.messageSource = msg->getSenderAddress();
            record.messageHash = msg->getMessageHash();

            traceLog.push_back(record);

            tracesPerformed++;
            emit(tracePerformedSignal, 1L);

            return vehicleId;
        }
        else {
            EV_WARN << "Failed to trace sender (decryption failed)" << std::endl;
            traceFailures++;
            return "";
        }
    }
    catch (const std::exception& e) {
        EV_ERROR << "Error during tracing: " << e.what() << std::endl;
        traceFailures++;
        return "";
    }
}

// ============================================================================
// Trace Log Management
// ============================================================================

void TrustedAuthority::saveTraceLog()
{
    EV_INFO << "Saving trace log to " << logFilename << std::endl;

    std::ofstream logFile(logFilename);
    if (!logFile.is_open()) {
        EV_ERROR << "Failed to open log file: " << logFilename << std::endl;
        return;
    }

    // Write header
    logFile << "Timestamp,VehicleID,MessageSource,MessageHash" << std::endl;

    // Write records
    for (const auto& record : traceLog) {
        logFile << record.traceTime << ","
                << record.vehicleId << ","
                << record.messageSource << ","
                << record.messageHash << std::endl;
    }

    logFile.close();
    EV_INFO << "Trace log saved (" << traceLog.size() << " entries)" << std::endl;
}
