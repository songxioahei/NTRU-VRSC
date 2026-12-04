//
// NTRU-VRSC Application Layer Implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "NTRUVRSCApp.h"
#include "TrustedAuthorityV2.h"
#include "veins/modules/crypto/ntru_vrsc/ChainHashFunctions.h"
#include "veins/modules/crypto/ntru_vrsc/ChainSigncrypt.h"
#include "veins/modules/crypto/ntru_vrsc/CTRUWrapper.h"
#include "veins/modules/crypto/ntru_vrsc/KMAC256.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <stdexcept>

using namespace veins;

Define_Module(veins::NTRUVRSCApp);

namespace {

const std::vector<uint8_t>& masterKey()
{
    static const std::vector<uint8_t> key = []() {
        std::vector<uint8_t> k(32);
        for (size_t i = 0; i < 32; i++) {
            k[i] = static_cast<uint8_t>((i * 7 + 13) % 256);
        }
        return k;
    }();
    return key;
}

std::vector<uint8_t> paramDigest(const NTRUParams& p)
{
    std::vector<uint8_t> e(62, 0);
    e[0] = 1; // suite id
    e[1] = static_cast<uint8_t>(p.n >> 8);
    e[2] = static_cast<uint8_t>(p.n & 0xFF);
    e[3] = static_cast<uint8_t>(p.q >> 8);
    e[4] = static_cast<uint8_t>(p.q & 0xFF);
    const int32_t sigma = static_cast<int32_t>(p.s * 65536.0);
    const int64_t beta2 = p.betaSquared;
    std::memcpy(&e[5], &sigma, 4);
    std::memcpy(&e[9], &beta2, 8);
    return ComputeParamDigest(e);
}

std::vector<uint8_t> polyToBytes(const Polynomial& h)
{
    const int32_t n = h.degree();
    const int32_t q = h.modulus();
    std::vector<uint8_t> out(static_cast<size_t>(n) * 2);
    for (int32_t i = 0; i < n; i++) {
        const int32_t c = ((h[i] % q) + q) % q;
        out[2 * i] = static_cast<uint8_t>(c & 0xFF);
        out[2 * i + 1] = static_cast<uint8_t>((c >> 8) & 0xFF);
    }
    return out;
}

Polynomial bytesToPoly(const uint8_t* data, int32_t n, int32_t q)
{
    std::vector<int32_t> c(n);
    for (int32_t i = 0; i < n; i++) {
        c[i] = static_cast<int32_t>(data[2 * i]) |
               (static_cast<int32_t>(data[2 * i + 1]) << 8);
    }
    return Polynomial(c, q);
}

void appendU32(std::vector<uint8_t>& v, uint32_t x)
{
    v.push_back(static_cast<uint8_t>(x & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xFF));
}

void appendI32(std::vector<uint8_t>& v, int32_t x)
{
    appendU32(v, static_cast<uint32_t>(x));
}

void appendDouble(std::vector<uint8_t>& v, double d)
{
    uint64_t u = 0;
    std::memcpy(&u, &d, sizeof(u));
    for (int i = 0; i < 8; i++) {
        v.push_back(static_cast<uint8_t>((u >> (8 * i)) & 0xFF));
    }
}

std::vector<uint8_t> makePayload(uint32_t senderId, uint32_t signTs,
                                 double x, double y, double speed,
                                 double heading, int sequenceNumber)
{
    std::vector<uint8_t> p;
    appendU32(p, senderId);
    appendU32(p, signTs);
    appendDouble(p, x);
    appendDouble(p, y);
    appendDouble(p, speed);
    appendDouble(p, heading);
    appendI32(p, sequenceNumber);
    return p;
}

std::vector<uint8_t> makePayload(const SecureBeacon* b)
{
    return makePayload(b->getSenderId(), b->getSignTs(), b->getPositionX(),
                       b->getPositionY(), b->getSpeed(), b->getHeading(),
                       b->getSequenceNumber());
}

// Global (per-simulation) diagnostic samples for the final report.
std::vector<int64_t> g_dtSamples;
std::vector<long> g_ringSamples;
std::vector<long> g_wireSamples;

uint32_t readU32(const std::vector<uint8_t>& p, size_t off)
{
    return static_cast<uint32_t>(p[off]) |
           (static_cast<uint32_t>(p[off + 1]) << 8) |
           (static_cast<uint32_t>(p[off + 2]) << 16) |
           (static_cast<uint32_t>(p[off + 3]) << 24);
}

uint64_t readU64(const uint8_t* p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= static_cast<uint64_t>(p[i]) << (8 * i);
    }
    return v;
}

double readDouble(const std::vector<uint8_t>& p, size_t off)
{
    uint64_t u = 0;
    for (int i = 0; i < 8; i++) {
        u |= static_cast<uint64_t>(p[off + i]) << (8 * i);
    }
    double d = 0;
    std::memcpy(&d, &u, sizeof(d));
    return d;
}

std::string fmtDouble(double d)
{
    std::ostringstream os;
    os << std::setprecision(17) << d;
    return os.str();
}

// Returns "" if payloads are byte-identical; otherwise the first differing field.
std::string payloadDiff(const std::vector<uint8_t>& got, const std::vector<uint8_t>& exp)
{
    if (got.size() != exp.size()) {
        return "size got=" + std::to_string(got.size()) + " exp=" + std::to_string(exp.size());
    }
    if (got == exp) return "";

    if (readU32(got, 0) != readU32(exp, 0)) {
        return "field=senderId got=" + std::to_string(readU32(got, 0)) +
               " exp=" + std::to_string(readU32(exp, 0));
    }
    if (readU32(got, 4) != readU32(exp, 4)) {
        return "field=signTs got=" + std::to_string(readU32(got, 4)) +
               " exp=" + std::to_string(readU32(exp, 4));
    }
    const char* names[] = {"x", "y", "speed", "heading"};
    for (int k = 0; k < 4; k++) {
        const size_t off = 8 + 8 * k;
        if (std::memcmp(got.data() + off, exp.data() + off, 8) != 0) {
            return std::string("field=") + names[k] +
                   " got=" + fmtDouble(readDouble(got, off)) +
                   " exp=" + fmtDouble(readDouble(exp, off));
        }
    }
    if (readU32(got, 40) != readU32(exp, 40)) {
        return "field=seq got=" + std::to_string(readU32(got, 40)) +
               " exp=" + std::to_string(readU32(exp, 40));
    }
    return "unknown byte diff";
}

} // namespace

void NTRUVRSCApp::initialize(int stage)
{
    DemoBaseApplLayer::initialize(stage);

    if (stage == 0) {
        signcryptTimeSignal = registerSignal("signcryptTime");
        unsigncryptTimeSignal = registerSignal("unsigncryptTime");
        beaconSentSignal = registerSignal("beaconSent");
        beaconReceivedSignal = registerSignal("beaconReceived");
        verificationSuccessSignal = registerSignal("verificationSuccess");
        verificationFailedSignal = registerSignal("verificationFailed");
    }
    else if (stage == 1) {
        // DemoBaseApplLayer sets myId (MAC address) in stage 1.
        initializeCrypto();

        beaconTimer = new cMessage("beaconTimer");
        scheduleAt(simTime() + uniform(0, beaconInterval), beaconTimer);

        EV_INFO << "NTRU-VRSC App initialized for vehicle " << myId << endl;
    }
}

void NTRUVRSCApp::initializeCrypto()
{
    params = NTRUParams::Level1();
    n = params.n;
    q = params.q;

    EV_INFO << "Generating Falcon-512 signing keypair..." << endl;
    signKey = NTRUKeyGen::generate(params);

    // Per-vehicle CTRU encryption keypair (unicast CT per neighbour).
    auto enc = CTRU_KEM::keygen();
    receiverEncPk = enc.first;
    receiverEncSk = enc.second;

    const std::string vehicleId = "Vehicle_" + std::to_string(myId);

    // Get seed_k from the Trusted Authority if it is instantiated; otherwise
    // fall back to the same deterministic master key.
    auto* ta = dynamic_cast<TrustedAuthority*>(
        getSimulation()->getSystemModule()->getSubmodule("ta"));
    seedFromTA = (ta != nullptr);
    if (ta != nullptr) {
        const std::vector<uint8_t> signBytes = polyToBytes(signKey.h);
        seedK = ta->registerVehicle(vehicleId, static_cast<uint64_t>(myId),
                                    signBytes, receiverEncPk);
        EV_INFO << "seed_k/keys registered with TrustedAuthority for " << vehicleId << endl;
    }
    else {
        std::vector<uint8_t> idBytes(vehicleId.begin(), vehicleId.end());
        seedK = KMAC256::compute(masterKey(), idBytes, 32, "SEED");
    }

    ppVer = paramDigest(params);

    EV_INFO << "Crypto initialized: sign degree=" << signKey.h.degree()
            << ", enc pk=" << receiverEncPk.size()
            << " B, seed_k=" << seedK.size() << " B" << endl;
}

void NTRUVRSCApp::learnPeer(SecureBeacon* beacon)
{
    // Only the 8-byte id is learned from the beacon; public keys come from
    // the TA/RSU id8 -> key mapping.
    neighborIds.insert(beacon->getSenderId());
}

void NTRUVRSCApp::sendSecureBeacon()
{
    const uint32_t ts = static_cast<uint32_t>(simTime().dbl() * 1000.0);
    const int seq = static_cast<int>(beaconSeq++);
    const std::vector<uint8_t> payload = makePayload(
        myId, ts, curPosition.x, curPosition.y, curSpeed.length(),
        atan2(curSpeed.y, curSpeed.x), seq);

    auto* ta = dynamic_cast<TrustedAuthority*>(
        getSimulation()->getSystemModule()->getSubmodule("ta"));
    const size_t keyBytes = static_cast<size_t>(n) * 2;

    // Ring ids + public keys: self first, then known neighbours. The keys
    // come from the TA/RSU id8 -> key mapping, not from the beacon.
    std::vector<Polynomial> ring;
    std::vector<uint64_t> ringIds;
    ring.push_back(signKey.h);
    ringIds.push_back(static_cast<uint64_t>(myId));
    for (uint32_t nid : neighborIds) {
        if (ring.size() >= 5 || ta == nullptr) break;
        const std::vector<uint8_t> kb = ta->getSignPubKey(nid);
        if (kb.size() != keyBytes) continue;
        ring.push_back(bytesToPoly(kb.data(), n, q));
        ringIds.push_back(static_cast<uint64_t>(nid));
    }

    auto makeBaseBeacon = [&](uint32_t recipientId, bool signedBeacon) {
        auto b = new SecureBeacon();
        b->setSenderId(myId);
        b->setTimestamp(simTime());
        b->setPositionX(curPosition.x);
        b->setPositionY(curPosition.y);
        b->setSpeed(curSpeed.length());
        b->setHeading(atan2(curSpeed.y, curSpeed.x));
        b->setSequenceNumber(seq);
        b->setSignTs(ts);
        b->setEpoch(ts / 300000);  // 300 s epoch, ts in ms
        b->setRecipientId(recipientId);
        b->setNtruN(n);
        b->setIsSigned(signedBeacon);
        return b;
    };

    constexpr size_t MAX_RECIPIENTS = 5;
    size_t recipients = 0;
    bool sentAny = false;

    // Rotate the recipient window each beacon so that all neighbours are
    // covered over time (same packet count / load as a fixed window).
    std::vector<uint32_t> ids(neighborIds.begin(), neighborIds.end());
    const size_t start = ids.empty() ? 0 : static_cast<size_t>(seq) % ids.size();

    for (size_t k = 0; k < ids.size() && recipients < MAX_RECIPIENTS; k++) {
        const uint32_t nid = ids[(start + k) % ids.size()];
        const std::vector<uint8_t> recipientEncPk =
            (ta == nullptr) ? std::vector<uint8_t>() : ta->getEncPubKey(nid);
        if (recipientEncPk.size() != CTRU_KEM::PK_BYTES) continue;

        auto t0 = std::chrono::high_resolution_clock::now();
        SigncryptionCiphertext ct = Signcrypt::signcrypt(
            payload, ring, ringIds, 0, signKey, seedK, recipientEncPk,
            ts, 1, ppVer, params);
        std::vector<uint8_t> wire = Signcrypt::serialize(ct);
        auto t1 = std::chrono::high_resolution_clock::now();
        const double signMs = std::chrono::duration<double, std::milli>(t1 - t0).count();

        auto b = makeBaseBeacon(nid, true);
        b->setRingMembers(static_cast<int>(ring.size()));
        b->setCtWireArraySize(wire.size());
        for (size_t i = 0; i < wire.size(); i++) {
            b->setCtWire(i, wire[i]);
        }
        for (size_t i = 0; i < 32; i++) {
            b->setTraceTag(i, ct.T[33 + i]);
        }

        populateWSM(b);
        const int64_t bitLen = static_cast<int64_t>(wire.size() + 80) * 8;
        b->setBitLength(bitLen);
        EV_INFO << "DIAG send to=" << nid << " ring=" << ring.size()
                << " wire=" << wire.size() << " bitlen=" << bitLen
                << " seq=" << seq << "\n";

        emit(signcryptTimeSignal, simtime_t(signMs / 1000.0));
        totalSigncryptTime += simtime_t(signMs / 1000.0);
        sendDown(b);
        numSent++;
        sentAny = true;
        recipients++;
        emit(beaconSentSignal, 1L);

        EV_INFO << "Sent secure beacon #" << numSent << " to " << nid
                << " (ring=" << ring.size() << ", ct=" << wire.size()
                << " B, signcrypt=" << signMs << " ms)" << endl;
    }

    if (!sentAny) {
        // Discovery beacon: no ciphertext and no public keys; receivers learn
        // the sender id and resolve keys through the TA/RSU mapping.
        auto b = makeBaseBeacon(0, false);
        b->setRingMembers(0);
        b->setCtWireArraySize(0);
        populateWSM(b);
        b->setBitLength(static_cast<int64_t>(80) * 8);
        sendDown(b);
        numSent++;
        emit(beaconSentSignal, 1L);
        EV_INFO << "Sent discovery beacon #" << numSent << " at " << simTime() << endl;
    }
}

bool NTRUVRSCApp::verifySecureBeacon(SecureBeacon* beacon)
{
    try {
        if (!beacon->isSigned() || beacon->getRecipientId() != static_cast<uint32_t>(myId)) {
            gateAddressing++;
            EV_WARN << "GATE=addressing\n";
            return false;
        }
        if (beacon->getNtruN() != n) {
            gateNtru++;
            EV_WARN << "GATE=ntrun ntruN=" << beacon->getNtruN() << " n=" << n << "\n";
            return false;
        }

        const int members = beacon->getRingMembers();
        const size_t keyBytes = static_cast<size_t>(n) * 2;
        if (members <= 0) {
            gateRingArray++;
            EV_WARN << "GATE=ring_array members=" << members << "\n";
            return false;
        }

        std::vector<uint8_t> wire(beacon->getCtWireArraySize());
        for (size_t i = 0; i < wire.size(); i++) {
            wire[i] = beacon->getCtWire(i);
        }

        const size_t idsBytes = static_cast<size_t>(members) * 8;
        if (wire.size() < idsBytes) {
            gateRingArray++;
            EV_WARN << "GATE=ring_array wire=" << wire.size()
                    << " idsBytes=" << idsBytes << "\n";
            return false;
        }

        auto* ta = dynamic_cast<TrustedAuthority*>(
            getSimulation()->getSystemModule()->getSubmodule("ta"));
        std::vector<Polynomial> ring;
        ring.reserve(members);
        for (int m = 0; m < members; m++) {
            const uint64_t id8 = readU64(wire.data() + wire.size() - idsBytes + 8 * m);
            std::vector<uint8_t> kb = (ta == nullptr)
                ? std::vector<uint8_t>() : ta->getSignPubKey(id8);
            if (kb.size() != keyBytes) {
                gateCert++;
                EV_WARN << "GATE=cert id8=" << id8 << "\n";
                return false;
            }
            ring.push_back(bytesToPoly(kb.data(), n, q));
        }

        auto t0 = std::chrono::high_resolution_clock::now();
        SigncryptionCiphertext ct = Signcrypt::deserialize(wire, ring, ppVer, 1);
        const uint32_t now = static_cast<uint32_t>(simTime().dbl() * 1000.0);
        const int64_t dt = static_cast<int64_t>(now) - static_cast<int64_t>(ct.timestamp);
        EV_INFO << "DIAG dt=" << dt << " now=" << now << " ts=" << ct.timestamp
                << " ring=" << ring.size() << " wire=" << wire.size()
                << " signer=" << beacon->getSenderId()
                << " seq=" << beacon->getSequenceNumber() << "\n";
        g_dtSamples.push_back(dt);
        g_ringSamples.push_back(static_cast<long>(ring.size()));
        g_wireSamples.push_back(static_cast<long>(wire.size()));
        auto result = Signcrypt::unsigncrypt(ct, receiverEncSk, now, params);
        auto t1 = std::chrono::high_resolution_clock::now();
        const double verifyMs = std::chrono::duration<double, std::milli>(t1 - t0).count();

        emit(unsigncryptTimeSignal, simtime_t(verifyMs / 1000.0));
        totalUnsigncryptTime += simtime_t(verifyMs / 1000.0);

        const std::vector<uint8_t> expected = makePayload(beacon);
        if (result.first != expected) {
            gatePayload++;
            EV_WARN << "GATE=payload " << payloadDiff(result.first, expected) << "\n";
            return false;
        }
        if (result.second >= ring.size()) {
            gateSignerIndex++;
            EV_WARN << "GATE=signer_index idx=" << result.second
                    << " ring=" << ring.size() << "\n";
            return false;
        }

        neighborIds.insert(beacon->getSenderId());

        // Ask the Trusted Authority to trace at most one CT per epoch.
        if (ta != nullptr) {
            const std::string traced =
                ta->traceOncePerEpoch(ct, "RSU_Operator", "epoch sampling");
            if (!traced.empty()) {
                EV_INFO << "TA traced epoch " << (ct.timestamp / 300000)
                        << " to " << traced << endl;
            }
        }

        return true;
    }
    catch (const std::exception& e) {
        const std::string msg = e.what();
        if (msg.find("Timestamp") != std::string::npos) {
            gateExceptionFresh++;
        }
        else if (msg.find("Ring signature") != std::string::npos) {
            gateExceptionChain++;
            const int f = ChainRingSignature::lastFailure;
            if (f == 2) {
                gateExceptionBeta++;
            }
            else if (f == 3) {
                gateExceptionChainClose++;
            }
            else {
                gateExceptionRingStruct++;
            }
        }
        else if (msg.find("Authentication tag") != std::string::npos) {
            gateExceptionGcm++;
        }
        else if (msg.find("Invalid ciphertext") != std::string::npos) {
            gateExceptionInvalid++;
        }
        else {
            gateExceptionOther++;
        }
        EV_WARN << "GATE=exception msg=" << msg
                << " ringfail=" << ChainRingSignature::lastFailure << "\n";
        return false;
    }
}

void NTRUVRSCApp::onBSM(DemoSafetyMessage* bsm)
{
    if (SecureBeacon* beacon = dynamic_cast<SecureBeacon*>(bsm)) {
        numSeen++;
        // Every beacon carries the sender's public keys; learn them even if
        // this packet is not addressed to us.
        learnPeer(beacon);

        if (beacon->isSigned() && beacon->getRecipientId() == static_cast<uint32_t>(myId)) {
            numAddressed++;
            numReceived++;
            emit(beaconReceivedSignal, 1L);

            EV_INFO << "Received secure beacon from " << beacon->getSenderId()
                    << " seq=" << beacon->getSequenceNumber() << endl;

            bool verified = verifySecureBeacon(beacon);
            if (verified) {
                numVerified++;
                emit(verificationSuccessSignal, 1L);
                EV_INFO << "  ✓ Verification SUCCESS" << endl;
            }
            else {
                numFailed++;
                emit(verificationFailedSignal, 1L);
                EV_WARN << "  ✗ Verification FAILED" << endl;
            }
        }
    }

    DemoBaseApplLayer::onBSM(bsm);
}

void NTRUVRSCApp::handleSelfMsg(cMessage* msg)
{
    if (msg == beaconTimer) {
        sendSecureBeacon();
        scheduleAt(simTime() + beaconInterval, beaconTimer);
    }
    else {
        DemoBaseApplLayer::handleSelfMsg(msg);
    }
}

void NTRUVRSCApp::handlePositionUpdate(cObject* obj)
{
    DemoBaseApplLayer::handlePositionUpdate(obj);
}

void NTRUVRSCApp::finish()
{
    DemoBaseApplLayer::finish();

    recordScalar("beaconsSent", numSent);
    recordScalar("beaconsReceived", numReceived);
    recordScalar("beaconsVerified", numVerified);
    recordScalar("beaconsFailed", numFailed);
    recordScalar("seedFromTA", seedFromTA ? 1L : 0L);
    recordScalar("seen", numSeen);
    recordScalar("addressed", numAddressed);
    recordScalar("gate_addressing", gateAddressing);
    recordScalar("gate_ntru", gateNtru);
    recordScalar("gate_ring_array", gateRingArray);
    recordScalar("gate_cert", gateCert);
    recordScalar("gate_payload", gatePayload);
    recordScalar("gate_signer_index", gateSignerIndex);
    recordScalar("gate_exception_fresh", gateExceptionFresh);
    recordScalar("gate_exception_chain", gateExceptionChain);
    recordScalar("gate_exception_beta", gateExceptionBeta);
    recordScalar("gate_exception_chain_close", gateExceptionChainClose);
    recordScalar("gate_exception_ring_struct", gateExceptionRingStruct);
    recordScalar("gate_exception_gcm", gateExceptionGcm);
    recordScalar("gate_exception_invalid", gateExceptionInvalid);
    recordScalar("gate_exception_other", gateExceptionOther);

    // Global sample percentiles (all vehicles; identical value in each .sca).
    auto percentileI64 = [](std::vector<int64_t> v, double p) -> int64_t {
        if (v.empty()) return 0;
        std::sort(v.begin(), v.end());
        const size_t idx = static_cast<size_t>(p * (v.size() - 1));
        return v[idx];
    };
    auto percentileLong = [](std::vector<long> v, double p) -> long {
        if (v.empty()) return 0;
        std::sort(v.begin(), v.end());
        const size_t idx = static_cast<size_t>(p * (v.size() - 1));
        return v[idx];
    };
    recordScalar("dt_p50_ms", percentileI64(g_dtSamples, 0.50));
    recordScalar("dt_p95_ms", percentileI64(g_dtSamples, 0.95));
    recordScalar("dt_max_ms", percentileI64(g_dtSamples, 1.0));
    recordScalar("dt_gt150_count", static_cast<long>(std::count_if(
        g_dtSamples.begin(), g_dtSamples.end(), [](int64_t d) { return d > 150; })));
    recordScalar("ring_p50", percentileLong(g_ringSamples, 0.50));
    recordScalar("ring_max", percentileLong(g_ringSamples, 1.0));
    recordScalar("wire_p50_bytes", percentileLong(g_wireSamples, 0.50));
    recordScalar("wire_p95_bytes", percentileLong(g_wireSamples, 0.95));
    recordScalar("wire_max_bytes", percentileLong(g_wireSamples, 1.0));

    if (numReceived > 0) {
        recordScalar("verificationRate", static_cast<double>(numVerified) / numReceived);
    }
    if (numSent > 0) {
        recordScalar("avgSigncryptTime", SIMTIME_DBL(totalSigncryptTime / numSent));
    }
    if (numReceived > 0) {
        recordScalar("avgUnsigncryptTime", SIMTIME_DBL(totalUnsigncryptTime / numReceived));
    }

    EV_INFO << "===========================================" << endl;
    EV_INFO << "NTRU-VRSC Statistics for Vehicle " << myId << endl;
    EV_INFO << "===========================================" << endl;
    EV_INFO << "Beacons sent:       " << numSent << endl;
    EV_INFO << "Beacons received:   " << numReceived << endl;
    EV_INFO << "Beacons verified:   " << numVerified << endl;
    EV_INFO << "Beacons failed:     " << numFailed << endl;
    EV_INFO << "Seed source:        " << (seedFromTA ? "TrustedAuthority" : "local") << endl;
    EV_INFO << "DIAG GATES seen=" << numSeen << " addressed=" << numAddressed
            << " addressing=" << gateAddressing << " ntru=" << gateNtru
            << " ring_array=" << gateRingArray << " cert=" << gateCert
            << " payload=" << gatePayload
            << " signer_index=" << gateSignerIndex << " fresh=" << gateExceptionFresh
            << " chain=" << gateExceptionChain << " beta=" << gateExceptionBeta
            << " chain_close=" << gateExceptionChainClose
            << " ring_struct=" << gateExceptionRingStruct
            << " gcm=" << gateExceptionGcm << " invalid=" << gateExceptionInvalid
            << " other=" << gateExceptionOther << endl;
    if (numReceived > 0) {
        EV_INFO << "Verification rate:  " << (100.0 * numVerified / numReceived) << "%" << endl;
    }
    if (numSent > 0) {
        EV_INFO << "Avg signcrypt time: " << (totalSigncryptTime / numSent) << "s" << endl;
    }
    if (numReceived > 0) {
        EV_INFO << "Avg unsigncrypt:    " << (totalUnsigncryptTime / numReceived) << "s" << endl;
    }
    EV_INFO << "===========================================" << endl;
}
