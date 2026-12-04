//
// NTRU-VRSC Application Layer for Veins
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "veins/modules/application/ieee80211p/DemoBaseApplLayer.h"
#include "veins/modules/crypto/ntru_vrsc/NTRUKeyGen.h"
#include "veins/modules/crypto/ntru_vrsc/NTRUParams.h"
#include "veins/modules/crypto/ntru_vrsc/PolynomialRing.h"
#include "veins/modules/application/ntru_vrsc/messages/SecureBeacon_m.h"
#include <map>
#include <set>

namespace veins {

/**
 * @brief NTRU-VRSC安全通信应用层
 *
 * 实现基于NTRU的后量子安全车联网通信
 * 主要功能：
 * - 周期性发送安全信标消息
 * - 验证接收到的安全消息
 * - 生成追溯标签
 * - 记录性能统计
 */
class VEINS_API NTRUVRSCApp : public DemoBaseApplLayer {
public:
    void initialize(int stage) override;
    void finish() override;

protected:
    // 消息处理
    void onBSM(DemoSafetyMessage* bsm) override;
    void handleSelfMsg(cMessage* msg) override;
    void handlePositionUpdate(cObject* obj) override;

    // 签密功能
    void sendSecureBeacon();
    bool verifySecureBeacon(SecureBeacon* beacon);
    void learnPeer(SecureBeacon* beacon);

    // NTRU-VRSC相关
    void initializeCrypto();

private:
    // 定时器
    cMessage* beaconTimer = nullptr;

    // 密钥对
    NTRUParams params;
    NTRUKeyPair signKey;                 // Falcon 环签名密钥
    std::vector<uint8_t> receiverEncPk;  // 广播组 CTRU 公钥
    std::vector<uint8_t> receiverEncSk;  // 广播组 CTRU 私钥
    std::vector<uint8_t> seedK;          // 追溯种子
    std::vector<uint8_t> ppVer;          // 参数摘要
    std::set<uint32_t> neighborIds;      // 已发现的邻居 id8（MAC）

    // 参数
    int n = 512;
    int q = 12289;
    uint32_t currentEpoch = 0;

    // 统计计数
    long numSent = 0;
    long numReceived = 0;
    long numVerified = 0;
    long numFailed = 0;
    long numSeen = 0;       // any SecureBeacon received (including discovery/other recipients)
    long numAddressed = 0;  // signed beacons whose recipientId == myId
    uint32_t beaconSeq = 0;  // 每轮信标序号（所有单播接收者相同）
    bool seedFromTA = false;  // seed_k 是否由 TrustedAuthority 颁发

    // Failure attribution counters (verifySecureBeacon)
    long gateAddressing = 0;
    long gateNtru = 0;
    long gateRingArray = 0;
    long gateCert = 0;
    long gatePayload = 0;
    long gateSignerIndex = 0;
    long gateExceptionFresh = 0;
    long gateExceptionChain = 0;
    long gateExceptionBeta = 0;
    long gateExceptionChainClose = 0;
    long gateExceptionRingStruct = 0;
    long gateExceptionGcm = 0;
    long gateExceptionInvalid = 0;
    long gateExceptionOther = 0;

    simtime_t totalSigncryptTime;
    simtime_t totalUnsigncryptTime;

    // 信号
    simsignal_t signcryptTimeSignal;
    simsignal_t unsigncryptTimeSignal;
    simsignal_t beaconSentSignal;
    simsignal_t beaconReceivedSignal;
    simsignal_t verificationSuccessSignal;
    simsignal_t verificationFailedSignal;
};

} // namespace veins
