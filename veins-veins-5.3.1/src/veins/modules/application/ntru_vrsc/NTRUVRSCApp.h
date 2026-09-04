//
// NTRU-VRSC Application Layer for Veins
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "veins/modules/application/ieee80211p/DemoBaseApplLayer.h"
// SIMULATION MODE: 暂时注释掉加密库，稍后集成
// #include "veins/modules/crypto/ntru_vrsc/CTRUWrapper.h"
// #include "veins/modules/crypto/ntru_vrsc/KMAC256.h"
// #include "veins/modules/crypto/ntru_vrsc/AEAD.h"
#include "veins/modules/application/ntru_vrsc/messages/SecureBeacon_m.h"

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

    // NTRU-VRSC相关
    void initializeCrypto();
    std::vector<uint8_t> generateTraceTag(uint32_t epoch);

private:
    // 定时器
    cMessage* beaconTimer = nullptr;

    // 密钥对
    std::vector<uint8_t> publicKey;
    std::vector<uint8_t> secretKey;
    std::vector<uint8_t> seedK;  // 追溯种子

    // 参数
    int n = 512;
    int q = 12289;
    uint32_t currentEpoch = 0;

    // 统计计数
    long numSent = 0;
    long numReceived = 0;
    long numVerified = 0;
    long numFailed = 0;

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
