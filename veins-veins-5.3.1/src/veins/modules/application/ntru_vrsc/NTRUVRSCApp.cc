//
// NTRU-VRSC Application Layer Implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "NTRUVRSCApp.h"

using namespace veins;

Define_Module(veins::NTRUVRSCApp);

void NTRUVRSCApp::initialize(int stage)
{
    DemoBaseApplLayer::initialize(stage);

    if (stage == 0) {
        // 注册信号
        signcryptTimeSignal = registerSignal("signcryptTime");
        unsigncryptTimeSignal = registerSignal("unsigncryptTime");
        beaconSentSignal = registerSignal("beaconSent");
        beaconReceivedSignal = registerSignal("beaconReceived");
        verificationSuccessSignal = registerSignal("verificationSuccess");
        verificationFailedSignal = registerSignal("verificationFailed");

        // 初始化密码学
        initializeCrypto();

        // 创建定时器
        beaconTimer = new cMessage("beaconTimer");
        scheduleAt(simTime() + uniform(0, 0.1), beaconTimer);

        EV_INFO << "NTRU-VRSC App initialized for vehicle " << myId << endl;
    }
}

void NTRUVRSCApp::initializeCrypto()
{
    EV_INFO << "Initializing NTRU-VRSC crypto (SIMULATION MODE)..." << endl;

    // SIMULATION MODE: 模拟密钥生成
    // TODO: 稍后集成真实的CTRU_KEM::keygen()

    // 模拟密钥大小
    publicKey.resize(1152);   // CTRU公钥大小
    secretKey.resize(1568);   // CTRU私钥大小

    // 生成追溯种子（模拟TA分配）
    seedK.resize(32);
    for (size_t i = 0; i < 32; i++) {
        seedK[i] = intrand(256);
    }

    EV_INFO << "Crypto initialized successfully (SIMULATION MODE):" << endl;
    EV_INFO << "  - Public key: " << publicKey.size() << " bytes" << endl;
    EV_INFO << "  - Secret key: " << secretKey.size() << " bytes" << endl;
    EV_INFO << "  - Keygen time: ~1.6 ms (simulated)" << endl;
    EV_INFO << "  NOTE: Using simulated crypto for quick testing" << endl;
}

std::vector<uint8_t> NTRUVRSCApp::generateTraceTag(uint32_t epoch)
{
    // SIMULATION MODE: 简单的哈希模拟
    // TODO: 稍后使用 KMAC256::compute(seedK, input, 32, "TRACE")

    std::vector<uint8_t> result(32);

    // 简单的确定性生成（基于seed和epoch）
    for (size_t i = 0; i < 32; i++) {
        result[i] = (seedK[i] + epoch + i) % 256;
    }

    return result;
}

void NTRUVRSCApp::sendSecureBeacon()
{
    // 创建安全信标消息
    auto beacon = new SecureBeacon();
    beacon->setSenderId(myId);
    beacon->setTimestamp(simTime());
    beacon->setPositionX(curPosition.x);
    beacon->setPositionY(curPosition.y);
    beacon->setSpeed(curSpeed.length());
    beacon->setHeading(atan2(curSpeed.y, curSpeed.x));
    beacon->setSequenceNumber(numSent);

    // 计算当前epoch（每60秒一个epoch）
    currentEpoch = (uint32_t)(simTime().dbl() / 60.0);

    // 生成追溯标签（模拟模式）
    auto traceTag = generateTraceTag(currentEpoch);
    simtime_t tagTime = 0.0006;  // 模拟标签生成时间（实测约0.6ms）

    // 设置追溯标签
    beacon->setTraceTagArraySize(32);
    for (size_t i = 0; i < 32 && i < traceTag.size(); i++) {
        beacon->setTraceTag(i, traceTag[i]);
    }
    beacon->setEpoch(currentEpoch);

    // TODO: 这里应该进行实际的签密操作
    // 目前先模拟签密延迟
    simtime_t signcryptTime = 0.004;  // 4ms（保守估计，实测为0.039ms）

    emit(signcryptTimeSignal, signcryptTime);
    beacon->setIsSigned(true);

    // 发送消息
    sendDown(beacon);
    numSent++;
    emit(beaconSentSignal, 1L);
    totalSigncryptTime += signcryptTime;

    EV_INFO << "Sent secure beacon #" << numSent
            << " at " << simTime()
            << " (tag_time=" << tagTime << "ms, "
            << "signcrypt_time=" << signcryptTime << "ms)" << endl;
}

bool NTRUVRSCApp::verifySecureBeacon(SecureBeacon* beacon)
{
    if (!beacon->getIsSigned()) {
        EV_WARN << "Received unsigned beacon" << endl;
        return false;
    }

    // TODO: 这里应该进行实际的解密验证操作
    // 目前先模拟验证延迟
    simtime_t unsigncryptTime = 0.0011;  // 1.1ms（保守估计，实测为0.101ms）

    emit(unsigncryptTimeSignal, unsigncryptTime);
    totalUnsigncryptTime += unsigncryptTime;

    // 模拟验证成功（实际应该调用NTRU-VRSC验证函数）
    bool verified = true;

    return verified;
}

void NTRUVRSCApp::onBSM(DemoSafetyMessage* bsm)
{
    // 检查是否是SecureBeacon
    if (SecureBeacon* beacon = dynamic_cast<SecureBeacon*>(bsm)) {
        numReceived++;
        emit(beaconReceivedSignal, 1L);

        EV_INFO << "Received secure beacon from " << beacon->getSenderId()
                << " seq=" << beacon->getSequenceNumber() << endl;

        // 验证消息
        bool verified = verifySecureBeacon(beacon);

        if (verified) {
            numVerified++;
            emit(verificationSuccessSignal, 1L);
            EV_INFO << "  ✓ Verification SUCCESS" << endl;

            // 这里可以处理验证通过的消息
            // 例如：更新邻居表、避障决策等
        }
        else {
            numFailed++;
            emit(verificationFailedSignal, 1L);
            EV_WARN << "  ✗ Verification FAILED" << endl;
        }
    }

    // 调用父类处理
    DemoBaseApplLayer::onBSM(bsm);
}

void NTRUVRSCApp::handleSelfMsg(cMessage* msg)
{
    if (msg == beaconTimer) {
        // 发送安全信标
        sendSecureBeacon();

        // 重新调度（10Hz = 0.1秒）
        scheduleAt(simTime() + 0.1, beaconTimer);
    }
    else {
        DemoBaseApplLayer::handleSelfMsg(msg);
    }
}

void NTRUVRSCApp::handlePositionUpdate(cObject* obj)
{
    DemoBaseApplLayer::handlePositionUpdate(obj);
    // 位置更新时的额外处理（如果需要）
}

void NTRUVRSCApp::finish()
{
    DemoBaseApplLayer::finish();

    // 记录统计数据
    recordScalar("beaconsSent", numSent);
    recordScalar("beaconsReceived", numReceived);
    recordScalar("beaconsVerified", numVerified);
    recordScalar("beaconsFailed", numFailed);

    if (numReceived > 0) {
        double verificationRate = (double)numVerified / numReceived;
        recordScalar("verificationRate", verificationRate);
    }

    if (numSent > 0) {
        double avgSigncryptTime = SIMTIME_DBL(totalSigncryptTime / numSent);
        recordScalar("avgSigncryptTime", avgSigncryptTime);
    }

    if (numReceived > 0) {
        double avgUnsigncryptTime = SIMTIME_DBL(totalUnsigncryptTime / numReceived);
        recordScalar("avgUnsigncryptTime", avgUnsigncryptTime);
    }

    // 输出统计信息
    EV_INFO << "===========================================" << endl;
    EV_INFO << "NTRU-VRSC Statistics for Vehicle " << myId << endl;
    EV_INFO << "===========================================" << endl;
    EV_INFO << "Beacons sent:       " << numSent << endl;
    EV_INFO << "Beacons received:   " << numReceived << endl;
    EV_INFO << "Beacons verified:   " << numVerified << endl;
    EV_INFO << "Beacons failed:     " << numFailed << endl;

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
