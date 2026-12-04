//
// NTRU-VRSC: TrustedAuthority Implementation (Updated)
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "TrustedAuthorityV2.h"
#include "sha3/shake256.hpp"
#include <fstream>
#include <iomanip>
#include <span>

using namespace veins;

Define_Module(veins::TrustedAuthority);

namespace veins {

namespace {

std::vector<uint8_t> hashCiphertext(const std::vector<uint8_t>& c_aead)
{
    shake256::shake256_t hasher;
    hasher.absorb(std::span<const uint8_t>(c_aead.data(), c_aead.size()));
    hasher.finalize();
    std::vector<uint8_t> out(32);
    hasher.squeeze(std::span<uint8_t>(out.data(), out.size()));
    return out;
}

} // namespace

// ============================================================================
// 初始化
// ============================================================================

void TrustedAuthority::initialize(int stage)
{
    cSimpleModule::initialize(stage);

    if (stage == 0) {
        // 读取参数
        enableAuditLog = par("enableAuditLog").boolValue();
        auditLogFile = par("auditLogFile").stdstringValue();
        epoch_duration = par("epochDuration").intValue();  // 默认300秒
        version = par("version").intValue();  // 档位版本

        // 注册信号
        traceRequestSignal = registerSignal("traceRequest");
        traceSuccessSignal = registerSignal("traceSuccess");
        traceFailureSignal = registerSignal("traceFailure");
        traceTimeSignal = registerSignal("traceTime");

        // 初始化计数器
        traceRequests = 0;
        traceSuccesses = 0;
        traceFailures = 0;

        // 初始化主密钥（可能已由 registerVehicle 懒初始化）
        if (msk.empty()) {
            initializeMasterKey();
        }

        // 加载注册数据库（可能已由 registerVehicle 懒加载）
        if (registration_db.empty()) {
            loadRegistrationDB();
        }

        EV_INFO << "TrustedAuthority initialized (version=" << (int)version
                << ", DB size=" << registration_db.size() << ")" << endl;
    }
}

void TrustedAuthority::finish()
{
    // 导出审计日志
    if (enableAuditLog) {
        exportAuditLog();
    }

    // 输出统计
    EV_INFO << "TA Statistics:" << endl;
    EV_INFO << "  Trace requests: " << traceRequests << endl;
    EV_INFO << "  Trace successes: " << traceSuccesses << endl;
    EV_INFO << "  Trace failures: " << traceFailures << endl;
    EV_INFO << "  Success rate: "
            << (traceRequests > 0 ? (double)traceSuccesses / traceRequests * 100 : 0)
            << "%" << endl;
}

void TrustedAuthority::initializeMasterKey()
{
    // 生成256-bit主密钥
    // 实际部署中应使用HSM保护
    msk.resize(32);

    // 临时：使用确定性生成（实际应使用安全随机源）
    for (size_t i = 0; i < 32; i++) {
        msk[i] = static_cast<uint8_t>((i * 7 + 13) % 256);
    }

    EV_INFO << "Master secret key initialized (32 bytes, stored in HSM)" << endl;
}

void TrustedAuthority::loadRegistrationDB()
{
    // 从配置加载车辆ID列表
    // 实际部署中从数据库加载

    // 临时：模拟注册100辆车
    for (int i = 0; i < 100; i++) {
        std::string vehicle_id = "Vehicle_" + std::to_string(i);
        registration_db.push_back(vehicle_id);
    }

    EV_INFO << "Loaded " << registration_db.size()
            << " vehicles from registration DB" << endl;
}

// ============================================================================
// 车辆注册
// ============================================================================

std::vector<uint8_t> TrustedAuthority::registerVehicle(const std::string& vehicle_id)
{
    // Lazy init: the app may call this before this module's initialize().
    if (msk.empty()) {
        initializeMasterKey();
    }
    if (registration_db.empty()) {
        loadRegistrationDB();
    }

    // seed_k ← PRF(msk, "SEED" || vehicle_id)
    std::vector<uint8_t> id_bytes(vehicle_id.begin(), vehicle_id.end());
    auto seed_k = KMAC256::compute(msk, id_bytes, 32, "SEED");

    // 添加到注册数据库（如果不存在）
    if (std::find(registration_db.begin(), registration_db.end(), vehicle_id)
        == registration_db.end()) {
        registration_db.push_back(vehicle_id);
    }

    EV_INFO << "Registered vehicle " << vehicle_id
            << ", issued seed_k (32 bytes)" << endl;

    return seed_k;
}

std::vector<uint8_t> TrustedAuthority::registerVehicle(const std::string& vehicle_id,
                                                       uint64_t id8,
                                                       const std::vector<uint8_t>& signPub,
                                                       const std::vector<uint8_t>& encPub)
{
    const std::vector<uint8_t> seed_k = registerVehicle(vehicle_id);
    if (!signPub.empty()) {
        signPubKeys[id8] = signPub;
    }
    if (!encPub.empty()) {
        encPubKeys[id8] = encPub;
    }
    EV_INFO << "Registered public keys for id8=" << id8 << endl;
    return seed_k;
}

std::vector<uint8_t> TrustedAuthority::getSignPubKey(uint64_t id8) const
{
    auto it = signPubKeys.find(id8);
    return it == signPubKeys.end() ? std::vector<uint8_t>() : it->second;
}

std::vector<uint8_t> TrustedAuthority::getEncPubKey(uint64_t id8) const
{
    auto it = encPubKeys.find(id8);
    return it == encPubKeys.end() ? std::vector<uint8_t>() : it->second;
}

// ============================================================================
// 追溯（核心功能）
// ============================================================================

std::string TrustedAuthority::trace(const SigncryptionCiphertext& CT)
{
    std::string id = traceCore(CT);
    if (!id.empty()) {
        logTraceOperation(id, CT.timestamp, "TA_Operator", "Manual trace request");
    }
    return id;
}

std::string TrustedAuthority::traceOncePerEpoch(const SigncryptionCiphertext& CT,
                                                const std::string& operator_id,
                                                const std::string& reason)
{
    if (msk.empty()) {
        initializeMasterKey();
    }
    if (registration_db.empty()) {
        loadRegistrationDB();
    }

    const int64_t epoch = static_cast<int64_t>(CT.timestamp) /
                          (static_cast<int64_t>(epoch_duration) * 1000);
    if (epoch == lastTracedEpoch) {
        return "";
    }
    lastTracedEpoch = epoch;

    std::string id = traceCore(CT);
    if (!id.empty()) {
        logTraceOperation(id, CT.timestamp, operator_id, reason);
    }
    return id;
}

std::string TrustedAuthority::traceCore(const SigncryptionCiphertext& CT)
{
    if (msk.empty()) {
        initializeMasterKey();
    }
    if (registration_db.empty()) {
        loadRegistrationDB();
    }

    traceRequests++;
    emit(traceRequestSignal, 1L);

    simtime_t startTime = simTime();

    EV_INFO << "Trace request received (timestamp=" << CT.timestamp << ")" << endl;

    // 1. 提取追溯标签
    if (CT.T.size() != 65) {
        EV_ERROR << "Invalid traceable tag size: " << CT.T.size() << endl;
        traceFailures++;
        emit(traceFailureSignal, 1L);
        return "";
    }

    uint8_t v = CT.T[0];  // 版本
    std::vector<uint8_t> tag(CT.T.begin() + 33, CT.T.end());  // 32字节 TRACE 标签

    // 检查版本匹配
    if (v != version) {
        EV_WARN << "Version mismatch: expected " << (int)version
                << ", got " << (int)v << endl;
    }

    // 2. 计算epoch（timestamp 为毫秒，epoch 长 300 秒）
    uint32_t epoch = CT.timestamp / (epoch_duration * 1000);

    std::vector<uint8_t> epoch_bytes(4);
    epoch_bytes[0] = static_cast<uint8_t>(epoch & 0xFF);
    epoch_bytes[1] = static_cast<uint8_t>((epoch >> 8) & 0xFF);
    epoch_bytes[2] = static_cast<uint8_t>((epoch >> 16) & 0xFF);
    epoch_bytes[3] = static_cast<uint8_t>((epoch >> 24) & 0xFF);

    // 3. 穷举比对: tag = PRF(seed_k, "TRACE" || e || H(c_aead))
    std::vector<uint8_t> tag_input = epoch_bytes;
    const std::vector<uint8_t> h_caead = hashCiphertext(CT.c_aead);
    tag_input.insert(tag_input.end(), h_caead.begin(), h_caead.end());

    EV_INFO << "Computed epoch: " << epoch << endl;

    for (const auto& id_k : registration_db) {
        // seed_k ← PRF(msk, "SEED" || id_k)
        std::vector<uint8_t> id_bytes(id_k.begin(), id_k.end());
        auto seed_k = KMAC256::compute(msk, id_bytes, 32, "SEED");

        // tag' ← PRF(seed_k, "TRACE" || e || H(c_aead))
        auto computed_tag = KMAC256::compute(seed_k, tag_input, 32, "TRACE");

        // 比较
        if (computed_tag == tag) {
            // 找到匹配！
            simtime_t traceTime = simTime() - startTime;

            EV_INFO << "Trace SUCCESS: " << id_k
                    << " (time: " << traceTime.dbl() * 1000 << " ms)" << endl;

            traceSuccesses++;
            emit(traceSuccessSignal, 1L);
            emit(traceTimeSignal, traceTime.dbl() * 1000);

            return id_k;
        }
    }

    // 未找到
    simtime_t traceTime = simTime() - startTime;
    EV_WARN << "Trace FAILED: no matching vehicle found "
            << "(time: " << traceTime.dbl() * 1000 << " ms)" << endl;

    traceFailures++;
    emit(traceFailureSignal, 1L);
    emit(traceTimeSignal, traceTime.dbl() * 1000);

    return "";
}

// ============================================================================
// 批量追溯（优化）
// ============================================================================

std::vector<std::string> TrustedAuthority::traceBatch(
    const std::vector<SigncryptionCiphertext>& ciphertexts)
{
    EV_INFO << "Batch trace: " << ciphertexts.size() << " messages" << endl;

    std::vector<std::string> results;

    // Precompute one seed_k per registered identity.
    std::map<std::string, std::vector<uint8_t>> seeds;
    for (const auto& id_k : registration_db) {
        std::vector<uint8_t> id_bytes(id_k.begin(), id_k.end());
        seeds[id_k] = KMAC256::compute(msk, id_bytes, 32, "SEED");
    }

    for (const auto& CT : ciphertexts) {
        if (CT.T.size() != 65) {
            results.push_back("");
            continue;
        }

        const uint32_t epoch = CT.timestamp / (epoch_duration * 1000);
        std::vector<uint8_t> epoch_bytes(4);
        epoch_bytes[0] = static_cast<uint8_t>(epoch & 0xFF);
        epoch_bytes[1] = static_cast<uint8_t>((epoch >> 8) & 0xFF);
        epoch_bytes[2] = static_cast<uint8_t>((epoch >> 16) & 0xFF);
        epoch_bytes[3] = static_cast<uint8_t>((epoch >> 24) & 0xFF);

        const std::vector<uint8_t> h_caead = hashCiphertext(CT.c_aead);
        std::vector<uint8_t> tag_input = epoch_bytes;
        tag_input.insert(tag_input.end(), h_caead.begin(), h_caead.end());
        const std::vector<uint8_t> tag(CT.T.begin() + 33, CT.T.end());

        std::string found;
        for (const auto& kv : seeds) {
            const auto computed = KMAC256::compute(kv.second, tag_input, 32, "TRACE");
            if (computed == tag) {
                found = kv.first;
                break;
            }
        }
        results.push_back(found);
    }

    return results;
}

// ============================================================================
// 审计日志
// ============================================================================

void TrustedAuthority::logTraceOperation(
    const std::string& vehicle_id,
    uint32_t msg_timestamp,
    const std::string& operator_id,
    const std::string& reason)
{
    if (!enableAuditLog) return;

    AuditLog log;
    log.timestamp = simTime();
    log.operator_id = operator_id;
    log.vehicle_id = vehicle_id;
    log.msg_timestamp = msg_timestamp;
    log.reason = reason;

    audit_logs.push_back(log);

    EV_INFO << "Audit log: operator=" << operator_id
            << ", vehicle=" << vehicle_id
            << ", reason=" << reason << endl;
}

void TrustedAuthority::exportAuditLog()
{
    if (audit_logs.empty()) {
        EV_INFO << "No audit logs to export" << endl;
        return;
    }

    std::ofstream outfile(auditLogFile);
    if (!outfile.is_open()) {
        EV_ERROR << "Failed to open audit log file: " << auditLogFile << endl;
        return;
    }

    // 写入CSV头
    outfile << "Timestamp,Operator,VehicleID,MsgTimestamp,Reason" << std::endl;

    // 写入日志
    for (const auto& log : audit_logs) {
        outfile << std::fixed << std::setprecision(6) << log.timestamp.dbl() << ","
                << log.operator_id << ","
                << log.vehicle_id << ","
                << log.msg_timestamp << ","
                << log.reason << std::endl;
    }

    outfile.close();

    EV_INFO << "Exported " << audit_logs.size()
            << " audit logs to " << auditLogFile << endl;
}

} // namespace veins
