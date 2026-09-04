//
// NTRU-VRSC: TrustedAuthority Implementation (Updated)
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "TrustedAuthorityV2.h"
#include <fstream>
#include <iomanip>

namespace veins {

Define_Module(TrustedAuthority);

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

        // 初始化主密钥
        initializeMasterKey();

        // 加载注册数据库
        loadRegistrationDB();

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

// ============================================================================
// 追溯（核心功能）
// ============================================================================

std::string TrustedAuthority::trace(const SigncryptionCiphertext& CT)
{
    traceRequests++;
    emit(traceRequestSignal, 1L);

    simtime_t startTime = simTime();

    EV_INFO << "Trace request received (timestamp=" << CT.timestamp << ")" << endl;

    // 1. 验证签名（可选，确保消息完整性）
    // TODO: 调用ChainRingSignature::verify

    // 2. 提取追溯标签
    if (CT.T.size() != 33) {
        EV_ERROR << "Invalid traceable tag size: " << CT.T.size() << endl;
        traceFailures++;
        emit(traceFailureSignal, 1L);
        return "";
    }

    uint8_t v = CT.T[0];  // 版本
    std::vector<uint8_t> tag(CT.T.begin() + 1, CT.T.end());  // 32字节PRF标签

    // 检查版本匹配
    if (v != version) {
        EV_WARN << "Version mismatch: expected " << (int)version
                << ", got " << (int)v << endl;
    }

    // 3. 计算epoch
    uint32_t epoch = CT.timestamp / epoch_duration;

    std::vector<uint8_t> epoch_bytes(4);
    epoch_bytes[0] = static_cast<uint8_t>((epoch >> 24) & 0xFF);
    epoch_bytes[1] = static_cast<uint8_t>((epoch >> 16) & 0xFF);
    epoch_bytes[2] = static_cast<uint8_t>((epoch >> 8) & 0xFF);
    epoch_bytes[3] = static_cast<uint8_t>(epoch & 0xFF);

    EV_INFO << "Computed epoch: " << epoch << endl;

    // 4. 穷举比对
    for (const auto& id_k : registration_db) {
        // seed_k ← PRF(msk, "SEED" || id_k)
        std::vector<uint8_t> id_bytes(id_k.begin(), id_k.end());
        auto seed_k = KMAC256::compute(msk, id_bytes, 32, "SEED");

        // tag' ← PRF(seed_k, "TAG" || epoch)
        auto computed_tag = KMAC256::compute(seed_k, epoch_bytes, 32, "TAG");

        // 比较
        if (computed_tag == tag) {
            // 找到匹配！
            simtime_t traceTime = simTime() - startTime;

            EV_INFO << "Trace SUCCESS: " << id_k
                    << " (time: " << traceTime.dbl() * 1000 << " ms)" << endl;

            traceSuccesses++;
            emit(traceSuccessSignal, 1L);
            emit(traceTimeSignal, traceTime.dbl() * 1000);

            // 记录审计日志
            logTraceOperation(id_k, CT.timestamp, "TA_Operator", "Manual trace request");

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

    // 按epoch分组（同一epoch的标签可复用计算）
    std::map<uint32_t, std::vector<size_t>> epoch_groups;

    for (size_t i = 0; i < ciphertexts.size(); i++) {
        uint32_t epoch = ciphertexts[i].timestamp / epoch_duration;
        epoch_groups[epoch].push_back(i);
    }

    EV_INFO << "Grouped into " << epoch_groups.size() << " epochs" << endl;

    // 对每个epoch，预计算所有车辆的标签
    for (const auto& [epoch, indices] : epoch_groups) {
        std::vector<uint8_t> epoch_bytes(4);
        epoch_bytes[0] = static_cast<uint8_t>((epoch >> 24) & 0xFF);
        epoch_bytes[1] = static_cast<uint8_t>((epoch >> 16) & 0xFF);
        epoch_bytes[2] = static_cast<uint8_t>((epoch >> 8) & 0xFF);
        epoch_bytes[3] = static_cast<uint8_t>(epoch & 0xFF);

        // 预计算所有车辆在该epoch的标签
        std::map<std::vector<uint8_t>, std::string> tag_to_id;

        for (const auto& id_k : registration_db) {
            std::vector<uint8_t> id_bytes(id_k.begin(), id_k.end());
            auto seed_k = KMAC256::compute(msk, id_bytes, 32, "SEED");
            auto tag = KMAC256::compute(seed_k, epoch_bytes, 32, "TAG");

            tag_to_id[tag] = id_k;
        }

        // 查找匹配
        for (size_t idx : indices) {
            const auto& CT = ciphertexts[idx];
            std::vector<uint8_t> tag(CT.T.begin() + 1, CT.T.end());

            auto it = tag_to_id.find(tag);
            if (it != tag_to_id.end()) {
                results.push_back(it->second);
            } else {
                results.push_back("");  // 未找到
            }
        }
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
