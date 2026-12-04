//
// NTRU-VRSC: TrustedAuthority - TA for tracing (Updated)
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#pragma once

#include "veins/veins.h"
#include "veins/modules/application/ieee80211p/DemoBaseApplLayer.h"
#include "veins/modules/crypto/ntru_vrsc/ChainSigncrypt.h"
#include "veins/modules/crypto/ntru_vrsc/KMAC256.h"
#include <string>
#include <vector>
#include <map>

namespace veins {

/**
 * @brief Trusted Authority (更新为PRF追溯方式)
 *
 * 新方案特性:
 * - 主密钥msk（256-bit）
 * - PRF派生seed_k给车辆
 * - 穷举比对追溯标签
 * - 无需traceDB存储（实时派生）
 * - 审计日志记录
 */
class VEINS_API TrustedAuthority : public cSimpleModule {
public:
    void initialize(int stage) override;
    void finish() override;

    /**
     * @brief 车辆注册（颁发seed_k）
     *
     * @param vehicle_id 车辆唯一标识
     * @return seed_k (32字节追溯种子)
     *
     * 计算: seed_k ← PRF(msk, "SEED" || vehicle_id)
     */
    std::vector<uint8_t> registerVehicle(const std::string& vehicle_id);

    /**
     * @brief Register a vehicle together with its public keys.
     *
     * The id8 → public-key mapping is the infrastructure lookup used by the
     * ring signature: CTs only carry 8-byte member ids, never the keys.
     */
    std::vector<uint8_t> registerVehicle(const std::string& vehicle_id, uint64_t id8,
                                         const std::vector<uint8_t>& signPub,
                                         const std::vector<uint8_t>& encPub);

    std::vector<uint8_t> getSignPubKey(uint64_t id8) const;
    std::vector<uint8_t> getEncPubKey(uint64_t id8) const;

    /**
     * @brief Simulation helper: trace at most one ciphertext per epoch
     *
     * The vehicle app calls this after a successful unsigncryption.  If the
     * ciphertext's epoch was already traced, this is a no-op.
     */
    std::string traceOncePerEpoch(const SigncryptionCiphertext& CT,
                                  const std::string& operator_id,
                                  const std::string& reason);

protected:

    /**
     * @brief 追溯发送者（新方案）
     *
     * @param CT 签密密文
     * @return 发送者车辆ID，未找到返回空字符串
     *
     * 算法（方案构造.md §2.2）:
     * 1. 提取 T = v || tag (33字节)
     * 2. 计算 epoch = ⌊ts / |e|⌋
     * 3. 穷举: for each id_k in DB:
     *      seed_k ← PRF(msk, "SEED" || id_k)
     *      tag' ← PRF(seed_k, "TAG" || epoch)
     *      if tag' == tag: return id_k
     * 4. 记录审计日志
     */
    std::string trace(const SigncryptionCiphertext& CT);

    /**
     * @brief 批量追溯（优化）
     *
     * @param ciphertexts 多个密文
     * @return 车辆ID列表
     *
     * 优化: 同一epoch的标签只需计算一次
     */
    std::vector<std::string> traceBatch(
        const std::vector<SigncryptionCiphertext>& ciphertexts
    );

    /**
     * @brief 记录审计日志
     *
     * 包含:
     * - 操作时间戳
     * - 操作员ID
     * - 追溯到的车辆ID
     * - 消息时间戳
     * - 追溯原因
     */
    void logTraceOperation(
        const std::string& vehicle_id,
        uint32_t msg_timestamp,
        const std::string& operator_id,
        const std::string& reason
    );

private:
    // ========================================================================
    // 密钥与参数
    // ========================================================================

    std::vector<uint8_t> msk;               // 主密钥（256-bit）
    uint8_t version = 1;                    // 代号v（档位标识）

    // 注册数据库（车辆ID列表）
    std::vector<std::string> registration_db;
    // RSU/TA id8 → public key mapping (infrastructure, not transmitted in CT)
    std::map<uint64_t, std::vector<uint8_t>> signPubKeys;
    std::map<uint64_t, std::vector<uint8_t>> encPubKeys;

    // 审计日志
    struct AuditLog {
        simtime_t timestamp;
        std::string operator_id;
        std::string vehicle_id;
        uint32_t msg_timestamp;
        std::string reason;
    };
    std::vector<AuditLog> audit_logs;

    // ========================================================================
    // 配置参数
    // ========================================================================

    bool enableAuditLog = true;             // 是否启用审计日志
    std::string auditLogFile = "trace_log.csv"; // 审计日志文件路径
    uint32_t epoch_duration = 300;          // Epoch时长（秒，默认300）

    // ========================================================================
    // 统计信号
    // ========================================================================

    simsignal_t traceRequestSignal;
    simsignal_t traceSuccessSignal;
    simsignal_t traceFailureSignal;
    simsignal_t traceTimeSignal;

    uint32_t traceRequests;
    uint32_t traceSuccesses;
    uint32_t traceFailures;
    int64_t lastTracedEpoch = -1;  // one automatic trace per epoch

    // ========================================================================
    // 辅助方法
    // ========================================================================

    /**
     * @brief 初始化主密钥
     *
     * 实际部署中应使用HSM保护
     */
    void initializeMasterKey();

    /**
     * @brief 从配置加载注册车辆
     */
    void loadRegistrationDB();

    /**
     * @brief Core lookup (no audit logging), used by trace()/traceOncePerEpoch()
     */
    std::string traceCore(const SigncryptionCiphertext& CT);

    /**
     * @brief 导出审计日志到文件
     */
    void exportAuditLog();
};

} // namespace veins
