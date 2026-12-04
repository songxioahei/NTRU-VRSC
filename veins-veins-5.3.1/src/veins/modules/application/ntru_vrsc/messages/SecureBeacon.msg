//
// SecureBeacon - NTRU-VRSC安全信标消息
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

import veins.modules.messages.DemoSafetyMessage;

namespace veins;

//
// NTRU-VRSC安全信标消息
//
// 包含签密后的车辆状态信息和追溯标签
//
packet SecureBeacon extends DemoSafetyMessage {
    // 明文字段（将被签密）
    uint32_t senderId;              // 发送者临时ID
    simtime_t timestamp;            // 时间戳
    double positionX;               // X坐标
    double positionY;               // Y坐标
    double speed;                   // 速度
    double heading;                 // 航向角
    int sequenceNumber;             // 序列号

    // 签密后的字段
    uint8_t traceTag[32];           // 追溯标签（32字节，取 T 中的 tag 部分）
    uint32_t epoch;                 // Epoch（用于追溯标签生成）
    bool isSigned = false;          // 是否已签密

    // 真实签密数据
    uint32_t recipientId;           // 0 = 发现/广播，否则目标车辆 ID
    uint32_t signTs;                // 签密时间戳（毫秒），不参与 MAC 时间戳
    uint8_t ctWire[];               // 序列化后的 SigncryptionCiphertext（末尾含 8B×N ring ids）
    int ringMembers;                // 环成员数 N（从 CT 尾部解析 8N 字节 ids）
    int ntruN;                      // Falcon 多项式次数 d

    // 注意：实际实现中，明文字段应该被加密
    // 这里为了仿真简化，暂时保留明文
    // 完整实现应该添加：
    // uint8_t ciphertext[];        // 签密后的密文
}
