//
// NTRU-VRSC: 端到端签密流程测试
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "../ChainSigncrypt.h"
#include <iostream>
#include <cassert>
#include <chrono>

using namespace veins;
using namespace std::chrono;

// 辅助函数：生成随机字节
std::vector<uint8_t> random_bytes(size_t len) {
    std::vector<uint8_t> result(len);
    for (size_t i = 0; i < len; i++) {
        result[i] = rand() % 256;
    }
    return result;
}

// 测试1：完整签密流程
void test_signcrypt_flow() {
    std::cout << "\n[TEST] Complete Signcrypt Flow" << std::endl;

    // 车辆参数
    const int n = 512;
    const int q = 12289;
    const uint32_t vehicle_id = 12345;
    const uint32_t epoch = 1;

    // 1. 生成发送方和接收方密钥
    std::cout << "  Step 1: Key generation..." << std::endl;
    auto start = high_resolution_clock::now();

    auto [sender_pk, sender_sk] = ChainSigncrypt::keygen(n, q);
    auto [receiver_pk, receiver_sk] = ChainSigncrypt::keygen(n, q);

    auto end = high_resolution_clock::now();
    auto keygen_time = duration_cast<microseconds>(end - start).count() / 1000.0;
    std::cout << "    ✓ Keygen time: " << keygen_time << " ms" << std::endl;

    // 2. 生成追溯标签
    std::cout << "  Step 2: Trace tag generation..." << std::endl;
    start = high_resolution_clock::now();

    auto seed_k = random_bytes(32);
    auto tag = ChainSigncrypt::generateTraceTag(seed_k, vehicle_id, epoch);

    end = high_resolution_clock::now();
    auto tag_time = duration_cast<microseconds>(end - start).count() / 1000.0;
    std::cout << "    ✓ Tag generation time: " << tag_time << " ms" << std::endl;
    std::cout << "    ✓ Tag size: " << tag.size() << " bytes" << std::endl;
    assert(tag.size() == 32);

    // 3. 签密消息
    std::cout << "  Step 3: Signcryption..." << std::endl;
    std::vector<uint8_t> message = {'T', 'e', 's', 't', ' ', 'M', 's', 'g'};
    std::vector<uint8_t> aad = {'A', 'A', 'D'};

    start = high_resolution_clock::now();

    auto ciphertext = ChainSigncrypt::signcrypt(
        message, aad, tag,
        sender_sk, receiver_pk,
        n, q
    );

    end = high_resolution_clock::now();
    auto signcrypt_time = duration_cast<microseconds>(end - start).count() / 1000.0;
    std::cout << "    ✓ Signcrypt time: " << signcrypt_time << " ms" << std::endl;
    std::cout << "    ✓ Ciphertext size: " << ciphertext.size() << " bytes" << std::endl;

    // 4. 解密验证
    std::cout << "  Step 4: Unsigncryption..." << std::endl;
    start = high_resolution_clock::now();

    auto recovered = ChainSigncrypt::unsigncrypt(
        ciphertext, aad, tag,
        receiver_sk, sender_pk,
        n, q
    );

    end = high_resolution_clock::now();
    auto unsigncrypt_time = duration_cast<microseconds>(end - start).count() / 1000.0;
    std::cout << "    ✓ Unsigncrypt time: " << unsigncrypt_time << " ms" << std::endl;

    // 5. 验证消息恢复
    assert(recovered.size() == message.size());
    for (size_t i = 0; i < message.size(); i++) {
        assert(recovered[i] == message[i]);
    }
    std::cout << "    ✓ Message recovered correctly" << std::endl;

    // 性能总结
    double total_time = signcrypt_time + unsigncrypt_time;
    std::cout << "\n  Performance Summary:" << std::endl;
    std::cout << "    - Keygen (per party): " << keygen_time/2 << " ms" << std::endl;
    std::cout << "    - Trace tag: " << tag_time << " ms" << std::endl;
    std::cout << "    - Signcrypt: " << signcrypt_time << " ms" << std::endl;
    std::cout << "    - Unsigncrypt: " << unsigncrypt_time << " ms" << std::endl;
    std::cout << "    - Total (sign+verify): " << total_time << " ms" << std::endl;
}

// 测试2：追溯标签确定性
void test_trace_tag_deterministic() {
    std::cout << "\n[TEST] Trace Tag Deterministic" << std::endl;

    auto seed_k = random_bytes(32);
    uint32_t vehicle_id = 99999;
    uint32_t epoch = 100;

    auto tag1 = ChainSigncrypt::generateTraceTag(seed_k, vehicle_id, epoch);
    auto tag2 = ChainSigncrypt::generateTraceTag(seed_k, vehicle_id, epoch);

    // 相同输入应产生相同tag
    assert(tag1.size() == tag2.size());
    for (size_t i = 0; i < tag1.size(); i++) {
        assert(tag1[i] == tag2[i]);
    }
    std::cout << "  ✓ Same input produces same tag" << std::endl;

    // 不同epoch产生不同tag
    auto tag3 = ChainSigncrypt::generateTraceTag(seed_k, vehicle_id, epoch + 1);
    bool different = false;
    for (size_t i = 0; i < tag1.size(); i++) {
        if (tag1[i] != tag3[i]) {
            different = true;
            break;
        }
    }
    assert(different);
    std::cout << "  ✓ Different epoch produces different tag" << std::endl;
}

// 测试3：无效签名检测
void test_invalid_signature() {
    std::cout << "\n[TEST] Invalid Signature Detection" << std::endl;

    const int n = 512;
    const int q = 12289;

    auto [sender_pk, sender_sk] = ChainSigncrypt::keygen(n, q);
    auto [receiver_pk, receiver_sk] = ChainSigncrypt::keygen(n, q);
    auto [attacker_pk, attacker_sk] = ChainSigncrypt::keygen(n, q);

    auto seed_k = random_bytes(32);
    auto tag = ChainSigncrypt::generateTraceTag(seed_k, 12345, 1);

    std::vector<uint8_t> message = {'T', 'e', 's', 't'};
    std::vector<uint8_t> aad = {'A', 'D'};

    // 正确签名者
    auto ciphertext = ChainSigncrypt::signcrypt(
        message, aad, tag,
        sender_sk, receiver_pk,
        n, q
    );

    // 使用错误的公钥验证（攻击者）
    bool caught = false;
    try {
        auto recovered = ChainSigncrypt::unsigncrypt(
            ciphertext, aad, tag,
            receiver_sk, attacker_pk,  // 错误的公钥
            n, q
        );
        std::cout << "  ✗ Should have failed verification!" << std::endl;
        assert(false);
    } catch (const std::exception& e) {
        caught = true;
        std::cout << "  ✓ Invalid signature rejected: " << e.what() << std::endl;
    }
    assert(caught);
}

// 测试4：消息篡改检测
void test_message_tampering() {
    std::cout << "\n[TEST] Message Tampering Detection" << std::endl;

    const int n = 512;
    const int q = 12289;

    auto [sender_pk, sender_sk] = ChainSigncrypt::keygen(n, q);
    auto [receiver_pk, receiver_sk] = ChainSigncrypt::keygen(n, q);

    auto seed_k = random_bytes(32);
    auto tag = ChainSigncrypt::generateTraceTag(seed_k, 12345, 1);

    std::vector<uint8_t> message = {'O', 'r', 'i', 'g', 'i', 'n', 'a', 'l'};
    std::vector<uint8_t> aad = {'A', 'D'};

    auto ciphertext = ChainSigncrypt::signcrypt(
        message, aad, tag,
        sender_sk, receiver_pk,
        n, q
    );

    // 篡改密文
    if (!ciphertext.empty()) {
        ciphertext[0] ^= 0x01;
    }

    // 验证应该失败
    bool caught = false;
    try {
        auto recovered = ChainSigncrypt::unsigncrypt(
            ciphertext, aad, tag,
            receiver_sk, sender_pk,
            n, q
        );
        std::cout << "  ✗ Should have detected tampering!" << std::endl;
        assert(false);
    } catch (const std::exception& e) {
        caught = true;
        std::cout << "  ✓ Tampering detected: " << e.what() << std::endl;
    }
    assert(caught);
}

// 测试5：大消息处理
void test_large_message() {
    std::cout << "\n[TEST] Large Message Handling" << std::endl;

    const int n = 512;
    const int q = 12289;

    auto [sender_pk, sender_sk] = ChainSigncrypt::keygen(n, q);
    auto [receiver_pk, receiver_sk] = ChainSigncrypt::keygen(n, q);

    auto seed_k = random_bytes(32);
    auto tag = ChainSigncrypt::generateTraceTag(seed_k, 12345, 1);

    // 10KB消息
    std::vector<uint8_t> message = random_bytes(10240);
    std::vector<uint8_t> aad = {'L', 'a', 'r', 'g', 'e'};

    auto start = high_resolution_clock::now();

    auto ciphertext = ChainSigncrypt::signcrypt(
        message, aad, tag,
        sender_sk, receiver_pk,
        n, q
    );

    auto end = high_resolution_clock::now();
    auto signcrypt_time = duration_cast<microseconds>(end - start).count() / 1000.0;

    std::cout << "  ✓ Large message encrypted: " << message.size() << " → "
              << ciphertext.size() << " bytes" << std::endl;
    std::cout << "  ✓ Signcrypt time: " << signcrypt_time << " ms" << std::endl;

    start = high_resolution_clock::now();

    auto recovered = ChainSigncrypt::unsigncrypt(
        ciphertext, aad, tag,
        receiver_sk, sender_pk,
        n, q
    );

    end = high_resolution_clock::now();
    auto unsigncrypt_time = duration_cast<microseconds>(end - start).count() / 1000.0;

    assert(recovered.size() == message.size());
    for (size_t i = 0; i < message.size(); i++) {
        assert(recovered[i] == message[i]);
    }

    std::cout << "  ✓ Large message decrypted correctly" << std::endl;
    std::cout << "  ✓ Unsigncrypt time: " << unsigncrypt_time << " ms" << std::endl;
}

// 测试6：批量性能测试
void test_batch_performance() {
    std::cout << "\n[TEST] Batch Performance Benchmark" << std::endl;

    const int n = 512;
    const int q = 12289;
    const int iterations = 100;

    auto [sender_pk, sender_sk] = ChainSigncrypt::keygen(n, q);
    auto [receiver_pk, receiver_sk] = ChainSigncrypt::keygen(n, q);

    std::vector<uint8_t> message = {'B', 'e', 'n', 'c', 'h'};
    std::vector<uint8_t> aad = {'T', 'e', 's', 't'};
    auto seed_k = random_bytes(32);

    // 测试追溯标签生成
    auto start = high_resolution_clock::now();
    for (int i = 0; i < iterations; i++) {
        auto tag = ChainSigncrypt::generateTraceTag(seed_k, 12345, i);
    }
    auto end = high_resolution_clock::now();
    double tag_avg = duration_cast<microseconds>(end - start).count() / 1000.0 / iterations;
    std::cout << "  Trace tag generation: " << tag_avg << " ms/op" << std::endl;

    // 测试签密
    auto tag = ChainSigncrypt::generateTraceTag(seed_k, 12345, 1);
    start = high_resolution_clock::now();
    std::vector<std::vector<uint8_t>> ciphertexts;
    for (int i = 0; i < iterations; i++) {
        auto ct = ChainSigncrypt::signcrypt(message, aad, tag, sender_sk, receiver_pk, n, q);
        ciphertexts.push_back(ct);
    }
    end = high_resolution_clock::now();
    double signcrypt_avg = duration_cast<microseconds>(end - start).count() / 1000.0 / iterations;
    std::cout << "  Signcrypt: " << signcrypt_avg << " ms/op" << std::endl;

    // 测试解密验证
    start = high_resolution_clock::now();
    for (int i = 0; i < iterations; i++) {
        auto msg = ChainSigncrypt::unsigncrypt(ciphertexts[i], aad, tag, receiver_sk, sender_pk, n, q);
    }
    end = high_resolution_clock::now();
    double unsigncrypt_avg = duration_cast<microseconds>(end - start).count() / 1000.0 / iterations;
    std::cout << "  Unsigncrypt: " << unsigncrypt_avg << " ms/op" << std::endl;

    std::cout << "  ✓ Benchmark completed (" << iterations << " iterations)" << std::endl;
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "NTRU-VRSC: End-to-End Signcrypt Tests" << std::endl;
    std::cout << "========================================" << std::endl;

    srand(time(NULL));

    try {
        test_signcrypt_flow();
        test_trace_tag_deterministic();
        test_invalid_signature();
        test_message_tampering();
        test_large_message();
        test_batch_performance();

        std::cout << "\n========================================" << std::endl;
        std::cout << "All End-to-End tests PASSED ✓" << std::endl;
        std::cout << "========================================" << std::endl;

        return 0;
    } catch (const std::exception& e) {
        std::cerr << "\n✗ TEST FAILED: " << e.what() << std::endl;
        return 1;
    }
}
