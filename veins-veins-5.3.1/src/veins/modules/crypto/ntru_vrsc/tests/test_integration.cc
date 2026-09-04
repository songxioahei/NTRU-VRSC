//
// NTRU-VRSC: 简化的端到端测试
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "../ChainSigncrypt.h"
#include "../NTRUKeyGen.h"
#include "../KMAC256.h"
#include "../AEAD.h"
#include "../CTRUWrapper.h"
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

// 测试1：追溯标签生成
void test_trace_tag_generation() {
    std::cout << "\n[TEST] Trace Tag Generation" << std::endl;

    auto seed_k = random_bytes(32);
    uint32_t vehicle_id = 12345;
    uint32_t epoch = 100;

    auto start = high_resolution_clock::now();

    // 使用KMAC256生成追溯标签
    std::string domain = "TAG";
    std::vector<uint8_t> input;
    input.insert(input.end(), domain.begin(), domain.end());

    // 添加epoch
    input.push_back((epoch >> 24) & 0xFF);
    input.push_back((epoch >> 16) & 0xFF);
    input.push_back((epoch >> 8) & 0xFF);
    input.push_back(epoch & 0xFF);

    auto tag = KMAC256::compute(seed_k, input, 32, "TRACE");

    auto end = high_resolution_clock::now();
    auto time_ms = duration_cast<microseconds>(end - start).count() / 1000.0;

    std::cout << "  ✓ Tag size: " << tag.size() << " bytes" << std::endl;
    std::cout << "  ✓ Generation time: " << time_ms << " ms" << std::endl;
    assert(tag.size() == 32);

    // 测试确定性
    auto tag2 = KMAC256::compute(seed_k, input, 32, "TRACE");
    assert(tag == tag2);
    std::cout << "  ✓ Deterministic output verified" << std::endl;

    // 测试不同epoch产生不同tag
    std::vector<uint8_t> input2 = input;
    input2[input2.size()-1] ^= 0x01;  // 修改epoch
    auto tag3 = KMAC256::compute(seed_k, input2, 32, "TRACE");
    assert(tag != tag3);
    std::cout << "  ✓ Different epoch produces different tag" << std::endl;
}

// 测试2：CTRU-KEM性能
void test_ctru_kem_performance() {
    std::cout << "\n[TEST] CTRU-KEM Performance" << std::endl;

    const int iterations = 10;

    // 密钥生成
    auto start = high_resolution_clock::now();
    std::vector<std::pair<std::vector<uint8_t>, std::vector<uint8_t>>> keypairs;
    for (int i = 0; i < iterations; i++) {
        auto kp = CTRU_KEM::keygen();
        keypairs.push_back(kp);
    }
    auto end = high_resolution_clock::now();
    double keygen_avg = duration_cast<microseconds>(end - start).count() / 1000.0 / iterations;
    std::cout << "  Keygen: " << keygen_avg << " ms/op" << std::endl;

    // 封装
    auto [pk, sk] = keypairs[0];
    start = high_resolution_clock::now();
    std::vector<std::pair<std::vector<uint8_t>, std::vector<uint8_t>>> encaps_results;
    for (int i = 0; i < iterations; i++) {
        auto result = CTRU_KEM::encaps(pk);
        encaps_results.push_back(result);
    }
    end = high_resolution_clock::now();
    double encaps_avg = duration_cast<microseconds>(end - start).count() / 1000.0 / iterations;
    std::cout << "  Encaps: " << encaps_avg << " ms/op" << std::endl;

    // 解封
    start = high_resolution_clock::now();
    for (int i = 0; i < iterations; i++) {
        auto [ct, ss1] = encaps_results[i];
        auto ss2 = CTRU_KEM::decaps(sk, ct);
        assert(ss1 == ss2);
    }
    end = high_resolution_clock::now();
    double decaps_avg = duration_cast<microseconds>(end - start).count() / 1000.0 / iterations;
    std::cout << "  Decaps: " << decaps_avg << " ms/op" << std::endl;

    std::cout << "  ✓ All shared secrets match" << std::endl;
}

// 测试3：AEAD加密解密性能
void test_aead_performance() {
    std::cout << "\n[TEST] AEAD Encryption Performance" << std::endl;

    auto key = random_bytes(32);
    auto nonce = random_bytes(12);
    std::vector<uint8_t> aad = {'A', 'A', 'D'};

    const int iterations = 1000;

    // 小消息 (100B)
    auto small_msg = random_bytes(100);
    auto start = high_resolution_clock::now();
    for (int i = 0; i < iterations; i++) {
        auto ct = AEAD::encrypt(key, nonce, small_msg, aad);
        auto pt = AEAD::decrypt(key, nonce, ct, aad);
    }
    auto end = high_resolution_clock::now();
    double small_avg = duration_cast<microseconds>(end - start).count() / 1000.0 / iterations / 2;
    std::cout << "  Small message (100B): " << small_avg << " ms/op" << std::endl;

    // 中等消息 (1KB)
    auto medium_msg = random_bytes(1024);
    start = high_resolution_clock::now();
    for (int i = 0; i < 100; i++) {
        auto ct = AEAD::encrypt(key, nonce, medium_msg, aad);
        auto pt = AEAD::decrypt(key, nonce, ct, aad);
    }
    end = high_resolution_clock::now();
    double medium_avg = duration_cast<microseconds>(end - start).count() / 1000.0 / 100 / 2;
    std::cout << "  Medium message (1KB): " << medium_avg << " ms/op" << std::endl;

    // 大消息 (10KB)
    auto large_msg = random_bytes(10240);
    start = high_resolution_clock::now();
    for (int i = 0; i < 100; i++) {
        auto ct = AEAD::encrypt(key, nonce, large_msg, aad);
        auto pt = AEAD::decrypt(key, nonce, ct, aad);
    }
    end = high_resolution_clock::now();
    double large_avg = duration_cast<microseconds>(end - start).count() / 1000.0 / 100 / 2;
    std::cout << "  Large message (10KB): " << large_avg << " ms/op" << std::endl;

    std::cout << "  ✓ Performance measured" << std::endl;
}

// 测试4：完整加密流程模拟
void test_complete_encryption_flow() {
    std::cout << "\n[TEST] Complete Encryption Flow Simulation" << std::endl;

    // 1. 生成CTRU密钥对
    std::cout << "  Step 1: Generate CTRU keypair..." << std::endl;
    auto start = high_resolution_clock::now();
    auto [receiver_pk, receiver_sk] = CTRU_KEM::keygen();
    auto end = high_resolution_clock::now();
    auto keygen_time = duration_cast<microseconds>(end - start).count() / 1000.0;
    std::cout << "    Time: " << keygen_time << " ms" << std::endl;

    // 2. 生成追溯标签
    std::cout << "  Step 2: Generate trace tag..." << std::endl;
    auto seed_k = random_bytes(32);
    uint32_t epoch = 100;
    std::vector<uint8_t> tag_input = {'T', 'A', 'G'};
    tag_input.push_back((epoch >> 24) & 0xFF);
    tag_input.push_back((epoch >> 16) & 0xFF);
    tag_input.push_back((epoch >> 8) & 0xFF);
    tag_input.push_back(epoch & 0xFF);

    start = high_resolution_clock::now();
    auto trace_tag = KMAC256::compute(seed_k, tag_input, 32, "TRACE");
    end = high_resolution_clock::now();
    auto tag_time = duration_cast<microseconds>(end - start).count() / 1000.0;
    std::cout << "    Time: " << tag_time << " ms" << std::endl;

    // 3. KEM封装
    std::cout << "  Step 3: KEM encapsulation..." << std::endl;
    start = high_resolution_clock::now();
    auto [c_kem, shared_secret] = CTRU_KEM::encaps(receiver_pk);
    end = high_resolution_clock::now();
    auto encaps_time = duration_cast<microseconds>(end - start).count() / 1000.0;
    std::cout << "    Time: " << encaps_time << " ms" << std::endl;

    // 4. AEAD加密
    std::cout << "  Step 4: AEAD encryption..." << std::endl;
    std::vector<uint8_t> message = {'H', 'e', 'l', 'l', 'o', ',', ' ', 'W', 'o', 'r', 'l', 'd', '!'};
    std::vector<uint8_t> aad;
    aad.insert(aad.end(), trace_tag.begin(), trace_tag.end());
    aad.insert(aad.end(), c_kem.begin(), c_kem.begin() + 32);  // 部分c_kem作为AAD

    auto nonce = random_bytes(12);

    start = high_resolution_clock::now();
    auto c_aead = AEAD::encrypt(shared_secret, nonce, message, aad);
    end = high_resolution_clock::now();
    auto aead_enc_time = duration_cast<microseconds>(end - start).count() / 1000.0;
    std::cout << "    Time: " << aead_enc_time << " ms" << std::endl;

    std::cout << "  Encryption complete:" << std::endl;
    std::cout << "    c_kem size: " << c_kem.size() << " bytes" << std::endl;
    std::cout << "    c_aead size: " << c_aead.size() << " bytes" << std::endl;
    std::cout << "    trace_tag size: " << trace_tag.size() << " bytes" << std::endl;
    std::cout << "    Total overhead: " << (c_kem.size() + c_aead.size() - message.size() + trace_tag.size()) << " bytes" << std::endl;

    // 5. KEM解封
    std::cout << "  Step 5: KEM decapsulation..." << std::endl;
    start = high_resolution_clock::now();
    auto recovered_ss = CTRU_KEM::decaps(receiver_sk, c_kem);
    end = high_resolution_clock::now();
    auto decaps_time = duration_cast<microseconds>(end - start).count() / 1000.0;
    std::cout << "    Time: " << decaps_time << " ms" << std::endl;
    assert(recovered_ss == shared_secret);
    std::cout << "    ✓ Shared secret matches" << std::endl;

    // 6. AEAD解密
    std::cout << "  Step 6: AEAD decryption..." << std::endl;
    start = high_resolution_clock::now();
    auto recovered_msg = AEAD::decrypt(recovered_ss, nonce, c_aead, aad);
    end = high_resolution_clock::now();
    auto aead_dec_time = duration_cast<microseconds>(end - start).count() / 1000.0;
    std::cout << "    Time: " << aead_dec_time << " ms" << std::endl;
    assert(recovered_msg == message);
    std::cout << "    ✓ Message recovered correctly" << std::endl;

    // 性能总结
    double total_enc_time = encaps_time + aead_enc_time + tag_time;
    double total_dec_time = decaps_time + aead_dec_time;

    std::cout << "\n  Performance Summary:" << std::endl;
    std::cout << "    Keygen: " << keygen_time << " ms" << std::endl;
    std::cout << "    Encryption (total): " << total_enc_time << " ms" << std::endl;
    std::cout << "      - Trace tag: " << tag_time << " ms" << std::endl;
    std::cout << "      - KEM encaps: " << encaps_time << " ms" << std::endl;
    std::cout << "      - AEAD enc: " << aead_enc_time << " ms" << std::endl;
    std::cout << "    Decryption (total): " << total_dec_time << " ms" << std::endl;
    std::cout << "      - KEM decaps: " << decaps_time << " ms" << std::endl;
    std::cout << "      - AEAD dec: " << aead_dec_time << " ms" << std::endl;
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "NTRU-VRSC: Simplified Integration Tests" << std::endl;
    std::cout << "========================================" << std::endl;

    srand(time(NULL));

    try {
        test_trace_tag_generation();
        test_ctru_kem_performance();
        test_aead_performance();
        test_complete_encryption_flow();

        std::cout << "\n========================================" << std::endl;
        std::cout << "All Integration tests PASSED ✓" << std::endl;
        std::cout << "========================================" << std::endl;

        return 0;
    } catch (const std::exception& e) {
        std::cerr << "\n✗ TEST FAILED: " << e.what() << std::endl;
        return 1;
    }
}
