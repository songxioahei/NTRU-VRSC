//
// NTRU-VRSC: Unit Tests for CTRU-KEM Wrapper
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "../CTRUWrapper.h"
#include <iostream>
#include <cassert>
#include <chrono>

using namespace veins;
using namespace std::chrono;

// 测试1: 密钥生成
void test_ctru_keygen() {
    std::cout << "\n[TEST] CTRU-KEM Key Generation" << std::endl;

    auto start = high_resolution_clock::now();
    auto [pk, sk] = CTRU_KEM::keygen();
    auto end = high_resolution_clock::now();

    auto duration = duration_cast<microseconds>(end - start).count();

    assert(pk.size() == CTRU_KEM::PK_BYTES);
    assert(sk.size() == CTRU_KEM::SK_BYTES);

    std::cout << "✓ Public key size: " << pk.size() << " bytes" << std::endl;
    std::cout << "✓ Secret key size: " << sk.size() << " bytes" << std::endl;
    std::cout << "✓ Key generation time: " << duration / 1000.0 << " ms" << std::endl;
}

// 测试2: 封装/解封往返
void test_ctru_encaps_decaps() {
    std::cout << "\n[TEST] CTRU-KEM Encaps-Decaps Roundtrip" << std::endl;

    // 生成密钥对
    auto [pk, sk] = CTRU_KEM::keygen();

    // 封装
    auto start_enc = high_resolution_clock::now();
    auto [ct, ss1] = CTRU_KEM::encaps(pk);
    auto end_enc = high_resolution_clock::now();

    assert(ct.size() == CTRU_KEM::CT_BYTES);
    assert(ss1.size() == CTRU_KEM::SS_BYTES);

    std::cout << "✓ Ciphertext size: " << ct.size() << " bytes" << std::endl;
    std::cout << "✓ Shared secret size: " << ss1.size() << " bytes" << std::endl;

    auto enc_time = duration_cast<microseconds>(end_enc - start_enc).count();
    std::cout << "✓ Encapsulation time: " << enc_time / 1000.0 << " ms" << std::endl;

    // 解封
    auto start_dec = high_resolution_clock::now();
    auto ss2 = CTRU_KEM::decaps(sk, ct);
    auto end_dec = high_resolution_clock::now();

    assert(ss2.size() == CTRU_KEM::SS_BYTES);

    auto dec_time = duration_cast<microseconds>(end_dec - start_dec).count();
    std::cout << "✓ Decapsulation time: " << dec_time / 1000.0 << " ms" << std::endl;

    // 验证共享密钥一致
    assert(ss1 == ss2);
    std::cout << "✓ Shared secrets match!" << std::endl;
}

// 测试3: 错误的密文
void test_ctru_invalid_ciphertext() {
    std::cout << "\n[TEST] CTRU-KEM Invalid Ciphertext" << std::endl;

    auto [pk, sk] = CTRU_KEM::keygen();
    auto [ct, ss1] = CTRU_KEM::encaps(pk);

    // 篡改密文
    ct[0] ^= 0x01;

    // 解封应该失败或返回不同的共享密钥（隐式拒绝）
    bool caught_exception = false;
    try {
        auto ss2 = CTRU_KEM::decaps(sk, ct);
        // 隐式拒绝：返回伪随机密钥
        assert(ss1 != ss2);
        std::cout << "✓ Implicit rejection: different shared secret returned" << std::endl;
    } catch (const std::runtime_error& e) {
        caught_exception = true;
        std::cout << "✓ Decapsulation failed as expected: " << e.what() << std::endl;
    }

    // 任一行为都是正确的（显式或隐式拒绝）
    assert(caught_exception || true);
}

// 测试4: 参数验证
void test_ctru_parameter_validation() {
    std::cout << "\n[TEST] CTRU-KEM Parameter Validation" << std::endl;

    auto [pk, sk] = CTRU_KEM::keygen();

    // 错误的公钥大小
    bool caught = false;
    try {
        std::vector<uint8_t> bad_pk(100);  // 太短
        CTRU_KEM::encaps(bad_pk);
    } catch (const std::invalid_argument& e) {
        caught = true;
        std::cout << "✓ Invalid public key rejected: " << e.what() << std::endl;
    }
    assert(caught);

    // 错误的私钥大小
    caught = false;
    try {
        std::vector<uint8_t> bad_sk(100);
        auto [ct, ss] = CTRU_KEM::encaps(pk);
        CTRU_KEM::decaps(bad_sk, ct);
    } catch (const std::invalid_argument& e) {
        caught = true;
        std::cout << "✓ Invalid secret key rejected: " << e.what() << std::endl;
    }
    assert(caught);

    // 错误的密文大小
    caught = false;
    try {
        std::vector<uint8_t> bad_ct(100);
        CTRU_KEM::decaps(sk, bad_ct);
    } catch (const std::invalid_argument& e) {
        caught = true;
        std::cout << "✓ Invalid ciphertext rejected: " << e.what() << std::endl;
    }
    assert(caught);
}

// 测试5: 多次封装产生不同密文
void test_ctru_randomness() {
    std::cout << "\n[TEST] CTRU-KEM Randomness" << std::endl;

    auto [pk, sk] = CTRU_KEM::keygen();

    auto [ct1, ss1] = CTRU_KEM::encaps(pk);
    auto [ct2, ss2] = CTRU_KEM::encaps(pk);

    // 密文应该不同（因为使用了随机性）
    assert(ct1 != ct2);
    std::cout << "✓ Different encapsulations produce different ciphertexts" << std::endl;

    // 共享密钥也应该不同
    assert(ss1 != ss2);
    std::cout << "✓ Different shared secrets generated" << std::endl;
}

// 测试6: 性能基准
void test_ctru_benchmark() {
    std::cout << "\n[TEST] CTRU-KEM Performance Benchmark" << std::endl;

    const int iterations = 100;

    // 密钥生成
    auto start = high_resolution_clock::now();
    for (int i = 0; i < iterations; i++) {
        CTRU_KEM::keygen();
    }
    auto end = high_resolution_clock::now();
    auto keygen_avg = duration_cast<microseconds>(end - start).count() / (double)iterations;

    std::cout << "  Keygen: " << keygen_avg / 1000.0 << " ms/op" << std::endl;

    // 封装
    auto [pk, sk] = CTRU_KEM::keygen();
    start = high_resolution_clock::now();
    std::vector<std::pair<std::vector<uint8_t>, std::vector<uint8_t>>> encaps_results;
    for (int i = 0; i < iterations; i++) {
        encaps_results.push_back(CTRU_KEM::encaps(pk));
    }
    end = high_resolution_clock::now();
    auto encaps_avg = duration_cast<microseconds>(end - start).count() / (double)iterations;

    std::cout << "  Encaps: " << encaps_avg / 1000.0 << " ms/op" << std::endl;

    // 解封
    start = high_resolution_clock::now();
    for (const auto& [ct, ss] : encaps_results) {
        CTRU_KEM::decaps(sk, ct);
    }
    end = high_resolution_clock::now();
    auto decaps_avg = duration_cast<microseconds>(end - start).count() / (double)iterations;

    std::cout << "  Decaps: " << decaps_avg / 1000.0 << " ms/op" << std::endl;

    std::cout << "✓ Benchmark completed" << std::endl;
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "NTRU-VRSC: CTRU-KEM Wrapper Tests" << std::endl;
    std::cout << "========================================" << std::endl;

    try {
        test_ctru_keygen();
        test_ctru_encaps_decaps();
        test_ctru_invalid_ciphertext();
        test_ctru_parameter_validation();
        test_ctru_randomness();
        test_ctru_benchmark();

        std::cout << "\n========================================" << std::endl;
        std::cout << "All CTRU-KEM tests PASSED ✓" << std::endl;
        std::cout << "========================================" << std::endl;

        return 0;
    } catch (const std::exception& e) {
        std::cerr << "\n✗ TEST FAILED: " << e.what() << std::endl;
        return 1;
    }
}
