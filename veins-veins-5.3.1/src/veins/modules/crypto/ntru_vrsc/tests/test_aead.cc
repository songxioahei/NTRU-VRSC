//
// NTRU-VRSC: Unit Tests for AES-256-GCM AEAD
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "../AEAD.h"
#include <iostream>
#include <cassert>
#include <cstring>

using namespace veins;

// 辅助函数：生成随机字节
std::vector<uint8_t> random_bytes(size_t len) {
    std::vector<uint8_t> result(len);
    for (size_t i = 0; i < len; i++) {
        result[i] = rand() % 256;
    }
    return result;
}

// 测试1：加密解密往返
void test_aead_roundtrip() {
    std::cout << "\n[TEST] AEAD Encrypt-Decrypt Roundtrip" << std::endl;

    auto key = random_bytes(32);
    auto nonce = random_bytes(12);
    std::vector<uint8_t> plaintext = {'H', 'e', 'l', 'l', 'o', ' ', 'W', 'o', 'r', 'l', 'd'};
    std::vector<uint8_t> aad = {'A', 'A', 'D'};

    // 加密
    auto ciphertext = AEAD::encrypt(key, nonce, plaintext, aad);

    // 验证密文长度
    assert(ciphertext.size() == plaintext.size() + 16);  // plaintext + 16B tag
    std::cout << "✓ Ciphertext length correct (" << ciphertext.size() << " bytes)" << std::endl;

    // 解密
    auto decrypted = AEAD::decrypt(key, nonce, ciphertext, aad);

    // 验证解密结果
    assert(decrypted == plaintext);
    std::cout << "✓ Decryption successful, plaintext recovered" << std::endl;
}

// 测试2：Tag验证失败
void test_aead_tag_verification() {
    std::cout << "\n[TEST] AEAD Tag Verification" << std::endl;

    auto key = random_bytes(32);
    auto nonce = random_bytes(12);
    std::vector<uint8_t> plaintext = {'T', 'e', 's', 't'};
    std::vector<uint8_t> aad = {'A', 'D'};

    auto ciphertext = AEAD::encrypt(key, nonce, plaintext, aad);

    // 篡改密文
    ciphertext[0] ^= 0x01;

    // 解密应该失败
    bool caught_exception = false;
    try {
        AEAD::decrypt(key, nonce, ciphertext, aad);
    } catch (const std::runtime_error& e) {
        caught_exception = true;
        std::cout << "✓ Tag verification failed as expected: " << e.what() << std::endl;
    }

    assert(caught_exception);
}

// 测试3：AAD验证
void test_aead_aad_mismatch() {
    std::cout << "\n[TEST] AEAD AAD Mismatch" << std::endl;

    auto key = random_bytes(32);
    auto nonce = random_bytes(12);
    std::vector<uint8_t> plaintext = {'D', 'a', 't', 'a'};
    std::vector<uint8_t> aad1 = {'A', 'A', 'D', '1'};
    std::vector<uint8_t> aad2 = {'A', 'A', 'D', '2'};

    // 用aad1加密
    auto ciphertext = AEAD::encrypt(key, nonce, plaintext, aad1);

    // 用aad2解密应该失败
    bool caught_exception = false;
    try {
        AEAD::decrypt(key, nonce, ciphertext, aad2);
    } catch (const std::runtime_error& e) {
        caught_exception = true;
        std::cout << "✓ AAD mismatch detected: " << e.what() << std::endl;
    }

    assert(caught_exception);
}

// 测试4：空明文
void test_aead_empty_plaintext() {
    std::cout << "\n[TEST] AEAD Empty Plaintext" << std::endl;

    auto key = random_bytes(32);
    auto nonce = random_bytes(12);
    std::vector<uint8_t> plaintext;  // 空
    std::vector<uint8_t> aad = {'A', 'A', 'D'};

    auto ciphertext = AEAD::encrypt(key, nonce, plaintext, aad);
    assert(ciphertext.size() == 16);  // 只有tag
    std::cout << "✓ Empty plaintext encrypted (tag only: 16 bytes)" << std::endl;

    auto decrypted = AEAD::decrypt(key, nonce, ciphertext, aad);
    assert(decrypted.empty());
    std::cout << "✓ Empty plaintext decrypted correctly" << std::endl;
}

// 测试5：大数据量
void test_aead_large_data() {
    std::cout << "\n[TEST] AEAD Large Data" << std::endl;

    auto key = random_bytes(32);
    auto nonce = random_bytes(12);
    auto plaintext = random_bytes(10000);  // 10KB
    std::vector<uint8_t> aad = {'L', 'A', 'R', 'G', 'E'};

    auto ciphertext = AEAD::encrypt(key, nonce, plaintext, aad);
    assert(ciphertext.size() == plaintext.size() + 16);
    std::cout << "✓ Large data encrypted (10000 bytes → "
              << ciphertext.size() << " bytes)" << std::endl;

    auto decrypted = AEAD::decrypt(key, nonce, ciphertext, aad);
    assert(decrypted == plaintext);
    std::cout << "✓ Large data decrypted correctly" << std::endl;
}

// 测试6：参数验证
void test_aead_invalid_params() {
    std::cout << "\n[TEST] AEAD Invalid Parameters" << std::endl;

    auto valid_key = random_bytes(32);
    auto valid_nonce = random_bytes(12);
    auto plaintext = random_bytes(16);
    std::vector<uint8_t> aad;

    // 错误的密钥长度
    bool caught = false;
    try {
        auto bad_key = random_bytes(16);  // 应该是32
        AEAD::encrypt(bad_key, valid_nonce, plaintext, aad);
    } catch (const std::invalid_argument& e) {
        caught = true;
        std::cout << "✓ Invalid key size rejected: " << e.what() << std::endl;
    }
    assert(caught);

    // 错误的nonce长度
    caught = false;
    try {
        auto bad_nonce = random_bytes(16);  // 应该是12
        AEAD::encrypt(valid_key, bad_nonce, plaintext, aad);
    } catch (const std::invalid_argument& e) {
        caught = true;
        std::cout << "✓ Invalid nonce size rejected: " << e.what() << std::endl;
    }
    assert(caught);
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "NTRU-VRSC: AES-256-GCM AEAD Unit Tests" << std::endl;
    std::cout << "========================================" << std::endl;

    srand(time(NULL));

    try {
        test_aead_roundtrip();
        test_aead_tag_verification();
        test_aead_aad_mismatch();
        test_aead_empty_plaintext();
        test_aead_large_data();
        test_aead_invalid_params();

        std::cout << "\n========================================" << std::endl;
        std::cout << "All AEAD tests PASSED ✓" << std::endl;
        std::cout << "========================================" << std::endl;

        return 0;
    } catch (const std::exception& e) {
        std::cerr << "\n✗ TEST FAILED: " << e.what() << std::endl;
        return 1;
    }
}
