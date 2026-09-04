//
// NTRU-VRSC: Unit Tests for Chain Hash Functions
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "../ChainHashFunctions.h"
#include <iostream>
#include <cassert>
#include <set>
#include <map>

using namespace veins;

// 测试1: H_tgt 基本功能
void test_h_tgt_basic() {
    std::cout << "\n[TEST] H_tgt Basic Functionality" << std::endl;

    std::vector<uint8_t> input = {0x01, 0x02, 0x03, 0x04};
    int32_t n = 512;
    int32_t q = 12289;

    auto poly = HashToPoint(input, n, q);

    assert(poly.degree() == n);
    std::cout << "✓ Polynomial degree correct (" << n << ")" << std::endl;

    // 检查所有系数在[0, q)范围内
    for (int32_t i = 0; i < n; i++) {
        assert(poly[i] >= 0 && poly[i] < q);
    }
    std::cout << "✓ All coefficients in range [0, " << q << ")" << std::endl;
}

// 测试2: H_tgt 确定性
void test_h_tgt_deterministic() {
    std::cout << "\n[TEST] H_tgt Deterministic" << std::endl;

    std::vector<uint8_t> input = {0xAA, 0xBB, 0xCC, 0xDD};
    int32_t n = 512;
    int32_t q = 12289;

    auto poly1 = HashToPoint(input, n, q);
    auto poly2 = HashToPoint(input, n, q);

    // 相同输入应产生相同输出
    for (int32_t i = 0; i < n; i++) {
        assert(poly1[i] == poly2[i]);
    }

    std::cout << "✓ Deterministic: same input produces same output" << std::endl;
}

// 测试3: H_tgt 分布均匀性（简化统计测试）
void test_h_tgt_distribution() {
    std::cout << "\n[TEST] H_tgt Distribution (Simplified)" << std::endl;

    int32_t n = 512;
    int32_t q = 12289;
    std::map<int32_t, int> distribution;

    // 采样1000个多项式
    for (int i = 0; i < 1000; i++) {
        std::vector<uint8_t> input = {
            (uint8_t)(i & 0xFF),
            (uint8_t)((i >> 8) & 0xFF)
        };
        auto poly = HashToPoint(input, n, q);

        // 统计第一个系数的分布
        distribution[poly[0]]++;
    }

    // 检查是否有足够的分散性
    std::cout << "  Distribution covers " << distribution.size()
              << " distinct values" << std::endl;

    assert(distribution.size() > 500);  // 至少500个不同值
    std::cout << "✓ Distribution shows good spread" << std::endl;
}

// 测试4: H_chn 基本功能
void test_h_chn_basic() {
    std::cout << "\n[TEST] H_chn Basic Functionality" << std::endl;

    std::vector<uint8_t> input = {0x11, 0x22, 0x33, 0x44};
    auto output = H_chain(input);

    assert(output.size() == 32);
    std::cout << "✓ Output length correct (32 bytes)" << std::endl;

    // 打印前8字节
    std::cout << "  First 8 bytes: ";
    for (int i = 0; i < 8; i++) {
        printf("%02x", output[i]);
    }
    std::cout << "..." << std::endl;
}

// 测试5: H_chn 确定性
void test_h_chn_deterministic() {
    std::cout << "\n[TEST] H_chn Deterministic" << std::endl;

    std::vector<uint8_t> input = {0xFF, 0xEE, 0xDD, 0xCC};

    auto out1 = H_chain(input);
    auto out2 = H_chain(input);

    assert(out1 == out2);
    std::cout << "✓ Deterministic output" << std::endl;
}

// 测试6: H_chn 雪崩效应
void test_h_chn_avalanche() {
    std::cout << "\n[TEST] H_chn Avalanche Effect" << std::endl;

    std::vector<uint8_t> input1 = {0x00, 0x00, 0x00, 0x00};
    std::vector<uint8_t> input2 = {0x00, 0x00, 0x00, 0x01};  // 只改1bit

    auto out1 = H_chain(input1);
    auto out2 = H_chain(input2);

    // 计算汉明距离
    int diff_bits = 0;
    for (size_t i = 0; i < 32; i++) {
        uint8_t xor_byte = out1[i] ^ out2[i];
        for (int b = 0; b < 8; b++) {
            if (xor_byte & (1 << b)) diff_bits++;
        }
    }

    std::cout << "  Hamming distance: " << diff_bits << " / 256 bits ("
              << (diff_bits * 100.0 / 256) << "%)" << std::endl;

    // 期望约50%的bit翻转
    assert(diff_bits > 64 && diff_bits < 192);
    std::cout << "✓ Good avalanche effect" << std::endl;
}

// 测试7: UniformRq 基本功能
void test_uniform_rq_basic() {
    std::cout << "\n[TEST] UniformRq Basic Functionality" << std::endl;

    std::vector<uint8_t> seed = {0xAB, 0xCD, 0xEF, 0x01};
    int32_t n = 512;
    int32_t q = 12289;

    auto poly = UniformRq(seed, n, q);

    assert(poly.degree() == n);
    std::cout << "✓ Polynomial degree correct" << std::endl;

    // 检查范围
    for (int32_t i = 0; i < n; i++) {
        assert(poly[i] >= 0 && poly[i] < q);
    }
    std::cout << "✓ All coefficients in valid range" << std::endl;
}

// 测试8: UniformRq 确定性
void test_uniform_rq_deterministic() {
    std::cout << "\n[TEST] UniformRq Deterministic" << std::endl;

    std::vector<uint8_t> seed(32, 0x42);
    int32_t n = 512;
    int32_t q = 12289;

    auto poly1 = UniformRq(seed, n, q);
    auto poly2 = UniformRq(seed, n, q);

    for (int32_t i = 0; i < n; i++) {
        assert(poly1[i] == poly2[i]);
    }

    std::cout << "✓ Same seed produces same polynomial" << std::endl;
}

// 测试9: ComputeParamDigest
void test_param_digest() {
    std::cout << "\n[TEST] ComputeParamDigest" << std::endl;

    std::vector<uint8_t> params(62, 0x55);
    auto digest = ComputeParamDigest(params);

    assert(digest.size() == 32);
    std::cout << "✓ Digest length correct (32 bytes)" << std::endl;

    // 测试确定性
    auto digest2 = ComputeParamDigest(params);
    assert(digest == digest2);
    std::cout << "✓ Deterministic digest" << std::endl;
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "NTRU-VRSC: Chain Hash Functions Tests" << std::endl;
    std::cout << "========================================" << std::endl;

    try {
        test_h_tgt_basic();
        test_h_tgt_deterministic();
        test_h_tgt_distribution();
        test_h_chn_basic();
        test_h_chn_deterministic();
        test_h_chn_avalanche();
        test_uniform_rq_basic();
        test_uniform_rq_deterministic();
        test_param_digest();

        std::cout << "\n========================================" << std::endl;
        std::cout << "All Hash Function tests PASSED ✓" << std::endl;
        std::cout << "========================================" << std::endl;

        return 0;
    } catch (const std::exception& e) {
        std::cerr << "\n✗ TEST FAILED: " << e.what() << std::endl;
        return 1;
    }
}
