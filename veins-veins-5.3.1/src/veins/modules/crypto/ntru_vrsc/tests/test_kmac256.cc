//
// NTRU-VRSC: Unit Tests for KMAC256
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "../KMAC256.h"
#include <iostream>
#include <cassert>
#include <iomanip>

using namespace veins;

// 辅助函数：打印字节数组
void print_hex(const std::vector<uint8_t>& data, const std::string& label) {
    std::cout << label << ": ";
    for (auto byte : data) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)byte;
    }
    std::cout << std::dec << std::endl;
}

// 测试1：基本功能测试
void test_kmac256_basic() {
    std::cout << "\n[TEST] KMAC256 Basic Functionality" << std::endl;

    std::vector<uint8_t> key = {0x01, 0x02, 0x03, 0x04};
    std::vector<uint8_t> data = {0x05, 0x06, 0x07, 0x08};

    auto result = KMAC256::compute(key, data, 32, "TEST");

    assert(result.size() == 32);
    std::cout << "✓ Output length correct (32 bytes)" << std::endl;

    print_hex(result, "KMAC256 output");
}

// 测试2：域分离测试
void test_kmac256_domain_separation() {
    std::cout << "\n[TEST] KMAC256 Domain Separation" << std::endl;

    std::vector<uint8_t> key(32, 0x42);
    std::vector<uint8_t> data(16, 0x33);

    auto tag1 = KMAC256::compute(key, data, 32, "TAG");
    auto tag2 = KMAC256::compute(key, data, 32, "SEED");
    auto tag3 = KMAC256::compute(key, data, 32, "TAG");

    assert(tag1 != tag2);
    std::cout << "✓ Different domains produce different outputs" << std::endl;

    assert(tag1 == tag3);
    std::cout << "✓ Same domain produces same output (deterministic)" << std::endl;
}

// 测试3：不同输出长度
void test_kmac256_output_lengths() {
    std::cout << "\n[TEST] KMAC256 Variable Output Length" << std::endl;

    std::vector<uint8_t> key(32, 0xAA);
    std::vector<uint8_t> data(16, 0xBB);

    auto out16 = KMAC256::compute(key, data, 16, "");
    auto out32 = KMAC256::compute(key, data, 32, "");
    auto out64 = KMAC256::compute(key, data, 64, "");

    assert(out16.size() == 16);
    assert(out32.size() == 32);
    assert(out64.size() == 64);

    std::cout << "✓ Variable output lengths work correctly" << std::endl;
}

// 测试4：空输入测试
void test_kmac256_empty_inputs() {
    std::cout << "\n[TEST] KMAC256 Empty Inputs" << std::endl;

    std::vector<uint8_t> key(32, 0x00);
    std::vector<uint8_t> empty;

    try {
        auto result = KMAC256::compute(key, empty, 32, "");
        std::cout << "✓ Empty data handled correctly" << std::endl;
    } catch (const std::exception& e) {
        std::cout << "✗ Failed on empty data: " << e.what() << std::endl;
        assert(false);
    }
}

// 测试5：追溯标签生成（实际场景）
void test_kmac256_trace_tag() {
    std::cout << "\n[TEST] KMAC256 Trace Tag Generation" << std::endl;

    // 模拟TA主密钥
    std::vector<uint8_t> msk(32, 0xFF);

    // 车辆ID
    std::string vehicle_id = "Vehicle_123";
    std::vector<uint8_t> id_bytes(vehicle_id.begin(), vehicle_id.end());

    // 生成seed_k
    auto seed_k = KMAC256::compute(msk, id_bytes, 32, "SEED");
    assert(seed_k.size() == 32);
    std::cout << "✓ seed_k generated (32 bytes)" << std::endl;

    // 生成追溯标签
    uint32_t epoch = 12345;
    std::vector<uint8_t> epoch_bytes = {
        (uint8_t)((epoch >> 24) & 0xFF),
        (uint8_t)((epoch >> 16) & 0xFF),
        (uint8_t)((epoch >> 8) & 0xFF),
        (uint8_t)(epoch & 0xFF)
    };

    auto tag = KMAC256::compute(seed_k, epoch_bytes, 32, "TAG");
    assert(tag.size() == 32);
    std::cout << "✓ Trace tag generated (32 bytes)" << std::endl;

    print_hex(seed_k, "seed_k");
    print_hex(tag, "tag");
}

int main() {
    std::cout << "========================================" << std::endl;
    std::cout << "NTRU-VRSC: KMAC256 Unit Tests" << std::endl;
    std::cout << "========================================" << std::endl;

    try {
        test_kmac256_basic();
        test_kmac256_domain_separation();
        test_kmac256_output_lengths();
        test_kmac256_empty_inputs();
        test_kmac256_trace_tag();

        std::cout << "\n========================================" << std::endl;
        std::cout << "All KMAC256 tests PASSED ✓" << std::endl;
        std::cout << "========================================" << std::endl;

        return 0;
    } catch (const std::exception& e) {
        std::cerr << "\n✗ TEST FAILED: " << e.what() << std::endl;
        return 1;
    }
}
