#!/bin/bash
# NTRU-VRSC 测试运行脚本
# Copyright (C) 2024

set -e  # 遇到错误立即退出

echo "========================================"
echo "NTRU-VRSC Test Suite Runner"
echo "========================================"
echo ""

# 颜色定义
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# 测试结果统计
TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

# 运行单个测试
run_test() {
    local test_name=$1
    local test_bin=$2

    echo "----------------------------------------"
    echo "Running: $test_name"
    echo "----------------------------------------"

    TOTAL_TESTS=$((TOTAL_TESTS + 1))

    if ./$test_bin; then
        echo -e "${GREEN}✓ $test_name PASSED${NC}"
        PASSED_TESTS=$((PASSED_TESTS + 1))
        return 0
    else
        echo -e "${RED}✗ $test_name FAILED${NC}"
        FAILED_TESTS=$((FAILED_TESTS + 1))
        return 1
    fi
}

# 检查是否在正确的目录
if [ ! -f "Makefile" ]; then
    echo -e "${RED}Error: Must be run from tests directory${NC}"
    exit 1
fi

# 清理旧的二进制文件
echo "Cleaning old binaries..."
make clean > /dev/null 2>&1 || true

# 编译测试
echo ""
echo "========================================"
echo "Building Tests"
echo "========================================"
echo ""

if make -j$(nproc); then
    echo -e "${GREEN}✓ All tests compiled successfully${NC}"
else
    echo -e "${RED}✗ Compilation failed${NC}"
    exit 1
fi

# 运行测试
echo ""
echo "========================================"
echo "Running Tests"
echo "========================================"
echo ""

# 运行各个测试
run_test "KMAC256" "test_kmac256" || true
echo ""

run_test "AEAD (AES-256-GCM)" "test_aead" || true
echo ""

run_test "Chain Hash Functions" "test_hash_functions" || true
echo ""

run_test "CTRU-KEM Wrapper" "test_ctru_wrapper" || true
echo ""

# 打印总结
echo "========================================"
echo "Test Summary"
echo "========================================"
echo ""
echo "Total Tests:  $TOTAL_TESTS"
echo -e "Passed:       ${GREEN}$PASSED_TESTS${NC}"
echo -e "Failed:       ${RED}$FAILED_TESTS${NC}"
echo ""

if [ $FAILED_TESTS -eq 0 ]; then
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}All Tests PASSED! ✓${NC}"
    echo -e "${GREEN}========================================${NC}"
    exit 0
else
    echo -e "${RED}========================================${NC}"
    echo -e "${RED}Some Tests FAILED! ✗${NC}"
    echo -e "${RED}========================================${NC}"
    exit 1
fi
