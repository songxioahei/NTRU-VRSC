# Makefile for NTRU-VRSC Unit Tests
# Copyright (C) 2024

# ============================================================================
# 编译器配置
# ============================================================================

CXX = g++
CXXFLAGS = -std=c++20 -Wall -Wextra -O2 -g

# ============================================================================
# 路径配置
# ============================================================================

# 源代码路径
SRC_DIR = ..
FALCON_ROOT = ../../../../../../falcon
CTRU_ROOT = ../../../../../../CTRU-main/CTRU-codes-ref

# 包含路径
INCLUDES = -I$(SRC_DIR) \
           -I$(FALCON_ROOT)/include \
           -I$(FALCON_ROOT)/sha3/include \
           -I$(CTRU_ROOT)

# ============================================================================
# 库配置
# ============================================================================

# OpenSSL
LDFLAGS = -lssl -lcrypto

# CTRU静态库
CTRU_LIB = $(CTRU_ROOT)/libctru.a

# ============================================================================
# 源文件
# ============================================================================

# 被测试的源文件
KMAC256_SRC = $(SRC_DIR)/KMAC256.cc
AEAD_SRC = $(SRC_DIR)/AEAD.cc
HASH_SRC = $(SRC_DIR)/ChainHashFunctions.cc
CTRU_SRC = $(SRC_DIR)/CTRUWrapper.cc
FALCON_SRC = $(SRC_DIR)/FalconWrapper.cc

# 测试文件
TEST_KMAC256 = test_kmac256.cc
TEST_AEAD = test_aead.cc
TEST_HASH = test_hash_functions.cc
TEST_CTRU = test_ctru_wrapper.cc

# ============================================================================
# 目标
# ============================================================================

TESTS = test_kmac256 test_aead test_hash_functions test_ctru_wrapper

.PHONY: all clean run-tests

all: $(TESTS)

# KMAC256测试
test_kmac256: $(TEST_KMAC256) $(KMAC256_SRC)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ $^ $(LDFLAGS)
	@echo "✓ Built test_kmac256"

# AEAD测试
test_aead: $(TEST_AEAD) $(AEAD_SRC)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ $^ $(LDFLAGS)
	@echo "✓ Built test_aead"

# 哈希函数测试
test_hash_functions: $(TEST_HASH) $(HASH_SRC) $(KMAC256_SRC)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ $^ $(LDFLAGS)
	@echo "✓ Built test_hash_functions"

# CTRU测试
test_ctru_wrapper: $(TEST_CTRU) $(CTRU_SRC) $(CTRU_LIB)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ $(TEST_CTRU) $(CTRU_SRC) $(CTRU_LIB) $(LDFLAGS)
	@echo "✓ Built test_ctru_wrapper"

# 构建CTRU库
$(CTRU_LIB):
	@echo "Building CTRU library..."
	cd $(CTRU_ROOT) && $(MAKE)

# ============================================================================
# 运行测试
# ============================================================================

run-tests: all
	@echo ""
	@echo "========================================"
	@echo "Running NTRU-VRSC Unit Tests"
	@echo "========================================"
	@echo ""
	@./test_kmac256 || exit 1
	@echo ""
	@./test_aead || exit 1
	@echo ""
	@./test_hash_functions || exit 1
	@echo ""
	@./test_ctru_wrapper || exit 1
	@echo ""
	@echo "========================================"
	@echo "All tests completed successfully! ✓"
	@echo "========================================"

# ============================================================================
# 清理
# ============================================================================

clean:
	rm -f $(TESTS) *.o
	@echo "✓ Cleaned test binaries"

clean-all: clean
	cd $(CTRU_ROOT) && $(MAKE) clean
	@echo "✓ Cleaned all"

# ============================================================================
# 帮助
# ============================================================================

help:
	@echo "NTRU-VRSC Test Suite"
	@echo ""
	@echo "Targets:"
	@echo "  make              - Build all tests"
	@echo "  make run-tests    - Build and run all tests"
	@echo "  make test_kmac256 - Build KMAC256 test only"
	@echo "  make test_aead    - Build AEAD test only"
	@echo "  make clean        - Remove test binaries"
	@echo "  make clean-all    - Remove tests and CTRU lib"
	@echo "  make help         - Show this help"
