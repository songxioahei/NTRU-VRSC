# Makefile for NTRU-VRSC Unit Tests
# Copyright (C) 2024
#
# Uses the third-party code vendored into the Veins project tree:
#   third_party/ntru_vrsc/{ctru,falcon,sha3,gmp}

# ============================================================================
# Compiler configuration
# ============================================================================

CXX = g++
CC = gcc
CXXFLAGS = -std=c++20 -Wall -Wextra -O2 -g
CTRU_CFLAGS = -O2 -g -fPIC -march=native -DCTRU_ALPHA=3

# ============================================================================
# Path configuration
# ============================================================================

SRC_DIR = ..
THIRD_PARTY = ../../../../../../third_party/ntru_vrsc
CTRU_DIR = $(THIRD_PARTY)/ctru

INCLUDES = -I$(SRC_DIR) \
           -I$(THIRD_PARTY) \
           -I$(THIRD_PARTY)/ctru \
           -I$(THIRD_PARTY)/falcon/include \
           -I$(THIRD_PARTY)/falcon/sha3/include \
           -I$(THIRD_PARTY)/sha3/include \
           -I$(THIRD_PARTY)/gmp/include

# OpenSSL for AES-256-GCM
LDFLAGS = -lcrypto

# ============================================================================
# Sources under test
# ============================================================================

KMAC256_SRC = $(SRC_DIR)/KMAC256.cc
AEAD_SRC = $(SRC_DIR)/AEAD.cc
HASH_SRC = $(SRC_DIR)/ChainHashFunctions.cc
CTRU_SRC = $(SRC_DIR)/CTRUWrapper.cc
POLY_SRC = $(SRC_DIR)/PolynomialRing.cc
BIGINT_SRC = $(SRC_DIR)/BigInteger.cc

# chain signcrypt test needs the Falcon-based keygen/sampler and GMP
CHAIN_SRCS = $(SRC_DIR)/ChainSigncrypt.cc \
             $(SRC_DIR)/ChainRingSignature.cc \
             $(SRC_DIR)/NTRUKeyGen.cc \
             $(SRC_DIR)/FFOSampler.cc \
             $(SRC_DIR)/GaussianSampler.cc \
             $(POLY_SRC) $(BIGINT_SRC) \
             $(SRC_DIR)/HashFunctions.cc \
             $(HASH_SRC) $(KMAC256_SRC) $(AEAD_SRC) $(CTRU_SRC)

GMP_LIB = /usr/lib/x86_64-linux-gnu/libgmp.so.10

# CTRU reference implementation is C; compile it with the C compiler.
CTRU_CSRCS = $(wildcard $(CTRU_DIR)/*.c)
CTRU_OBJS = $(patsubst $(CTRU_DIR)/%.c,ctru_%.o,$(CTRU_CSRCS))

# ============================================================================
# Targets
# ============================================================================

TESTS = test_kmac256 test_aead test_hash_functions test_ctru_wrapper test_integration test_chain_signcrypt

.PHONY: all clean run-tests run-benchmark

all: $(TESTS) benchmark_protocol

%.o: $(SRC_DIR)/%.cc
	$(CXX) $(CXXFLAGS) $(INCLUDES) -c $< -o $@

ctru_%.o: $(CTRU_DIR)/%.c
	$(CC) $(CTRU_CFLAGS) -I$(CTRU_DIR) -c $< -o $@

test_kmac256: test_kmac256.cc $(KMAC256_SRC)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ $^ $(LDFLAGS)
	@echo "✓ Built test_kmac256"

test_aead: test_aead.cc $(AEAD_SRC)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ $^ $(LDFLAGS)
	@echo "✓ Built test_aead"

test_hash_functions: test_hash_functions.cc $(HASH_SRC) $(KMAC256_SRC) $(POLY_SRC) $(BIGINT_SRC)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ $^ $(LDFLAGS)
	@echo "✓ Built test_hash_functions"

test_ctru_wrapper: test_ctru_wrapper.cc $(CTRU_SRC) $(CTRU_OBJS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ test_ctru_wrapper.cc $(CTRU_SRC) $(CTRU_OBJS) $(LDFLAGS)
	@echo "✓ Built test_ctru_wrapper"

test_integration: test_integration.cc $(KMAC256_SRC) $(AEAD_SRC) $(CTRU_SRC) $(CTRU_OBJS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ test_integration.cc $(KMAC256_SRC) $(AEAD_SRC) $(CTRU_SRC) $(CTRU_OBJS) $(LDFLAGS)
	@echo "✓ Built test_integration"

test_chain_signcrypt: test_chain_signcrypt.cc $(CHAIN_SRCS) $(CTRU_OBJS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ test_chain_signcrypt.cc $(CHAIN_SRCS) $(CTRU_OBJS) $(LDFLAGS) $(GMP_LIB)
	@echo "✓ Built test_chain_signcrypt"

benchmark_protocol: benchmark_protocol.cc $(CHAIN_SRCS) $(CTRU_OBJS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) -o $@ benchmark_protocol.cc $(CHAIN_SRCS) $(CTRU_OBJS) $(LDFLAGS) $(GMP_LIB)
	@echo "✓ Built benchmark_protocol"

# ============================================================================
# Run tests
# ============================================================================

run-tests: all
	@echo ""
	@echo "========================================"
	@echo "Running NTRU-VRSC Unit Tests"
	@echo "========================================"
	@echo ""
	@./test_kmac256
	@echo ""
	@./test_aead
	@echo ""
	@./test_hash_functions
	@echo ""
	@./test_ctru_wrapper
	@echo ""
	@./test_integration
	@echo ""
	@./test_chain_signcrypt
	@echo ""
	@echo "========================================"
	@echo "All tests completed"
	@echo "========================================"

run-benchmark: benchmark_protocol
	./benchmark_protocol

# ============================================================================
# Clean
# ============================================================================

clean:
	rm -f $(TESTS) benchmark_protocol *.o *.d
	@echo "✓ Cleaned test binaries"

# ============================================================================
# Help
# ============================================================================

help:
	@echo "NTRU-VRSC Test Suite"
	@echo ""
	@echo "Targets:"
	@echo "  make              - Build all tests"
	@echo "  make run-tests    - Build and run all tests"
	@echo "  make clean        - Remove test binaries"
	@echo "  make help         - Show this help"
