//
// NTRU-VRSC: AES-256-GCM AEAD Implementation
// Copyright (C) 2024
//
// SPDX-License-Identifier: GPL-2.0-or-later
//

#include "AEAD.h"
#include <openssl/evp.h>
#include <openssl/err.h>
#include <cstring>
#include <iostream>

namespace veins {

void AEAD::validateParams(
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& nonce)
{
    if (key.size() != KEY_SIZE) {
        throw std::invalid_argument("Key must be 32 bytes for AES-256");
    }
    if (nonce.size() != NONCE_SIZE) {
        throw std::invalid_argument("Nonce must be 12 bytes for GCM");
    }
}

std::vector<uint8_t> AEAD::encrypt(
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& nonce,
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& aad)
{
    validateParams(key, nonce);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        throw std::runtime_error("Failed to create cipher context");
    }

    try {
        // 1. 初始化加密操作
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
            throw std::runtime_error("Failed to initialize AES-256-GCM");
        }

        // 2. 设置nonce长度（必须在设置key/nonce之前）
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_SIZE, nullptr) != 1) {
            throw std::runtime_error("Failed to set nonce length");
        }

        // 3. 设置key和nonce
        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) {
            throw std::runtime_error("Failed to set key and nonce");
        }

        // 4. 提供AAD（如果有）
        int len = 0;
        if (!aad.empty()) {
            if (EVP_EncryptUpdate(ctx, nullptr, &len, aad.data(), aad.size()) != 1) {
                throw std::runtime_error("Failed to process AAD");
            }
        }

        // 5. 加密明文
        std::vector<uint8_t> ciphertext(plaintext.size() + TAG_SIZE);
        int ciphertext_len = 0;

        if (!plaintext.empty()) {
            if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len,
                                  plaintext.data(), plaintext.size()) != 1) {
                throw std::runtime_error("Failed to encrypt plaintext");
            }
            ciphertext_len = len;
        }

        // 6. 完成加密
        if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + ciphertext_len, &len) != 1) {
            throw std::runtime_error("Failed to finalize encryption");
        }
        ciphertext_len += len;

        // 7. 获取tag（16字节）
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_SIZE,
                                ciphertext.data() + ciphertext_len) != 1) {
            throw std::runtime_error("Failed to get authentication tag");
        }

        // 8. 调整大小为 ciphertext_len + TAG_SIZE
        ciphertext.resize(ciphertext_len + TAG_SIZE);

        EVP_CIPHER_CTX_free(ctx);
        return ciphertext;

    } catch (...) {
        if (ctx != nullptr) {  // ✅ 只释放非空指针
            EVP_CIPHER_CTX_free(ctx);
        }
        throw;
    }
}

std::vector<uint8_t> AEAD::decrypt(
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& nonce,
    const std::vector<uint8_t>& ciphertext_with_tag,
    const std::vector<uint8_t>& aad)
{
    validateParams(key, nonce);

    if (ciphertext_with_tag.size() < TAG_SIZE) {
        throw std::invalid_argument("Ciphertext too short (missing tag)");
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        throw std::runtime_error("Failed to create cipher context");
    }

    try {
        // 分离密文和tag
        size_t ciphertext_len = ciphertext_with_tag.size() - TAG_SIZE;
        const uint8_t* ciphertext_ptr = ciphertext_with_tag.data();
        const uint8_t* tag_ptr = ciphertext_with_tag.data() + ciphertext_len;

        // 1. 初始化解密操作
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
            throw std::runtime_error("Failed to initialize AES-256-GCM");
        }

        // 2. 设置nonce长度
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_SIZE, nullptr) != 1) {
            throw std::runtime_error("Failed to set nonce length");
        }

        // 3. 设置key和nonce
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) {
            throw std::runtime_error("Failed to set key and nonce");
        }

        // 4. 提供AAD（如果有）
        int len = 0;
        if (!aad.empty()) {
            if (EVP_DecryptUpdate(ctx, nullptr, &len, aad.data(), aad.size()) != 1) {
                throw std::runtime_error("Failed to process AAD");
            }
        }

        // 5. 解密密文
        std::vector<uint8_t> plaintext(ciphertext_len);
        int plaintext_len = 0;

        if (ciphertext_len > 0) {
            if (EVP_DecryptUpdate(ctx, plaintext.data(), &len,
                                  ciphertext_ptr, ciphertext_len) != 1) {
                throw std::runtime_error("Failed to decrypt ciphertext");
            }
            plaintext_len = len;
        }

        // 6. 设置期望的tag
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_SIZE,
                                const_cast<uint8_t*>(tag_ptr)) != 1) {
            throw std::runtime_error("Failed to set authentication tag");
        }

        // 7. 完成解密（会验证tag）
        // 使用栈上临时缓冲区，避免vector越界访问
        uint8_t final_block[16];  // AES块大小
        int final_len = 0;
        int ret = EVP_DecryptFinal_ex(ctx, final_block, &final_len);

        if (ret != 1) {
            // Tag验证失败
            EVP_CIPHER_CTX_free(ctx);
            ctx = nullptr;  // 避免catch块double free
            throw std::runtime_error("Authentication tag verification failed");
        }

        // 如果有额外数据（GCM通常为0），追加到plaintext
        if (final_len > 0) {
            plaintext.resize(plaintext_len + final_len);
            std::memcpy(plaintext.data() + plaintext_len, final_block, final_len);
            plaintext_len += final_len;
        } else {
            plaintext.resize(plaintext_len);
        }

        EVP_CIPHER_CTX_free(ctx);
        return plaintext;

    } catch (...) {
        if (ctx != nullptr) {  // ✅ 只释放非空指针，避免double free
            EVP_CIPHER_CTX_free(ctx);
        }
        throw;
    }
}

} // namespace veins
