//
// 超级详细调试版本
//

#include "../AEAD.h"
#include <iostream>
#include <cstring>

using namespace veins;

int main() {
    std::cout << "=== Debug AEAD Step by Step ===" << std::endl;

    // 固定的测试数据
    std::vector<uint8_t> key(32, 0xAA);
    std::vector<uint8_t> nonce(12, 0xBB);
    std::vector<uint8_t> plaintext = {'T', 'e', 's', 't'};
    std::vector<uint8_t> aad = {'A', 'D'};

    std::cout << "\n--- Phase 1: Normal encryption/decryption ---" << std::endl;
    std::cout << "Encrypting..." << std::endl;
    auto ciphertext = AEAD::encrypt(key, nonce, plaintext, aad);
    std::cout << "Encrypted. Size: " << ciphertext.size() << std::endl;

    std::cout << "Decrypting..." << std::endl;
    auto decrypted = AEAD::decrypt(key, nonce, ciphertext, aad);
    std::cout << "Decrypted. Size: " << decrypted.size() << std::endl;
    std::cout << "Phase 1 OK\n" << std::endl;

    std::cout << "--- Phase 2: Test with tampered ciphertext ---" << std::endl;

    // 重新加密获取新的密文
    std::cout << "Re-encrypting..." << std::endl;
    auto ciphertext2 = AEAD::encrypt(key, nonce, plaintext, aad);
    std::cout << "Re-encrypted. Size: " << ciphertext2.size() << std::endl;

    std::cout << "Ciphertext bytes: ";
    for (size_t i = 0; i < std::min(ciphertext2.size(), size_t(8)); i++) {
        printf("%02x ", ciphertext2[i]);
    }
    std::cout << "..." << std::endl;

    std::cout << "Tampering byte 0..." << std::endl;
    ciphertext2[0] ^= 0x01;

    std::cout << "After tampering: ";
    for (size_t i = 0; i < std::min(ciphertext2.size(), size_t(8)); i++) {
        printf("%02x ", ciphertext2[i]);
    }
    std::cout << "..." << std::endl;

    std::cout << "\n>>> About to call decrypt with bad data <<<" << std::endl;
    std::cout << "Key size: " << key.size() << std::endl;
    std::cout << "Nonce size: " << nonce.size() << std::endl;
    std::cout << "Ciphertext size: " << ciphertext2.size() << std::endl;
    std::cout << "AAD size: " << aad.size() << std::endl;

    std::cout << "\n>>> Entering try block <<<" << std::endl;
    fflush(stdout);

    try {
        std::cout << ">>> Calling AEAD::decrypt() <<<" << std::endl;
        fflush(stdout);

        auto bad_decrypt = AEAD::decrypt(key, nonce, ciphertext2, aad);

        std::cout << ">>> Returned from decrypt() - THIS SHOULD NOT HAPPEN <<<" << std::endl;
        std::cout << "✗ Should have thrown exception!" << std::endl;
        return 1;

    } catch (const std::runtime_error& e) {
        std::cout << ">>> Caught runtime_error <<<" << std::endl;
        std::cout << "✓ Exception: " << e.what() << std::endl;

    } catch (const std::exception& e) {
        std::cout << ">>> Caught std::exception <<<" << std::endl;
        std::cout << "Exception: " << e.what() << std::endl;

    } catch (...) {
        std::cout << ">>> Caught unknown exception <<<" << std::endl;
    }

    std::cout << "\n>>> Exited try block successfully <<<" << std::endl;
    std::cout << "\n=== All phases completed ===" << std::endl;
    return 0;
}
