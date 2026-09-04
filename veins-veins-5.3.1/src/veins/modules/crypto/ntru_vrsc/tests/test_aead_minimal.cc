//
// 最小化测试 - 隔离段错误
//

#include "../AEAD.h"
#include <iostream>
#include <cstring>

using namespace veins;

int main() {
    std::cout << "=== Minimal AEAD Segfault Test ===" << std::endl;

    // 固定的测试数据
    std::vector<uint8_t> key(32, 0xAA);
    std::vector<uint8_t> nonce(12, 0xBB);
    std::vector<uint8_t> plaintext = {'T', 'e', 's', 't'};
    std::vector<uint8_t> aad = {'A', 'D'};

    std::cout << "Step 1: Encrypting..." << std::endl;
    auto ciphertext = AEAD::encrypt(key, nonce, plaintext, aad);
    std::cout << "  Ciphertext size: " << ciphertext.size() << std::endl;

    std::cout << "Step 2: Decrypting (valid)..." << std::endl;
    auto decrypted = AEAD::decrypt(key, nonce, ciphertext, aad);
    std::cout << "  Decrypted size: " << decrypted.size() << std::endl;

    std::cout << "Step 3: Tampering ciphertext..." << std::endl;
    ciphertext[0] ^= 0x01;

    std::cout << "Step 4: Attempting decrypt (should fail)..." << std::endl;
    try {
        std::cout << "  Before decrypt call" << std::endl;
        auto bad_decrypt = AEAD::decrypt(key, nonce, ciphertext, aad);
        std::cout << "  ✗ Should not reach here!" << std::endl;
    } catch (const std::runtime_error& e) {
        std::cout << "  ✓ Caught exception: " << e.what() << std::endl;
    } catch (const std::exception& e) {
        std::cout << "  ✓ Caught std::exception: " << e.what() << std::endl;
    } catch (...) {
        std::cout << "  ✓ Caught unknown exception" << std::endl;
    }

    std::cout << "\n=== Test completed ===" << std::endl;
    return 0;
}
