#include "Trivium.hpp"
#include "util.hpp"
#include <iostream>
#include <vector>
#include <random>
#include <algorithm>
#include <functional>
#include <bitset>

int main() {
    // Generate an 80-bit key and IV
    std::vector<uint8_t> key = generate_secure_random_vector(10);  // 80 bits
    std::vector<uint8_t> iv = generate_secure_random_vector(10);   // 80 bits

    // Message to encrypt (example: "hello" in binary form)
    std::vector<uint8_t> message = {0b01101000, 0b01100101, 0b01101100, 0b01101100, 0b01101111};

    std::cout << "Message: ";
    for (auto byte : message) {
        std::cout << std::bitset<8>(byte) << " ";
    }
    std::cout << std::endl;

    // Initialize Trivium
    Trivium trivium(key, iv);

    // Generate the keystream for encryption
    std::vector<uint8_t> keyTrivium = trivium.generateKeystream(message.size() * 8);

    // Encrypt the message with the generated keystream
    std::vector<uint8_t> ciphertext = trivium.encrypt(message, keyTrivium);

    std::cout << "Ciphertext: ";
    for (auto byte : ciphertext) {
        std::cout << std::bitset<8>(byte) << " ";
    }
    std::cout << std::endl;

    // Reinitialize Trivium for decryption
    Trivium trivium_for_decryption(key, iv);

    // Use the same keystream for decryption
    std::vector<uint8_t> decrypted_message = trivium_for_decryption.decrypt(ciphertext, keyTrivium);

    std::cout << "Decrypted message: ";
    for (auto byte : decrypted_message) {
        std::cout << std::bitset<8>(byte) << " ";
    }
    std::cout << std::endl;

    return 0;
}

