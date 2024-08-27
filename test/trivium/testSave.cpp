#include "Trivium.hpp"
#include "KeyCtxManager.hpp"
#include "util.hpp"
#include <iostream>
#include <vector>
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
    std::vector<uint8_t> symCtx = trivium.encrypt(message, keyTrivium);

    // Print the loaded ciphertext
    std::cout << "Generated Ciphertext: ";
    for (auto byte : symCtx) {
        std::cout << std::bitset<8>(byte) << " ";
    }
    std::cout << std::endl;


    // Save the ciphertext to the "ciphertext" folder
    KeyCtxManager manager;
    manager.saveToFile("ciphertext/symCtx.bin", symCtx);

    // Load the ciphertext back from the file
    std::vector<uint8_t> loadedSymCtx = manager.loadFromFile("ciphertext/symCtx.bin");

    // Print the loaded ciphertext
    std::cout << "Loaded Ciphertext: ";
    for (auto byte : loadedSymCtx) {
        std::cout << std::bitset<8>(byte) << " ";
    }
    std::cout << std::endl;

    return 0;
}

