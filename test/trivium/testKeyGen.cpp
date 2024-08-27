#include "Trivium.hpp"  
#include "util.hpp"
#include <iostream>
#include <vector>
#include <random>
#include <algorithm>
#include <iterator>
#include <bitset>

int main() {
    // Generate an 80-bit key (10 bytes)
    std::vector<uint8_t> key = generate_secure_random_vector(10);

    // Generate an 80-bit IV (10 bytes)
    std::vector<uint8_t> iv = generate_secure_random_vector(10);

    // Print the generated key and IV
    std::cout << "Key: ";
    for (auto byte : key) {
        std::cout << std::hex << static_cast<int>(byte) << " ";
    }
    std::cout << std::endl;

    std::cout << "IV: ";
    for (auto byte : iv) {
        std::cout << std::hex << static_cast<int>(byte) << " ";
    }
    std::cout << std::endl;

    // Now you can initialize Trivium with these key and IV
    Trivium trivium(key, iv);
    auto keystream = trivium.generateKeystream(80); // Generate 80 keystream bits

    std::cout << "Generated Keystream: ";
    for (size_t i = 0; i < keystream.size() * 8; ++i) {
        size_t byteIndex = i / 8;
        size_t bitIndex = i % 8;
        bool bit = (keystream[byteIndex] >> bitIndex) & 1;
        std::cout << std::to_string(bit);
    }
    std::cout << std::endl;

    return 0;
}

