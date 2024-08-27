#include "Trivium.hpp"
#include <algorithm>
#include <iostream>

// Constructor to initialize Trivium with key and IV
Trivium::Trivium(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv) {
    initialize(key, iv);
}

// Initialize the state with key and IV
void Trivium::initialize(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv) {
    for (size_t i = 0; i < 80; ++i) {
        state[i] = key[i / 8] & (1 << (i % 8));
    }
    for (size_t i = 0; i < 80; ++i) {
        state[93 + i] = iv[i / 8] & (1 << (i % 8));
    }
    state[285] = 1;
    state[286] = 1;
    state[287] = 1;

//   std::cout << "Trivium State : " << state.to_string() << std::endl;

    for (int i = 0; i < 3; ++i) {
        cycle();
   }
   
//   std::cout << "Trivium State : " << state.to_string() << std::endl;

}


void Trivium::cycle() {
    // Calculate t1, t2, t3 based on the algorithm
    bool t1 = state[65] ^ state[92];
    bool t2 = state[161] ^ state[176];
    bool t3 = state[242] ^ state[287];

    // Update t1, t2, t3 with additional XORs and ANDs
    t1 ^= (state[90] & state[91]) ^ state[170];
    t2 ^= (state[174] & state[175]) ^ state[263];
    t3 ^= (state[285] & state[286]) ^ state[68];

    // Shift the state and insert t1, t2, t3 into their new positions
    // This corresponds to steps (h), (i), (j) in the pseudocode
    state = (state << 1);  // Shift all bits to the left by 1
    state[0] = t3;         // Insert t3 into s1 (which is state[0])
    state[93] = t1;        // Insert t1 into s94 (which is state[93])
    state[177] = t2;       // Insert t2 into s178 (which is state[177])
 
}
   
bool Trivium::nextBit() {
    // Generate the keystream bit before cycling the state
    bool keystreamBit = state[65] ^ state[92] ^ state[161] ^ state[176] ^ state[242] ^ state[287];

    // Now update the state by performing a cycle
    cycle();

    // Return the generated keystream bit
    return keystreamBit;
}

std::vector<uint8_t> Trivium::generateKeystream(size_t length) {
    size_t byteLength = (length + 7) / 8;  // Calculate the number of bytes needed
    std::vector<uint8_t> keystream(byteLength, 0);

    for (size_t i = 0; i < length; ++i) {
        if (nextBit()) {
            keystream[i / 8] |= (1 << (i % 8));  // Set the appropriate bit in the byte
        }
    }
    return keystream;
}

std::vector<uint8_t> Trivium::encrypt(const std::vector<uint8_t>& message, const std::vector<uint8_t>& keystream) {
    std::vector<uint8_t> ciphertext(message.size());

    for (size_t i = 0; i < message.size(); ++i) {
        uint8_t messageByte = message[i];
        uint8_t keystreamByte = 0;

        // Extract the corresponding keystream byte from the packed keystream vector
        for (size_t bit = 0; bit < 8; ++bit) {
            size_t keystreamIndex = i * 8 + bit;
            size_t byteIndex = keystreamIndex / 8;
            size_t bitIndex = keystreamIndex % 8;

            if (keystream[byteIndex] & (1 << bitIndex)) {
                keystreamByte |= (1 << bit);
            }
        }

        // XOR the message byte with the keystream byte
        ciphertext[i] = messageByte ^ keystreamByte;
    }

    return ciphertext;
}

// Decrypt a message with a given keystream (same as encryption for stream ciphers)
std::vector<uint8_t> Trivium::decrypt(const std::vector<uint8_t>& ciphertext, const std::vector<uint8_t>& keystream) {
    return encrypt(ciphertext, keystream);  // Encryption and decryption are symmetric
}

void Trivium::printKeystreamBits(const std::vector<uint8_t>& keystream) {
    for (size_t i = 0; i < keystream.size() * 8; ++i) {
        size_t byteIndex = i / 8;
        size_t bitIndex = i % 8;
        bool bit = (keystream[byteIndex] >> bitIndex) & 1;
        std::cout << std::to_string(bit);
    }
    std::cout << std::endl;
}

