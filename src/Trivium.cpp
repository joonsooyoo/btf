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

    for (int i = 0; i < 1152; ++i) {
        cycle();
    }
}

// Perform a single cycle of Trivium
void Trivium::cycle() {
    bool t1 = state[65] ^ state[92];
    bool t2 = state[161] ^ state[176];
    bool t3 = state[242] ^ state[287];

    t1 ^= (state[90] & state[91]) ^ state[170];
    t2 ^= (state[174] & state[175]) ^ state[263];
    t3 ^= (state[285] & state[286]) ^ state[68];

    state = (state << 1);
    state[92] = t3;
    state[176] = t1;
    state[287] = t2;
}

// Generate the next bit in the keystream
uint8_t Trivium::nextBit() {
    cycle();
    return state[65] ^ state[92] ^ state[161] ^ state[176] ^ state[242] ^ state[287];
}

// Generate a keystream of a given length
std::vector<uint8_t> Trivium::generateKeystream(size_t length) {
    std::vector<uint8_t> keystream(length);
    for (size_t i = 0; i < length; ++i) {
        keystream[i] = nextBit();
    }
    return keystream;
}

// Encrypt a message with a given keystream
std::vector<uint8_t> Trivium::encrypt(const std::vector<uint8_t>& message, const std::vector<uint8_t>& keystream) {
    std::vector<uint8_t> ciphertext(message.size());
    for (size_t i = 0; i < message.size(); ++i) {
        ciphertext[i] = message[i] ^ keystream[i];
    }
    return ciphertext;
}

// Decrypt a message with a given keystream (same as encryption for stream ciphers)
std::vector<uint8_t> Trivium::decrypt(const std::vector<uint8_t>& ciphertext, const std::vector<uint8_t>& keystream) {
    return encrypt(ciphertext, keystream);  // Encryption and decryption are symmetric
}

