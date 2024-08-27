#ifndef TRIVIUM_HPP
#define TRIVIUM_HPP

#include <bitset>
#include <vector>
#include <cstdint>

class Trivium {
public:
    Trivium(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv);

    // Function to encrypt a message with a given keystream
    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& message, const std::vector<uint8_t>& keystream);

    // Function to decrypt a message with a given keystream
    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& ciphertext, const std::vector<uint8_t>& keystream);

    // Generate a keystream of a given length
    std::vector<uint8_t> generateKeystream(size_t length);
   
    // Print the keystream in a bit-level format
    void printKeystreamBits(const std::vector<uint8_t>& keystream);

    // Getter for the internal state (for comparison purposes)
    const std::bitset<288>& getState() const { return state; }

private:
    std::bitset<288> state;  // by default all bits are init with zeros

    // Initialize the state with key and IV
    void initialize(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv);

    // Perform a single cycle of Trivium
    void cycle();

    // Generate the next bit in the keystream
    bool nextBit();
};

#endif // TRIVIUM_HPP

