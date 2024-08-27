#ifndef HOMTRIVIUM_HPP
#define HOMTRIVIUM_HPP

#include <tfhe/tfhe.h>
#include <vector>

class HomTrivium {
public:
    // Existing constructor (backward compatibility)
    HomTrivium(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV, const TFheGateBootstrappingCloudKeySet* bk);

    // New constructor with secret key for debugging
    HomTrivium(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV, const TFheGateBootstrappingCloudKeySet* bk, const TFheGateBootstrappingSecretKeySet* secretKeySet);

    // Generate a keystream of a given length homomorphically
    std::vector<LweSample*> generateKeystream(size_t length);

    // Function to get the internal state (for debugging purposes)
    const std::vector<LweSample*>& getState() const { return state; }

    void printStateDetails() const;

private:
    std::vector<LweSample*> state; // Homomorphic internal state of Trivium
    const TFheGateBootstrappingCloudKeySet* bk; // Bootstrapping keys for homomorphic operations
    const TFheGateBootstrappingSecretKeySet* secretKeySet = nullptr; // Secret key for decryption (optional, only for debugging)

    // Initialize the state with homomorphic key and IV
    void initialize(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV);

    // Perform a single cycle of Trivium homomorphically
    void cycle();

    // Generate the next bit in the keystream homomorphically
    LweSample* nextBit();

    // Function to decrypt and print intermediate values for debugging
    void decryptAndPrint(const char* label, LweSample* sample) const;
};

#endif // HOMTRIVIUM_HPP

