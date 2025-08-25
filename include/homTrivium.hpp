#ifndef HOMTRIVIUM_HPP
#define HOMTRIVIUM_HPP

#include <tfhe/tfhe.h>
#include <vector>

class HomTrivium {
public:
    HomTrivium(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV, const TFheGateBootstrappingCloudKeySet* bk);

    HomTrivium(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV, const TFheGateBootstrappingCloudKeySet* bk, const TFheGateBootstrappingSecretKeySet* secretKeySet);

    std::vector<LweSample*> generateKeystream(size_t length);

    std::vector<LweSample*> homEncryptDecrypt(const std::vector<LweSample*>& data, const std::vector<LweSample*>& keystream) const;

    const std::vector<LweSample*>& getState() const { return state; }

    void printStateDetails() const;

private:
    std::vector<LweSample*> state; 
    const TFheGateBootstrappingCloudKeySet* bk; 
    const TFheGateBootstrappingSecretKeySet* secretKeySet = nullptr; 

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

