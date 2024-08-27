#include "Trivium.hpp"
#include "homTrivium.hpp"
#include "TFHEHelper.hpp"
#include "util.hpp"
#include <iostream>
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#include <vector>
#include <cassert> 

void compareKeystreams(const std::vector<uint8_t>& triviumKeystream, const std::vector<uint8_t>& homTriviumKeystream) {
    bool match = true;
    for (size_t i = 0; i < triviumKeystream.size(); ++i) {
        if (triviumKeystream[i] != homTriviumKeystream[i]) {
            std::cout << "Keystream mismatch at byte " << i << ": Trivium=" 
                      << std::bitset<8>(triviumKeystream[i]) << ", HomTrivium=" 
                      << std::bitset<8>(homTriviumKeystream[i]) << std::endl;
            match = false;
        }
    }
    if (match) {
        std::cout << "Keystreams match!" << std::endl;
    } else {
        std::cout << "Keystreams do not match!" << std::endl;
    }
}

int main() {
    // Initialize TFHE parameters and generate key sets
    TFheGateBootstrappingParameterSet* params = TFHEHelper::initializeParams(128);
    TFheGateBootstrappingSecretKeySet* secretKeySet = TFHEHelper::generateKeySet(params);

    // Generate an 80-bit key and IV
    std::vector<uint8_t> key = generate_secure_random_vector(10);  // 80 bits
    std::vector<uint8_t> iv = generate_secure_random_vector(10);   // 80 bits

    // Initialize Trivium
    Trivium trivium(key, iv);

    // Encrypt the IV using the secret key (instead of using encodeToLweSamples)
    std::vector<LweSample*> encryptedIV = symEncryptKey(iv, secretKeySet);

    // Encrypt the key using the secret key
    std::vector<LweSample*> encryptedKey = symEncryptKey(key, secretKeySet);

    // Initialize HomTrivium
    HomTrivium homTriviumInstance(encryptedKey, encryptedIV, &secretKeySet->cloud, secretKeySet);

    // Generate keystreams
    size_t keystreamLength = 24;
    std::vector<uint8_t> triviumKeystream = trivium.generateKeystream(keystreamLength);

    std::vector<LweSample*> homTriviumEncryptedKeystream = homTriviumInstance.generateKeystream(keystreamLength);
    std::vector<uint8_t> homTriviumKeystream = decryptLweSamples(homTriviumEncryptedKeystream, secretKeySet);

    // Compare the keystreams byte by byte
    compareKeystreams(triviumKeystream, homTriviumKeystream);

    // Clean up dynamically allocated LweSamples
    for (auto sample : encryptedIV) delete_LweSample(sample);
    for (auto sample : encryptedKey) delete_LweSample(sample);
    for (auto sample : homTriviumEncryptedKeystream) delete_LweSample(sample);

    // Clean up TFHE secret key set
    delete_gate_bootstrapping_secret_keyset(secretKeySet);
    delete_gate_bootstrapping_parameters(params);

    return 0;
}

