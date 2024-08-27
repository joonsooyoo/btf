#include "util.hpp"
#include "TFHEHelper.hpp"
#include <iostream>
#include <bitset>
#include <vector>

void printKey(const std::vector<uint8_t>& key, const std::string& label) {
    std::cout << label << ": ";
    for (auto byte : key) {
        std::cout << std::bitset<8>(byte) << " ";
    }
    std::cout << std::endl;
}

int main() {
    // Initialize TFHE parameters and generate key sets
    TFheGateBootstrappingParameterSet* params = TFHEHelper::initializeParams(128);
    TFheGateBootstrappingSecretKeySet* secretKeySet = TFHEHelper::generateKeySet(params);

    // Generate an 80-bit key
    std::vector<uint8_t> originalKey = generate_secure_random_vector(10);  // 80 bits

    // Generate public keys for encrypting the key
    std::vector<LweSample*> publicKeySet = TFHEHelper::generateLwePublicKeySet(secretKeySet->lwe_key, 80, secretKeySet->params->in_out_params);

    // Encrypt the key using the generated public keys
    std::vector<LweSample*> encryptedKey = encryptKeyWithPublicKey(originalKey, publicKeySet, secretKeySet->params->in_out_params);

    // Decrypt the encrypted key
    std::vector<uint8_t> decryptedKey = decryptLweSamples(encryptedKey, secretKeySet);

    // Print the original and decrypted keys
    printKey(originalKey, "Original Key");
    printKey(decryptedKey, "Decrypted Key");

    // Compare the original key with the decrypted key
    if (originalKey == decryptedKey) {
        std::cout << "Decryption successful, keys match!" << std::endl;
    } else {
        std::cout << "Decryption failed, keys do not match!" << std::endl;
    }

    // Clean up
    for (auto sample : encryptedKey) delete_LweSample(sample);
    for (auto sample : publicKeySet) delete_LweSample(sample);
    delete_gate_bootstrapping_secret_keyset(secretKeySet);
    delete_gate_bootstrapping_parameters(params);

    return 0;
}

