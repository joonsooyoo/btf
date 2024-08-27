#include "util.hpp"
#include "TFHEHelper.hpp"
#include <iostream>
#include <bitset>

void printDecryptedValues(const std::vector<int>& decryptedValues) {
    std::cout << "Decrypted Values: ";
    for (int value : decryptedValues) {
        std::cout << value << " ";
    }
    std::cout << std::endl;
}

int main() {
    // Initialize TFHE parameters and generate key sets
    TFheGateBootstrappingParameterSet* params = TFHEHelper::initializeParams(128);
    TFheGateBootstrappingSecretKeySet* secretKeySet = TFHEHelper::generateKeySet(params);

    // Generate the LWE public key set
    std::vector<LweSample*> publicKeySet = TFHEHelper::generateLwePublicKeySet(secretKeySet->lwe_key, 80, secretKeySet->params->in_out_params);

    // Decrypt the public key set to check if all values are 0
    std::vector<int> decryptedValues(80);
    for (size_t i = 0; i < publicKeySet.size(); ++i) {
        decryptedValues[i] = bootsSymDecrypt(publicKeySet[i], secretKeySet);
    }

    // Print the decrypted values
    printDecryptedValues(decryptedValues);

    // Check if all decrypted values are 0
    bool allZeros = std::all_of(decryptedValues.begin(), decryptedValues.end(), [](int v) { return v == 0; });
    if (allZeros) {
        std::cout << "All decrypted values are 0. LWE Public Key Set is correct." << std::endl;
    } else {
        std::cout << "Some decrypted values are not 0. LWE Public Key Set might be incorrect." << std::endl;
    }

    // Clean up dynamically allocated LweSamples
    for (auto sample : publicKeySet) delete_LweSample(sample);
    delete_gate_bootstrapping_secret_keyset(secretKeySet);
    delete_gate_bootstrapping_parameters(params);

    return 0;
}

