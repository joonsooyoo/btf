#include "Trivium.hpp"
#include "homTrivium.hpp"
#include "TFHEHelper.hpp"
#include "util.hpp"
#include <iostream>
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#include <vector>
#include <cassert>

int main() {
    // Initialize TFHE parameters and generate key sets
    TFheGateBootstrappingParameterSet* params = TFHEHelper::initializeParams(128);
    TFheGateBootstrappingSecretKeySet* secretKeySet = TFHEHelper::generateKeySet(params);

    // Generate an 80-bit key and IV
    std::vector<uint8_t> key = generate_secure_random_vector(10);  // 80 bits
    std::vector<uint8_t> iv = generate_secure_random_vector(10);   // 80 bits

    // Initialize Trivium
    Trivium trivium(key, iv);

    printTriviumState(trivium);

//    // Encode the IV into LweSamples (plaintext encoding)
//    std::vector<LweSample*> encodedIV = encodeToLweSamples(iv, secretKeySet->params->in_out_params);
    
    // Encrypt the IV using the secret key (instead of using encodeToLweSamples)
    std::vector<LweSample*> encryptedIV = symEncryptKey(iv, secretKeySet);

    // Encrypt the key using the secret key
    std::vector<LweSample*> encryptedKey = symEncryptKey(key, secretKeySet);

std::cout << "ok" << std::endl;
    // Initialize HomTrivium
    HomTrivium homTriviumInstance(encryptedKey, encryptedIV, &secretKeySet->cloud, secretKeySet);

std::cout << "ok" << std::endl;
    printHomTriviumState(homTriviumInstance, secretKeySet);

    // Print state details
//    homTriviumInstance.printStateDetails();
 
    // Compare states
    if (compareStates(trivium, homTriviumInstance, secretKeySet)) {
        std::cout << "States match!" << std::endl;
    } else {
        std::cout << "States do not match!" << std::endl;
    }

    // Clean up dynamically allocated LweSamples
    for (auto sample : encryptedIV) delete_LweSample(sample);
    for (auto sample : encryptedKey) delete_LweSample(sample);

    // Clean up TFHE secret key set
    delete_gate_bootstrapping_secret_keyset(secretKeySet);
    delete_gate_bootstrapping_parameters(params);

    return 0;
}

