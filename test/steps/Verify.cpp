#include "TFHEHelper.hpp"
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#include <iostream>
#include <chrono>

int main() {
    // Step 1: Initialize parameters for 128-bit security
    std::cout << "Step 1: Initializing TFHE parameters..." << std::endl;
    TFheGateBootstrappingParameterSet* params = new_default_gate_bootstrapping_parameters(128);
    TFheGateBootstrappingSecretKeySet* secretKey = new_random_gate_bootstrapping_secret_keyset(params);
    std::cout << "Step 1 completed." << std::endl;

    // Step 2: Encrypt a single bit (e.g., value 1)
    std::cout << "Step 2: Encrypting a single bit..." << std::endl;
    LweSample* encryptedBit = new_gate_bootstrapping_ciphertext(params);
    bootsSymEncrypt(encryptedBit, 1, secretKey);
    std::cout << "Step 2 completed." << std::endl;

    // Step 3: Measure decryption time
    std::cout << "Step 3: Measuring decryption time..." << std::endl;
    auto start = std::chrono::high_resolution_clock::now();
    int decryptedBit = bootsSymDecrypt(encryptedBit, secretKey);
    auto end = std::chrono::high_resolution_clock::now();
    auto decryptionTime = std::chrono::duration<double, std::micro>(end - start).count();
    std::cout << "Step 3 completed. Decrypted bit: " << decryptedBit << ". Time taken for decryption: " << decryptionTime << " µs" << std::endl;

    // Clean up
    delete_gate_bootstrapping_ciphertext(encryptedBit);
    delete_gate_bootstrapping_secret_keyset(secretKey);
    delete_gate_bootstrapping_parameters(params);

    return 0;
}
