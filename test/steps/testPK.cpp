// testPK.cpp
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#include <iostream>
#include <fstream>

// Function to save LWE samples to a file
void saveLWESamplesToFile(const LweSample* lweSamples, int numSamples, const LweParams* params, const char* filename) {
    FILE* sampleFile = fopen(filename, "wb");
    if (!sampleFile) {
        std::cerr << "Error: Unable to open " << filename << " for writing." << std::endl;
        exit(-1);
    }
    for (int i = 0; i < numSamples; ++i) {
        export_lweSample_toFile(sampleFile, &lweSamples[i], params);
    }
    fclose(sampleFile);
}

// Function to decrypt and print LWE samples
void decryptAndPrintLWESamples(const LweSample* lweSamples, int numSamples, const TFheGateBootstrappingSecretKeySet* key) {
    std::cout << "Decrypted messages: ";
    for (int i = 0; i < numSamples; ++i) {
        int32_t decryptedMessage = bootsSymDecrypt(&lweSamples[i], key);
        std::cout << decryptedMessage << " ";
    }
    std::cout << std::endl;
}

int main() {
    // Step 1: Create gate bootstrapping parameters (128-bit security)
    TFheGateBootstrappingParameterSet* params = new_default_gate_bootstrapping_parameters(128);

    // Step 2: Generate the secret keyset using the parameters
    TFheGateBootstrappingSecretKeySet* secretKey = new_random_gate_bootstrapping_secret_keyset(params);

    // Step 3: Create LWE samples for the public key
    const int32_t numSamples = 80;  // Number of samples to generate
    LweSample* lweSamples = new_gate_bootstrapping_ciphertext_array(numSamples, params);

    // Encrypt each bit of the public key with all messages set to 0
    std::cout << "Original messages: ";
    for (int i = 0; i < numSamples; ++i) {
        int32_t message = 0;  // All messages set to 0
        std::cout << message << " ";  // Print original message
        Torus32 mu = modSwitchToTorus32(-1, 8);  // Convert message to Torus32 (representing 0 as -1/8)
        double alpha = secretKey->params->in_out_params->alpha_min;  // Set noise level
        lweSymEncrypt(&lweSamples[i], mu, alpha, secretKey->lwe_key);
    }
    std::cout << std::endl;

    // Step 4: Save LWE samples (public key components) to file
    saveLWESamplesToFile(lweSamples, numSamples, params->in_out_params, "lweSamples.sample");

    // Step 5: Decrypt and print LWE samples to verify correctness
    decryptAndPrintLWESamples(lweSamples, numSamples, secretKey);

    // Clean up
    delete_gate_bootstrapping_ciphertext_array(numSamples, lweSamples);
    delete_gate_bootstrapping_secret_keyset(secretKey);
    delete_gate_bootstrapping_parameters(params);

    std::cout << "Public key generation, saving, and decryption process completed successfully." << std::endl;

    return 0;
}
