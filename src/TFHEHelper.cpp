#include "TFHEHelper.hpp"
#include <fstream>
#include <stdexcept>
#include <vector>

// Initialize the TFHE parameter set
TFheGateBootstrappingParameterSet* TFHEHelper::initializeParams(int minimum_lambda) {
    return new_default_gate_bootstrapping_parameters(minimum_lambda);
}

// Generate the secret key set (includes sk, pk, and evk)
TFheGateBootstrappingSecretKeySet* TFHEHelper::generateKeySet(TFheGateBootstrappingParameterSet* params) {
    uint32_t seed[] = {314, 1592, 657};
    tfhe_random_generator_setSeed(seed, 3);
    return new_random_gate_bootstrapping_secret_keyset(params);
}

// Helper function to generate a single LWE public key
void TFHEHelper::lwePubKey(LweSample* result, double alpha, const LweKey* key) {
    const int32_t n = key->params->n;
    Torus32 message = modSwitchToTorus32(-1, 8);  // Encrypting the bit '0'

    result->b = gaussian32(message, alpha);
    for (int32_t i = 0; i < n; ++i) {
        result->a[i] = uniformTorus32_distrib(generator);
        result->b += result->a[i] * key->key[i];
    }
    result->current_variance = alpha * alpha;
}

// Generate an LWE public key set for a given key size
std::vector<LweSample*> TFHEHelper::generateLwePublicKeySet(const LweKey* key, size_t triviumKeySize, const LweParams* lweParams) {
    std::vector<LweSample*> publicKeySet(triviumKeySize);
    double alpha = lweParams->alpha_min;

    for (size_t i = 0; i < triviumKeySize; ++i) {
        publicKeySet[i] = new_LweSample(lweParams);  // Allocate memory for the LWE sample
        TFHEHelper::lwePubKey(publicKeySet[i], alpha, key);  // Generate the LWE public key for this bit
    }

    return publicKeySet;
}

// Generate and save the public key set to a file
void TFHEHelper::generateAndSavePublicKeySet(const TFheGateBootstrappingSecretKeySet* secretKeySet, const std::string& filename, size_t triviumKeySize) {
    const LweKey* lweKey = secretKeySet->lwe_key;
    const LweParams* lweParams = lweKey->params;

    // Generate the public key set
    std::vector<LweSample*> publicKeySet = TFHEHelper::generateLwePublicKeySet(lweKey, triviumKeySize, lweParams);

    // Open a file to save the public key set
    FILE* file = fopen(filename.c_str(), "wb");
    if (!file) {
        throw std::runtime_error("Could not open file to save public key set.");
    }

    // Save each LweSample in the public key set to the file
    for (size_t i = 0; i < triviumKeySize; ++i) {
        export_lweSample_toFile(file, publicKeySet[i], lweParams);
        delete_LweSample(publicKeySet[i]);  // Clean up the LweSample after saving
    }

    fclose(file);
}

// Function to load the public key set from a file
std::vector<LweSample*> TFHEHelper::loadPublicKeySet(const std::string& filename, size_t triviumKeySize, const LweParams* lweParams) {
    // Open the file for reading
    FILE* file = fopen(filename.c_str(), "rb");
    if (!file) {
        throw std::runtime_error("Could not open file to load public key set.");
    }

    // Create a vector to hold the LweSample pointers
    std::vector<LweSample*> publicKeySet(triviumKeySize);

    // Load each LweSample from the file
    for (size_t i = 0; i < triviumKeySize; ++i) {
        publicKeySet[i] = new_LweSample(lweParams);  // Allocate memory for the LweSample
        import_lweSample_fromFile(file, publicKeySet[i], lweParams);  // Read the LweSample from the file
    }

    // Close the file
    fclose(file);

    // Return the vector of LweSample pointers
    return publicKeySet;
}
