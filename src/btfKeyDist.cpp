#include "btfKeyDist.hpp"
#include "utilBTF.hpp"
#include "util.hpp"
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#include <random>
#include <iostream>
#include <fstream>

// Constructor that initializes the symmetric key and IV to the appropriate size for Trivium (80 bits)
BTFKeyDist::BTFKeyDist() {
    // Set the size of symmetricKey and IV vectors to 80 bits (10 bytes)
    symmetricKey.resize(10);
    iv.resize(10);
}

// Function to generate random values for the symmetric key and IV using Trivium
void BTFKeyDist::generateSymmetricKeys() {
    // Generate 80-bit key and IV using secure random values
    symmetricKey = generate_secure_random_vector(10); // 80 bits
    iv = generate_secure_random_vector(10); // 80 bits
}

// Function to save the symmetric key and IV to files
void BTFKeyDist::saveSymmetricKeysToFile(const std::vector<uint8_t>& symmetricKey, const std::vector<uint8_t>& iv) const {
    // Save symmetric key to file
    std::ofstream symKeyFile("symkey.key", std::ios::binary);
    if (symKeyFile.is_open()) {
        symKeyFile.write(reinterpret_cast<const char*>(symmetricKey.data()), symmetricKey.size());
        symKeyFile.close();
        std::cout << "Symmetric key saved to symkey.key" << std::endl;
    } else {
        std::cerr << "Error: Unable to open symkey.key for writing." << std::endl;
    }

    // Save IV to file
    std::ofstream ivFile("iv.key", std::ios::binary);
    if (ivFile.is_open()) {
        ivFile.write(reinterpret_cast<const char*>(iv.data()), iv.size());
        ivFile.close();
        std::cout << "Initialization vector saved to iv.key" << std::endl;
    } else {
        std::cerr << "Error: Unable to open iv.key for writing." << std::endl;
    }
}

// Function to generate public keys as LWE samples
LweSample* BTFKeyDist::generatePublicKeys(TFheGateBootstrappingParameterSet* params, TFheGateBootstrappingSecretKeySet* secretKey, const std::vector<uint8_t>& symmetricKey) {
    // Step 1: Create LWE samples for the public key
    const int32_t numSamples = 80;  // Number of samples to generate
    LweSample* lweSamples = new_gate_bootstrapping_ciphertext_array(numSamples, params);

    // Encrypt each bit of the symmetric key using modSwitchToTorus32 and save as LWE samples
    for (int i = 0; i < numSamples; ++i) {
        int32_t message = (symmetricKey[i / 8] >> (i % 8)) & 1;  // Extract bit from symmetric key
        Torus32 mu = message ? modSwitchToTorus32(1, 8) : modSwitchToTorus32(-1, 8);  // Convert message to Torus32
        double alpha = secretKey->params->in_out_params->alpha_min;  // Set noise level
        lweSymEncrypt(&lweSamples[i], mu, alpha, secretKey->lwe_key);
    }

    std::cout << "Public key generation completed successfully." << std::endl;
    return lweSamples;
}

// Function to save public keys to a file
void BTFKeyDist::savePublicKeysToFile(LweSample* lweSamples, int32_t numSamples, const LweParams* in_out_params, const std::string& filename) const {
    saveLWESamplesToFile(lweSamples, numSamples, in_out_params, filename.c_str());
    std::cout << "Public keys saved to " << filename << std::endl;
}

// Function to generate random key k' for double encryption
std::vector<uint8_t> BTFKeyDist::generateDoubleEncKey(int size) const {
    return generate_secure_random_vector(size);
}

// Function to save the double encryption key (dk) to a file
void BTFKeyDist::saveDoubleEncKeyToFile(const std::vector<uint8_t>& doubleEncKey) const {
    std::ofstream dkFile("dk.key", std::ios::binary);
    if (dkFile.is_open()) {
        dkFile.write(reinterpret_cast<const char*>(doubleEncKey.data()), doubleEncKey.size());
        dkFile.close();
        std::cout << "Double encryption key saved to dk.key" << std::endl;
    } else {
        std::cerr << "Error: Unable to open dk.key for writing." << std::endl;
    }
}

// Function to perform double encryption of public keys using the double encryption key
void BTFKeyDist::doubleEncryptPublicKeys(LweSample* lweSamples, int32_t numSamples, const std::vector<uint8_t>& doubleEncKey, const LweParams* params) const {
    int doubleEncKeySizeBits = doubleEncKey.size() * 8;
    for (int i = 0; i < numSamples; ++i) {
        for (int j = 0; j < 32; ++j) {  // XOR each bit of b
            int bitIndex = (i * 32 + j) % doubleEncKeySizeBits;
            int32_t dkBit = (doubleEncKey[bitIndex / 8] >> (bitIndex % 8)) & 1;
            if (dkBit == 1) {
                lweSamples[i].b ^= (1 << j);
            }
        }
        // XOR each bit of the a array
        for (int k = 0; k < params->n; ++k) {
            for (int j = 0; j < 32; ++j) {
                int bitIndex = ((i * params->n + k) * 32 + j) % doubleEncKeySizeBits;
                int32_t dkBit = (doubleEncKey[bitIndex / 8] >> (bitIndex % 8)) & 1;
                if (dkBit == 1) {
                    lweSamples[i].a[k] ^= (1 << j);
                }
            }
        }
    }
    std::cout << "Double encryption of public keys completed successfully." << std::endl;
}

// Function to decrypt the double encrypted public keys using the double encryption key
void BTFKeyDist::doubleDecryptPublicKeys(LweSample* lweSamples, int32_t numSamples, const std::vector<uint8_t>& doubleEncKey, const LweParams* params) const {
    // The decryption process is identical to double encryption since XOR is symmetric
    doubleEncryptPublicKeys(lweSamples, numSamples, doubleEncKey, params);
    std::cout << "Double decryption of public keys completed successfully." << std::endl;
}

// Getter function to return the symmetric key
std::vector<uint8_t> BTFKeyDist::getSymmetricKey() const {
    return symmetricKey;
}

// Getter function to return the initialization vector (IV)
std::vector<uint8_t> BTFKeyDist::getIV() const {
    return iv;
}

