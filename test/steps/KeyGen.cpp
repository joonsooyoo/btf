#include "btfKeyDist.hpp"
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#include <iostream>
#include <vector>

int main() {
    // Create an instance of BTFKeyDist
    BTFKeyDist keyDist;

    // Generate symmetric keys and IV
    keyDist.generateSymmetricKeys();

    // Save symmetric key and IV to files
    keyDist.saveSymmetricKeysToFile(keyDist.getSymmetricKey(), keyDist.getIV());

    // Create gate bootstrapping parameters (for 128-bit security)
    TFheGateBootstrappingParameterSet* params = new_default_gate_bootstrapping_parameters(128);

    // Generate the secret keyset using the parameters
    TFheGateBootstrappingSecretKeySet* secretKey = new_random_gate_bootstrapping_secret_keyset(params);

    // Generate public keys as LWE samples
    LweSample* publicKeys = keyDist.generatePublicKeys(params, secretKey, keyDist.getSymmetricKey());

    // Save public keys to a file
    keyDist.savePublicKeysToFile(publicKeys, 80, params->in_out_params, "public.key");

    // Load the generated LWE samples (public keys) from the file
    const int32_t numSamples = 80;
    LweSample* loadedSamples = new_gate_bootstrapping_ciphertext_array(numSamples, params);

    FILE* sampleFile = fopen("public.key", "rb");
    if (!sampleFile) {
        std::cerr << "Error: Unable to open public.key for reading." << std::endl;
        return -1;
    }
    for (int i = 0; i < numSamples; ++i) {
        import_lweSample_fromFile(sampleFile, &loadedSamples[i], params->in_out_params);
    }
    fclose(sampleFile);

    // Decrypt the loaded LWE samples and compare with the original symmetric key
    bool match = true;
    for (int i = 0; i < numSamples; ++i) {
        int decryptedBit = bootsSymDecrypt(&loadedSamples[i], secretKey);
        int originalBit = (keyDist.getSymmetricKey()[i / 8] >> (i % 8)) & 1;

        if (decryptedBit != originalBit) {
            std::cout << "Mismatch at bit " << i << ": Original = " << originalBit << ", Decrypted = " << decryptedBit << std::endl;
            match = false;
        }
    }

    if (match) {
        std::cout << "All bits match successfully. Public key generation and decryption verified." << std::endl;
    } else {
        std::cout << "There were mismatches between the original and decrypted bits." << std::endl;
    }

    // Clean up
    delete_gate_bootstrapping_ciphertext_array(numSamples, loadedSamples);
    delete_gate_bootstrapping_ciphertext_array(80, publicKeys);
    delete_gate_bootstrapping_secret_keyset(secretKey);
    delete_gate_bootstrapping_parameters(params);

    std::cout << "Key generation completed successfully." << std::endl;

    return 0;
}
