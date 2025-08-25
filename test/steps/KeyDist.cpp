#include "btfKeyDist.hpp"
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#include <iostream>
#include <vector>
#include <chrono>
#include <fstream>

int main() {
    // Start measuring total time
    auto total_start = std::chrono::high_resolution_clock::now();

    // Create an instance of BTFKeyDist
    BTFKeyDist keyDist;

    // Generate symmetric keys and IV
    keyDist.generateSymmetricKeys();

    // Save symmetric key and IV to files
    keyDist.saveSymmetricKeysToFile(keyDist.getSymmetricKey(), keyDist.getIV());

    // Measure time for generating sk, pk, evk
    auto sk_start = std::chrono::high_resolution_clock::now();

    // Create gate bootstrapping parameters (for 128-bit security)
    TFheGateBootstrappingParameterSet* params = new_default_gate_bootstrapping_parameters(80);
    if (!params) {
        std::cerr << "Error: Failed to create gate bootstrapping parameters." << std::endl;
        return -1;
    }

    // Generate the secret keyset using the parameters
    TFheGateBootstrappingSecretKeySet* secretKey = new_random_gate_bootstrapping_secret_keyset(params);
    if (!secretKey) {
        std::cerr << "Error: Failed to create secret keyset." << std::endl;
        delete_gate_bootstrapping_parameters(params);
        return -1;
    }

    auto sk_end = std::chrono::high_resolution_clock::now();
    auto sk_duration = std::chrono::duration_cast<std::chrono::duration<double>>(sk_end - sk_start);
    std::cout << "Time taken for generating sk, pk, evk: " << sk_duration.count() << " s" << std::endl;

    // Generate public keys as LWE samples
    LweSample* publicKeys = keyDist.generatePublicKeys(params, secretKey, keyDist.getSymmetricKey());
    if (!publicKeys) {
        std::cerr << "Error: Failed to generate public keys." << std::endl;
        delete_gate_bootstrapping_secret_keyset(secretKey);
        delete_gate_bootstrapping_parameters(params);
        return -1;
    }

    // Save public keys to a file
    keyDist.savePublicKeysToFile(publicKeys, 80, params->in_out_params, "public.key");

    // Measure time for generating dk (doubleEncKey)
    auto dk_start = std::chrono::high_resolution_clock::now();

    // Generate the double encryption key (dk)
    std::vector<uint8_t> doubleEncKey = keyDist.generateDoubleEncKey(80); // Size matches the number of public keys

    auto dk_end = std::chrono::high_resolution_clock::now();
    auto dk_duration = std::chrono::duration_cast<std::chrono::duration<double>>(dk_end - dk_start);
    std::cout << "Time taken for generating dk: " << dk_duration.count() << " s" << std::endl;

    // Save the double encryption key to a file
    keyDist.saveDoubleEncKeyToFile(doubleEncKey);

    // Measure time for double encryption
    auto double_enc_start = std::chrono::high_resolution_clock::now();

    // Perform double encryption on the public keys
    keyDist.doubleEncryptPublicKeys(publicKeys, 80, doubleEncKey, params->in_out_params);

    auto double_enc_end = std::chrono::high_resolution_clock::now();
    auto double_enc_duration = std::chrono::duration_cast<std::chrono::duration<double>>(double_enc_end - double_enc_start);
    std::cout << "Time taken for double encryption on public keys: " << double_enc_duration.count() << " s" << std::endl;

    // Save the double encrypted public keys to a file
    keyDist.savePublicKeysToFile(publicKeys, 80, params->in_out_params, "double_encrypted_public.key");

    // Load the double encrypted LWE samples (public keys) from the file
    LweSample* loadedSamples = new_gate_bootstrapping_ciphertext_array(80, params);
    if (!loadedSamples) {
        std::cerr << "Error: Failed to allocate memory for loaded samples." << std::endl;
        delete_gate_bootstrapping_ciphertext_array(80, publicKeys);
        delete_gate_bootstrapping_secret_keyset(secretKey);
        delete_gate_bootstrapping_parameters(params);
        return -1;
    }

    FILE* sampleFile = fopen("double_encrypted_public.key", "rb");
    if (!sampleFile) {
        std::cerr << "Error: Unable to open double_encrypted_public.key for reading." << std::endl;
        delete_gate_bootstrapping_ciphertext_array(80, loadedSamples);
        delete_gate_bootstrapping_ciphertext_array(80, publicKeys);
        delete_gate_bootstrapping_secret_keyset(secretKey);
        delete_gate_bootstrapping_parameters(params);
        return -1;
    }
    for (int i = 0; i < 80; ++i) {
        import_lweSample_fromFile(sampleFile, &loadedSamples[i], params->in_out_params);
    }
    fclose(sampleFile);

    // Measure time for double decryption
    auto double_dec_start = std::chrono::high_resolution_clock::now();

    // Perform double decryption on the loaded public keys
    keyDist.doubleDecryptPublicKeys(loadedSamples, 80, doubleEncKey, params->in_out_params);

    auto double_dec_end = std::chrono::high_resolution_clock::now();
    auto double_dec_duration = std::chrono::duration_cast<std::chrono::duration<double>>(double_dec_end - double_dec_start);
    std::cout << "Time taken for double decryption of public keys: " << double_dec_duration.count() << " s" << std::endl;

    // Decrypt the loaded LWE samples and compare with the original symmetric key
    bool match = true;
    for (int i = 0; i < 80; ++i) {
        int decryptedBit = bootsSymDecrypt(&loadedSamples[i], secretKey);
        int originalBit = (keyDist.getSymmetricKey()[i / 8] >> (i % 8)) & 1;

        if (decryptedBit != originalBit) {
            std::cout << "Mismatch at bit " << i << ": Original = " << originalBit << ", Decrypted = " << decryptedBit << std::endl;
            match = false;
        }
    }

    if (match) {
        std::cout << "All bits match successfully. Double encryption and decryption verified." << std::endl;
    } else {
        std::cout << "There were mismatches between the original and decrypted bits." << std::endl;
    }

    // Stop measuring total time and calculate the duration
    auto total_end = std::chrono::high_resolution_clock::now();
    auto total_duration = std::chrono::duration_cast<std::chrono::duration<double>>(total_end - total_start);
    std::cout << "Total time taken: " << total_duration.count() << " s" << std::endl;

    // Save timing results to a CSV file
    std::ofstream csvFile("output/timing_results_keyDist.csv");
    if (csvFile.is_open()) {
        csvFile << "fheKeyGen,doubleEncKey,doubleEncryptPub,doubleDecryptPub,totalTime" << std::endl;
        csvFile << sk_duration.count() << ","
                << dk_duration.count() << ","
                << double_enc_duration.count() << ","
                << double_dec_duration.count() << ","
                << total_duration.count() << std::endl;
        csvFile.close();
        std::cout << "Timing results saved to timing_results.csv" << std::endl;
    } else {
        std::cerr << "Error: Unable to open timing_results.csv for writing." << std::endl;
    }

    // Clean up
    delete_gate_bootstrapping_ciphertext_array(80, loadedSamples);
    delete_gate_bootstrapping_ciphertext_array(80, publicKeys);
    delete_gate_bootstrapping_secret_keyset(secretKey);
    delete_gate_bootstrapping_parameters(params);

    std::cout << "Key distribution test completed successfully." << std::endl;

    return 0;
}
