#include "Trivium.hpp"
#include "homTrivium.hpp"
#include "TFHEHelper.hpp"
#include "util.hpp"
#include <vector>
#include <cstdint>
#include <iostream>
#include <fstream>
#include <chrono>
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#ifdef _OPENMP
#include <omp.h>
#endif

int main() {
    // Step 1: Assume biometric data has been feature extracted to output 0.5 KB (512 bytes)
    std::cout << "Step 1: Assuming feature extraction has been performed. Output size: 0.25 KB (256 bytes)" << std::endl;
    std::vector<uint8_t> biometricFeatureData(256, 0xFF);  // Example: Fill with dummy data (256 bytes)
    std::cout << "Step 1 completed." << std::endl;

    // Step 2: Initialize Trivium and generate a keystream of appropriate length
    std::cout << "Step 2: Initializing Trivium..." << std::endl;
    auto start = std::chrono::high_resolution_clock::now();
    std::vector<uint8_t> symKey = generate_secure_random_vector(10);  // 80 bits
    std::vector<uint8_t> iv = generate_secure_random_vector(10);   // 80 bits
    Trivium trivium(symKey, iv);
    auto end = std::chrono::high_resolution_clock::now();
    auto triviumInitTime = std::chrono::duration<double, std::milli>(end - start).count();
    std::cout << "Step 2 completed. Time taken: " << triviumInitTime << " ms" << std::endl;

    // Step 3: Generate the keystream using Trivium for encryption of the biometric feature data
    std::cout << "Step 3: Generating Trivium keystream for encryption..." << std::endl;
    start = std::chrono::high_resolution_clock::now();
    size_t keystreamLength = biometricFeatureData.size() * 8;  // Length in bits
    std::vector<uint8_t> triviumKeystream = trivium.generateKeystream(keystreamLength);
    end = std::chrono::high_resolution_clock::now();
    auto trivKeystreamTime = std::chrono::duration<double, std::milli>(end - start).count();
    std::cout << "Step 3 completed. Keystream length: " << keystreamLength << " bits. Time taken: " << trivKeystreamTime << " ms" << std::endl;

    // Step 4: Encrypt the biometric feature data using Trivium's keystream
    std::cout << "Step 4: Encrypting biometric feature data using Trivium's keystream..." << std::endl;
    start = std::chrono::high_resolution_clock::now();
    std::vector<uint8_t> encryptedFeatureData = trivium.encrypt(biometricFeatureData, triviumKeystream);
    end = std::chrono::high_resolution_clock::now();
    auto encryptTime = std::chrono::duration<double, std::milli>(end - start).count();
    std::cout << "Step 4 completed. Encryption done. Time taken: " << encryptTime << " ms" << std::endl;

    // Step 5: Initialize HomTrivium and generate keystream of appropriate length
    std::cout << "Step 5: Initializing HomTrivium..." << std::endl;
    start = std::chrono::high_resolution_clock::now();
    TFheGateBootstrappingParameterSet* params = new_default_gate_bootstrapping_parameters(80);
    TFheGateBootstrappingSecretKeySet* secretKey = new_random_gate_bootstrapping_secret_keyset(params);

    std::vector<LweSample*> encryptedIV = symEncryptKey(iv, secretKey);
    std::vector<LweSample*> encryptedKey = symEncryptKey(symKey, secretKey);
    HomTrivium homTriviumInstance(encryptedKey, encryptedIV, &secretKey->cloud, secretKey);
    end = std::chrono::high_resolution_clock::now();
    auto homTrivInitTime = std::chrono::duration<double, std::milli>(end - start).count();
    std::cout << "Step 5 completed. Time taken: " << homTrivInitTime << " ms" << std::endl;

    // Step 6: Generate keystream using HomTrivium for encryption
    std::cout << "Step 6: Generating HomTrivium keystream..." << std::endl;
    start = std::chrono::high_resolution_clock::now();
    std::vector<LweSample*> homTriviumEncryptedKeystream = homTriviumInstance.generateKeystream(keystreamLength);
    end = std::chrono::high_resolution_clock::now();
    auto homTrivKeystreamTime = std::chrono::duration<double, std::milli>(end - start).count();
    std::cout << "Step 6 completed. HomTrivium keystream generation done. Time taken: " << homTrivKeystreamTime << " ms" << std::endl;

    // Step 7: Encrypt the previously encrypted feature data again using FHE
    std::cout << "Step 7: Encrypting feature data using Fully Homomorphic Encryption (FHE)..." << std::endl;
    start = std::chrono::high_resolution_clock::now();
    std::vector<LweSample*> fheEncryptedFeatureData;
    for (uint8_t byte : encryptedFeatureData) {
        for (int bit = 0; bit < 8; ++bit) {
            int32_t messageBit = (byte >> bit) & 1;
            LweSample* encryptedBit = new_gate_bootstrapping_ciphertext(params);
            bootsSymEncrypt(encryptedBit, messageBit, secretKey);
            fheEncryptedFeatureData.push_back(encryptedBit);
        }
    }
    end = std::chrono::high_resolution_clock::now();
    auto fheEncryptBioTime = std::chrono::duration<double, std::milli>(end - start).count();
    std::cout << "Step 7 completed. FHE encryption done. Time taken: " << fheEncryptBioTime << " ms" << std::endl;

    // Step 8: Perform homomorphic XOR with HomTrivium keystream using GPU parallelization
    std::cout << "Step 8: Performing homomorphic XOR with HomTrivium keystream (GPU parallelization)..." << std::endl;
    start = std::chrono::high_resolution_clock::now();
    const TFheGateBootstrappingCloudKeySet* bk = &secretKey->cloud;

    LweSample** homTriviumEncryptedKeystreamPtr = homTriviumEncryptedKeystream.data();
    LweSample** fheEncryptedFeatureDataPtr = fheEncryptedFeatureData.data();
    
    #pragma omp target teams distribute parallel for \
        map(to: bk[0:1], homTriviumEncryptedKeystreamPtr[0:fheEncryptedFeatureData.size()]) \
        map(tofrom: fheEncryptedFeatureDataPtr[0:fheEncryptedFeatureData.size()])
    for (size_t i = 0; i < fheEncryptedFeatureData.size(); ++i) {
        bootsXOR(fheEncryptedFeatureDataPtr[i], fheEncryptedFeatureDataPtr[i], homTriviumEncryptedKeystreamPtr[i], bk);
    }


    end = std::chrono::high_resolution_clock::now();
    auto homDecryptTime = std::chrono::duration<double, std::milli>(end - start).count();
    std::cout << "Step 8 completed. Homomorphic XOR done. Time taken: " << homDecryptTime << " ms" << std::endl;

    // Save timing results to CSV
    std::ofstream csvFile("output/register_GPU.csv");
    csvFile << "trivKeystream,encrypt,homTrivInit,homTrivKeystream,fheEncryptBio,homDecrypt,totalTime" << std::endl;
    double totalTime = triviumInitTime + trivKeystreamTime + encryptTime + homTrivInitTime + homTrivKeystreamTime + fheEncryptBioTime + homDecryptTime;
    csvFile << trivKeystreamTime << "," << encryptTime << "," << homTrivInitTime << "," << homTrivKeystreamTime << "," << fheEncryptBioTime << "," << homDecryptTime << "," << totalTime << std::endl;
    csvFile.close();

    // Clean up
    for (auto* sample : homTriviumEncryptedKeystream) {
        delete_gate_bootstrapping_ciphertext(sample);
    }
    for (auto* sample : fheEncryptedFeatureData) {
        delete_gate_bootstrapping_ciphertext(sample);
    }
    delete_gate_bootstrapping_secret_keyset(secretKey);
    delete_gate_bootstrapping_parameters(params);

    return 0;
}

