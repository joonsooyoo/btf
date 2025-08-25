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

int main() {
    // CSV file to save timings
    std::ofstream csvFile("output/init_timings.csv");
    csvFile << "Initialization,Time(ms)" << std::endl;

    // Step 1: Generate an 80-bit symmetric key and IV using utility functions
    std::cout << "Step 1: Generating symmetric key and IV..." << std::endl;
    std::vector<uint8_t> symKey = generate_secure_random_vector(10);  // 80 bits
    std::vector<uint8_t> iv = generate_secure_random_vector(10);   // 80 bits
    std::cout << "Step 1 completed." << std::endl;

    // Step 2: Create an instance of Trivium and initialize it with the symmetric key and IV
    std::cout << "Step 2: Initializing Trivium..." << std::endl;
    auto start = std::chrono::high_resolution_clock::now();
    Trivium trivium(symKey, iv);
    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::duration<double, std::milli>>(end - start).count();
    csvFile << "TriviumInitialization," << duration << std::endl;
    std::cout << "Step 2 completed. Time taken: " << duration << " ms" << std::endl;

    // Step 3: Encrypt the symmetric key and IV for HomTrivium initialization
    std::cout << "Step 3: Encrypting symmetric key and IV..." << std::endl;
    TFheGateBootstrappingParameterSet* params = TFHEHelper::initializeParams(80);
    TFheGateBootstrappingSecretKeySet* secretKeySet = TFHEHelper::generateKeySet(params);
    std::vector<LweSample*> encryptedIV = symEncryptKey(iv, secretKeySet);
    std::vector<LweSample*> encryptedSymKey = symEncryptKey(symKey, secretKeySet);
    std::cout << "Step 3 completed." << std::endl;

    // Step 4: Create an instance of HomTrivium and initialize it with the encrypted symmetric key and IV
    std::cout << "Step 4: Initializing HomTrivium..." << std::endl;
    start = std::chrono::high_resolution_clock::now();
    HomTrivium homTriviumInstance(encryptedSymKey, encryptedIV, &secretKeySet->cloud, secretKeySet);
    end = std::chrono::high_resolution_clock::now();
    duration = std::chrono::duration_cast<std::chrono::duration<double, std::milli>>(end - start).count();
    csvFile << "HomTriviumInitialization," << duration << std::endl;
    std::cout << "Step 4 completed. Time taken: " << duration << " ms" << std::endl;

    // Close the CSV file
    csvFile.close();
    std::cout << "Initialization timings saved to output/init_timings.csv" << std::endl;

    return 0;
}
