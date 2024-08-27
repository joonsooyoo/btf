#include "TFHEHelper.hpp"
#include <iostream>
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#include <vector>

int main() {
    try {
        // Initialize the parameter set
        int security_level = 128; // You can adjust the security level as needed
        TFheGateBootstrappingParameterSet* params = TFHEHelper::initializeParams(security_level);

        // Generate the key set
        TFheGateBootstrappingSecretKeySet* keySet = TFHEHelper::generateKeySet(params);

        // Define the size of the Trivium key
        size_t triviumKeySize = 80; // For example, 80-bit key for Trivium

        // Generate and save the public key set to a file
        std::string publicKeyFilename = "publicKeySet.bin";
        TFHEHelper::generateAndSavePublicKeySet(keySet, publicKeyFilename, triviumKeySize);

        std::cout << "Public key set generated and saved to " << publicKeyFilename << std::endl;

        // Clean up
        delete_gate_bootstrapping_secret_keyset(keySet);
        delete_gate_bootstrapping_parameters(params);

    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << std::endl;
        return 1;
    }

    return 0;
}

