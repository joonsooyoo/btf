#ifndef TFHEHELPER_HPP
#define TFHEHELPER_HPP

#include <tfhe/tfhe.h>
#include <string>
#include <vector>

class TFHEHelper {
public:
    // Initialize the TFHE parameter set with the given security level
    static TFheGateBootstrappingParameterSet* initializeParams(int minimum_lambda);

    // Generate the secret key set (including sk, pk, and evk)
    static TFheGateBootstrappingSecretKeySet* generateKeySet(TFheGateBootstrappingParameterSet* params);

    // Generate an LWE public key
    static void lwePubKey(LweSample* result, double alpha, const LweKey* key);

    // Generate a set of LWE public keys for the given key size
    static std::vector<LweSample*> generateLwePublicKeySet(const LweKey* key, size_t triviumKeySize, const LweParams* lweParams);

    // Generate and save the public key set to a file
    static void generateAndSavePublicKeySet(const TFheGateBootstrappingSecretKeySet* secretKeySet, const std::string& filename, size_t triviumKeySize);

    static std::vector<LweSample*> loadPublicKeySet(const std::string& filename, size_t triviumKeySize, const LweParams* lweParams); 

};

#endif // TFHEHELPER_HPP

