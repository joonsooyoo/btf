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

};

#endif // TFHEHELPER_HPP

