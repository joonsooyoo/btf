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

