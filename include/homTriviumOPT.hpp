#ifndef HOMTRIVIUMOPT_HPP
#define HOMTRIVIUMOPT_HPP

#include <tfhe/tfhe.h>
#include <vector>

class HomTriviumOPT {
public:
    // Constructor to initialize Trivium with homomorphic key and IV
    HomTriviumOPT(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV, const TFheGateBootstrappingCloudKeySet* bk, int num_threads);

    // Generate a keystream of a given length homomorphically
    std::vector<LweSample*> generateKeystream(size_t length);

private:
    std::vector<LweSample*> state; // Homomorphic internal state of Trivium
    const TFheGateBootstrappingCloudKeySet* bk; // Bootstrapping keys for homomorphic operations
    int num_threads; // Number of threads for parallelization

    // Initialize the state with homomorphic key and IV
    void initialize(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV);

    // Perform a single cycle of Trivium homomorphically with OpenMP optimization
    void cycle();

    // Generate the next bit in the keystream homomorphically
    LweSample* nextBit();
};

#endif // HOMTRIVIUMOPT_HPP

