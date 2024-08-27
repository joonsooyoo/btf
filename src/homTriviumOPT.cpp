#include "homTriviumOPT.hpp"
#include <iostream>
#include <omp.h>
#include <chrono>

// Constructor to initialize Trivium with homomorphic key and IV
HomTriviumOPT::HomTriviumOPT(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV, const TFheGateBootstrappingCloudKeySet* bk, int num_threads)
    : bk(bk), num_threads(num_threads)
{
    // Allocate the state vector
    state.resize(288);

    // Initialize each element in the state vector
    for (size_t i = 0; i < 288; ++i) {
        state[i] = new_gate_bootstrapping_ciphertext(bk->params);
    }

    std::cout << "Initializing HomTriviumOPT..." << std::endl;
    auto start = std::chrono::high_resolution_clock::now();
    initialize(homKey, homIV);  // Initialize state when object is constructed
    auto end = std::chrono::high_resolution_clock::now();
    std::chrono::duration<double> init_duration = end - start;
    std::cout << "Initialization time: " << init_duration.count() << " seconds" << std::endl;
}

// Initialize the state with key and IV
void HomTriviumOPT::initialize(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV) {
    // (s1, . . . , s93) ← (k0, . . . , k79, 0, . . . , 0).
    for (size_t i = 0; i < 80; ++i) {
        bootsCOPY(state[i], homKey[i], bk);
    }
    for (size_t i = 80; i < 93; ++i) {
        bootsCONSTANT(state[i], 0, bk); // fill with 0
    }

    // (s94, . . . , s177) ← (IV 0, . . . , IV 79, 0, . . . , 0).
    for (size_t i = 0; i < 80; ++i) {
        bootsCOPY(state[93 + i], homIV[i], bk);
    }
    for (size_t i = 173; i < 177; ++i) {
        bootsCONSTANT(state[93 + i], 0, bk); // fill with 0
    }

    // (s178, . . . , s288) ← (0, . . . , 0, 1, 1, 1).
    for (size_t i = 177; i < 285; ++i) {
        bootsCONSTANT(state[i], 0, bk); // fill with 0
    }
    for (size_t i = 285; i < 288; ++i) {
        bootsCONSTANT(state[i], 1, bk); // fill with 1
    }

    // Perform 1152 initialization cycles with OpenMP parallelization
    omp_set_num_threads(num_threads);
    #pragma omp parallel for
    for (int i = 0; i < 1152; ++i) {
        cycle();
    }
}

// Perform a single cycle of Trivium
void HomTriviumOPT::cycle() {
    LweSample* t1 = new_gate_bootstrapping_ciphertext(bk->params);
    LweSample* t2 = new_gate_bootstrapping_ciphertext(bk->params);
    LweSample* t3 = new_gate_bootstrapping_ciphertext(bk->params);

    bootsXOR(t1, state[65], state[92], bk);
    bootsXOR(t2, state[161], state[176], bk);
    bootsXOR(t3, state[242], state[287], bk);

    LweSample* temp1 = new_gate_bootstrapping_ciphertext(bk->params);
    LweSample* temp2 = new_gate_bootstrapping_ciphertext(bk->params);

    bootsAND(temp1, state[90], state[91], bk);
    bootsXOR(t1, t1, temp1, bk);
    bootsXOR(t1, t1, state[170], bk);

    bootsAND(temp2, state[174], state[175], bk);
    bootsXOR(t2, t2, temp2, bk);
    bootsXOR(t2, t2, state[263], bk);

    bootsAND(temp1, state[285], state[286], bk);
    bootsXOR(t3, t3, temp1, bk);
    bootsXOR(t3, t3, state[68], bk);

    // Shift the state
    for (int i = 92; i >= 1; --i) {
        bootsCOPY(state[i], state[i-1], bk);
    }
    for (int i = 176; i >= 94; --i) {
        bootsCOPY(state[i], state[i-1], bk);
    }
    for (int i = 287; i >= 178; --i) {
        bootsCOPY(state[i], state[i-1], bk);
    }

    // Insert t1, t2, t3 into the correct positions
    bootsCOPY(state[0], t3, bk);  // (h) (s1, . . . , s93) ← (t3, s1, . . . , s92)
    bootsCOPY(state[93], t1, bk);  // (i) (s94, . . . , s177) ← (t1, s94, . . . , s176)
    bootsCOPY(state[177], t2, bk);  // (j) (s178, . . . , s288) ← (t2, s178, . . . , s287)

    // Clean up
    delete_gate_bootstrapping_ciphertext(t1);
    delete_gate_bootstrapping_ciphertext(t2);
    delete_gate_bootstrapping_ciphertext(t3);
    delete_gate_bootstrapping_ciphertext(temp1);
    delete_gate_bootstrapping_ciphertext(temp2);
}

// Generate the next bit in the keystream homomorphically
LweSample* HomTriviumOPT::nextBit() {
    LweSample* keystreamBit = new_gate_bootstrapping_ciphertext(bk->params);
    LweSample* temp1 = new_gate_bootstrapping_ciphertext(bk->params);
    LweSample* temp2 = new_gate_bootstrapping_ciphertext(bk->params);

    bootsXOR(keystreamBit, state[65], state[92], bk);
    bootsXOR(temp1, state[161], state[176], bk);
    bootsXOR(temp2, state[242], state[287], bk);

    bootsXOR(keystreamBit, keystreamBit, temp1, bk);
    bootsXOR(keystreamBit, keystreamBit, temp2, bk);

    delete_gate_bootstrapping_ciphertext(temp1);
    delete_gate_bootstrapping_ciphertext(temp2);

    cycle();
    return keystreamBit;
}

// Generate a keystream of a given length homomorphically
std::vector<LweSample*> HomTriviumOPT::generateKeystream(size_t length) {
    std::vector<LweSample*> keystream(length);

    for (size_t i = 0; i < length; ++i) {
        keystream[i] = nextBit();
    }
    return keystream;
}

