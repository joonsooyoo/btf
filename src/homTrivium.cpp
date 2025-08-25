#include "homTrivium.hpp"
#include <iostream>
#include <chrono>

// Existing constructor (backward compatibility)
HomTrivium::HomTrivium(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV, const TFheGateBootstrappingCloudKeySet* bk)
    : bk(bk)
{
   // Allocate the state vector
    state.resize(288);

    // Initialize each element in the state vector
    for (size_t i = 0; i < 288; ++i) {
        state[i] = new_gate_bootstrapping_ciphertext(bk->params);
    }
    initialize(homKey, homIV);  
}

// New constructor with secret key for debugging
HomTrivium::HomTrivium(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV, const TFheGateBootstrappingCloudKeySet* bk, const TFheGateBootstrappingSecretKeySet* secretKeySet)
    : bk(bk), secretKeySet(secretKeySet)
{
    // Allocate the state vector
    state.resize(288);

    // Initialize each element in the state vector
    for (size_t i = 0; i < 288; ++i) {
        state[i] = new_gate_bootstrapping_ciphertext(bk->params);
    }

    initialize(homKey, homIV);  
}

void HomTrivium::initialize(const std::vector<LweSample*>& homKey, const std::vector<LweSample*>& homIV) {
    // Initialize the entire state to encrypted zeros first
    for (size_t i = 0; i < 288; ++i) {
        LweSample* encryptedZero = new_gate_bootstrapping_ciphertext(bk->params);
        bootsSymEncrypt(encryptedZero, 0, secretKeySet);  
        bootsCOPY(state[287 - i], encryptedZero, bk);     
        delete_gate_bootstrapping_ciphertext(encryptedZero);  
    }
    // Now, overwrite specific positions with the key and IV values
    // (s1, . . . , s93) ← (k0, . . . , k79, 0, . . . , 0).
    for (size_t i = 0; i < 80; ++i) {
        bootsCOPY(state[287 - i], homKey[i], bk);
    }
    // The range 80 to 92 is already set to zero, so no need to overwrite here

    // (s94, . . . , s177) ← (IV 0, . . . , IV 79, 0, . . . , 0).
    for (size_t i = 0; i < 80; ++i) {
        bootsCOPY(state[287 - (93 + i)], homIV[i], bk);
    }
    // The range 173 to 176 is already set to zero, so no need to overwrite here

    // (s178, . . . , s288) ← (0, . . . , 0, 1, 1, 1).
    // The range 177 to 284 is already set to zero, so no need to overwrite here
    for (size_t i = 285; i < 288; ++i) {
        LweSample* encryptedOne = new_gate_bootstrapping_ciphertext(bk->params);
        bootsSymEncrypt(encryptedOne, 1, secretKeySet);  // Encrypt 1 using the secret key
        bootsCOPY(state[287 - i], encryptedOne, bk);     // Use encrypted 1
        delete_gate_bootstrapping_ciphertext(encryptedOne);  // Clean up
    }

    // Perform 1152 initialization cycles (if needed)
    for (int i = 0; i < 1152; ++i) {
        cycle();
    }
}

// Perform a single cycle of Trivium homomorphically
void HomTrivium::cycle() {
    LweSample* t1 = new_gate_bootstrapping_ciphertext(bk->params);
    LweSample* t2 = new_gate_bootstrapping_ciphertext(bk->params);
    LweSample* t3 = new_gate_bootstrapping_ciphertext(bk->params);

    // Calculate t1, t2, t3
    bootsXOR(t1, state[287 - 65], state[287 - 92], bk);
    bootsXOR(t2, state[287 - 161], state[287 - 176], bk);
    bootsXOR(t3, state[287 - 242], state[287 - 287], bk);

   // Update t1, t2, t3 with additional XORs and ANDs
    LweSample* temp1 = new_gate_bootstrapping_ciphertext(bk->params);
    LweSample* temp2 = new_gate_bootstrapping_ciphertext(bk->params);

    bootsAND(temp1, state[287 - 90], state[287 - 91], bk);
    bootsXOR(t1, t1, temp1, bk);
    bootsXOR(t1, t1, state[287 - 170], bk);

    bootsAND(temp2, state[287 - 174], state[287 - 175], bk);
    bootsXOR(t2, t2, temp2, bk);
    bootsXOR(t2, t2, state[287 - 263], bk);

    bootsAND(temp1, state[287 - 285], state[287 - 286], bk);
    bootsXOR(t3, t3, temp1, bk);
    bootsXOR(t3, t3, state[287 - 68], bk);

    // Shift the state (left shift in Trivium, but reverse indexing in HomTrivium)
    for (int i = 1; i < 288; ++i) {
        bootsCOPY(state[i-1], state[i], bk);
    }
    // Set state[287] (which is state[0] in reverse indexing) to 0 after the shift
    bootsCONSTANT(state[287], 0, bk);

    // Insert t1, t2, t3 into the correct positions
    bootsCOPY(state[287 - 0], t3, bk);  // Insert t3 into state[287] (msb in Trivium)
    bootsCOPY(state[287 - 93], t1, bk);  // Insert t1 into state[194]
    bootsCOPY(state[287 - 177], t2, bk);  // Insert t2 into state[110] (should correspond to state[177] in Trivium)

    // Clean up
    delete_gate_bootstrapping_ciphertext(t1);
    delete_gate_bootstrapping_ciphertext(t2);
    delete_gate_bootstrapping_ciphertext(t3);
    delete_gate_bootstrapping_ciphertext(temp1);
    delete_gate_bootstrapping_ciphertext(temp2);
}

// Generate the next bit in the keystream homomorphically
LweSample* HomTrivium::nextBit() {
    LweSample* keystreamBit = new_gate_bootstrapping_ciphertext(bk->params);
    LweSample* temp1 = new_gate_bootstrapping_ciphertext(bk->params);
    LweSample* temp2 = new_gate_bootstrapping_ciphertext(bk->params);

    bootsXOR(keystreamBit, state[287 - 65], state[287 - 92], bk);
    bootsXOR(temp1, state[287 - 161], state[287 - 176], bk);
    bootsXOR(temp2, state[287 - 242], state[287 - 287], bk);

    bootsXOR(keystreamBit, keystreamBit, temp1, bk);
    bootsXOR(keystreamBit, keystreamBit, temp2, bk);

    delete_gate_bootstrapping_ciphertext(temp1);
    delete_gate_bootstrapping_ciphertext(temp2);

    cycle();
    return keystreamBit;
}

// Generate a keystream of a given length homomorphically
std::vector<LweSample*> HomTrivium::generateKeystream(size_t length) {
    std::vector<LweSample*> keystream(length);

    for (size_t i = 0; i < length; ++i) {
        keystream[i] = nextBit();
    }
    return keystream;
}

// Homomorphic encryption/decryption (since it's symmetric, it's the same function)
std::vector<LweSample*> HomTrivium::homEncryptDecrypt(const std::vector<LweSample*>& data, const std::vector<LweSample*>& keystream) const {
    std::vector<LweSample*> result(data.size());

    for (size_t i = 0; i < data.size(); ++i) {
        result[i] = new_gate_bootstrapping_ciphertext(bk->params);
        bootsXOR(result[i], data[i], keystream[i], bk);
    }

    return result;
}

// Function to decrypt and print intermediate values for debugging
void HomTrivium::decryptAndPrint(const char* label, LweSample* sample) const {
    if (secretKeySet) {
        uint8_t bit = bootsSymDecrypt(sample, secretKeySet);
        std::cout << label << ": " << (int)bit << std::endl;
    }
} 

// Function to print the details of the LweSamples in the state
void HomTrivium::printStateDetails() const {
    for (size_t i = 0; i < state.size(); ++i) {
        std::cout << "State " << 287 - i << ": " << std::endl;
        std::cout << "a[0] = " << state[i]->a[0] << ", ";  
        std::cout << "b = " << state[i]->b << ", ";
        std::cout << "current_variance = " << state[i]->current_variance << std::endl;
    }
}
