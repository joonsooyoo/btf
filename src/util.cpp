#include "util.hpp"
#include <tfhe/tfhe.h>
#include <vector>
#include <cstdint>
#include <iostream>

std::vector<uint8_t> generate_secure_random_vector(size_t length) {
    std::vector<uint8_t> data(length);
    std::random_device rd;
    std::generate(data.begin(), data.end(), std::ref(rd));
    return data;
}

std::vector<LweSample*> encodeToLweSamples(const std::vector<uint8_t>& data, const LweParams* lweParams) {
    std::vector<LweSample*> encodedData(data.size() * 8);

    for (size_t i = 0; i < data.size() * 8; ++i) {
        encodedData[i] = new_LweSample(lweParams);
        
        int bit_value = (data[i / 8] >> (i % 8)) & 1;
        Torus32 message = bit_value ? modSwitchToTorus32(1, 8) : modSwitchToTorus32(-1, 8);

        lweNoiselessTrivial(encodedData[i], message, lweParams);
    }

    return encodedData;
}


std::vector<LweSample*> encryptKeyWithPublicKey(const std::vector<uint8_t>& key, const std::vector<LweSample*>& publicKeySet, const LweParams* lweParams) {
    std::vector<LweSample*> encryptedKey(key.size() * 8);

    for (size_t i = 0; i < key.size() * 8; ++i) {
        encryptedKey[i] = new_LweSample(lweParams);
        
        int bit_value = (key[i / 8] >> (i % 8)) & 1;
        Torus32 message = bit_value ? modSwitchToTorus32(1, 8) : modSwitchToTorus32(-1, 8);

        lweNoiselessTrivial(encryptedKey[i], message, lweParams);
        lweAddTo(encryptedKey[i], publicKeySet[i], lweParams);
    }

    return encryptedKey;
}

std::vector<uint8_t> decryptLweSamples(const std::vector<LweSample*>& encryptedData, const TFheGateBootstrappingSecretKeySet* key) {
    std::vector<uint8_t> decryptedData(encryptedData.size() / 8, 0);

    for (size_t i = 0; i < encryptedData.size(); ++i) {
        // Decrypt the bit using the secret key set
        int decryptedBit = bootsSymDecrypt(encryptedData[i], key);

        // Set the corresponding bit in the byte
        if (decryptedBit == 1) {
            decryptedData[i / 8] |= (1 << (i % 8));
        }
    }

    return decryptedData;
}

std::vector<LweSample*> symEncryptKey(const std::vector<uint8_t>& key, const TFheGateBootstrappingSecretKeySet* secretKeySet) {
    const LweParams* lweParams = secretKeySet->params->in_out_params;
    std::vector<LweSample*> encryptedKey(key.size() * 8);

    for (size_t i = 0; i < key.size() * 8; ++i) {
        encryptedKey[i] = new_LweSample(lweParams);
        
        // Encrypt each bit of the key using the secret key
        int bit_value = (key[i / 8] >> (i % 8)) & 1;
        bootsSymEncrypt(encryptedKey[i], bit_value, secretKeySet);
    }

    return encryptedKey;
}

// Function to decrypt a single LweSample
uint8_t decryptSample(const LweSample* sample, const TFheGateBootstrappingSecretKeySet* secretKeySet) {
    return bootsSymDecrypt(sample, secretKeySet) ? 1 : 0;
}

// Function to compare the state of Trivium and HomTrivium
bool compareStates(const Trivium& trivium, const HomTrivium& homTrivium, const TFheGateBootstrappingSecretKeySet* secretKeySet) {
    const std::bitset<288>& triviumState = trivium.getState();
    const std::vector<LweSample*>& homState = homTrivium.getState();

    for (size_t i = 0; i < 288; ++i) {
        uint8_t homBit = decryptSample(homState[287 - i], secretKeySet); // Reversed index for HomTrivium
        uint8_t triviumBit = triviumState[i];
        if (homBit != triviumBit) {
            std::cout << "State mismatch at bit " << i << ": Trivium=" << (int)triviumBit << ", HomTrivium=" << (int)homBit << std::endl;
            return false;
        }
    }
    return true;
}

// Function to decrypt and print a subset of the state of HomTrivium
void printHomTriviumState(const HomTrivium& homTrivium, const TFheGateBootstrappingSecretKeySet* secretKeySet) {
    const auto& state = homTrivium.getState();
    std::cout << "HomTrivium State : ";
    for (size_t i = 0; i < state.size(); ++i) {
        std::cout << std::to_string(decryptSample(state[i], secretKeySet));
    }
    std::cout << std::endl;
}

void printTriviumState(const Trivium& trivium) {
    const std::bitset<288>& state = trivium.getState();
    std::cout << "Trivium State : " << state.to_string() << std::endl;
}

void compareKeystreams(const std::vector<uint8_t>& triviumKeystream, const std::vector<uint8_t>& homTriviumKeystream) {
    bool match = true;
    for (size_t i = 0; i < triviumKeystream.size(); ++i) {
        if (triviumKeystream[i] != homTriviumKeystream[i]) {
            std::cout << "Keystream mismatch at byte " << i << ": Trivium=" 
                      << std::bitset<8>(triviumKeystream[i]) << ", HomTrivium=" 
                      << std::bitset<8>(homTriviumKeystream[i]) << std::endl;
            match = false;
        }
    }
    if (match) {
        std::cout << "Keystreams match!" << std::endl;
    } else {
        std::cout << "Keystreams do not match!" << std::endl;
    }
}
