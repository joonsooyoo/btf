#include "Trivium.hpp"
#include "homTrivium.hpp"
#include "TFHEHelper.hpp"
#include "util.hpp"
#include <iostream>
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#include <vector>
#include <cassert>

int main() {
    // (1) Client generates a message (e.g., "hello")
    std::vector<uint8_t> message = {'h', 'e', 'l', 'l', 'o'};  // 40 bits

    // (2) Initialize TFHE parameters and Trivium parameters
    TFheGateBootstrappingParameterSet* params = TFHEHelper::initializeParams(128);
    TFheGateBootstrappingSecretKeySet* secretKeySet = TFHEHelper::generateKeySet(params);

    // Generate an 80-bit key and IV
    std::vector<uint8_t> key = generate_secure_random_vector(10);  // 80 bits
    std::vector<uint8_t> iv = generate_secure_random_vector(10);   // 80 bits

    // (3) Initialize both HomTrivium and plain Trivium, and generate keystreams
    Trivium trivium(key, iv);

    std::vector<LweSample*> encryptedIV = symEncryptKey(iv, secretKeySet);
    std::vector<LweSample*> encryptedKey = symEncryptKey(key, secretKeySet);
    HomTrivium homTriviumInstance(encryptedKey, encryptedIV, &secretKeySet->cloud, secretKeySet);

    // Generate keystreams for both Trivium and HomTrivium
    size_t keystreamLength = 40;  // 40 bits to match the message length
    std::vector<uint8_t> triviumKeystream = trivium.generateKeystream(keystreamLength);

    std::vector<LweSample*> homTriviumEncryptedKeystream = homTriviumInstance.generateKeystream(keystreamLength);
    std::vector<uint8_t> homTriviumKeystream = decryptLweSamples(homTriviumEncryptedKeystream, secretKeySet);

    // Compare the keystreams byte by byte
    compareKeystreams(triviumKeystream, homTriviumKeystream);

    // (4) Encrypt the message using Trivium's keystream
    std::vector<uint8_t> ciphertext = trivium.encrypt(message, triviumKeystream);
    
    // (5) Encrypt the ciphertext using the homomorphic encryption scheme
    std::vector<LweSample*> encryptedCiphertext = symEncryptKey(ciphertext, secretKeySet);

    // (6) Server decrypts the ciphertext homomorphically using the homomorphic keystream
    std::vector<LweSample*> homomorphicDecryptedMessage(encryptedCiphertext.size());

    for (size_t i = 0; i < encryptedCiphertext.size(); ++i) {
        homomorphicDecryptedMessage[i] = new_gate_bootstrapping_ciphertext(params);
        bootsXOR(homomorphicDecryptedMessage[i], encryptedCiphertext[i], homTriviumEncryptedKeystream[i], &secretKeySet->cloud);
    }

    // (7) Decrypt the homomorphically decrypted message to plaintext and check if it matches the original message
    std::vector<uint8_t> decryptedMessage = decryptLweSamples(homomorphicDecryptedMessage, secretKeySet);

    // Print the decrypted message
    std::cout << "Decrypted message: ";
    for (char c : decryptedMessage) {
        std::cout << c;
    }
    std::cout << std::endl;

    // Check if the decrypted message matches the original message
    if (decryptedMessage == message) {
        std::cout << "Message decrypted correctly!" << std::endl;
    } else {
        std::cout << "Decryption failed!" << std::endl;
    }

    // Clean up dynamically allocated LweSamples
    for (auto sample : encryptedIV) delete_LweSample(sample);
    for (auto sample : encryptedKey) delete_LweSample(sample);
    for (auto sample : homTriviumEncryptedKeystream) delete_LweSample(sample);
    for (auto sample : encryptedCiphertext) delete_LweSample(sample);
    for (auto sample : homomorphicDecryptedMessage) delete_LweSample(sample);

    // Clean up TFHE secret key set
    delete_gate_bootstrapping_secret_keyset(secretKeySet);
    delete_gate_bootstrapping_parameters(params);

    return 0;
}

