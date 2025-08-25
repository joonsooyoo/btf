#include "Trivium.hpp"
#include "homTrivium.hpp"
#include "TFHEHelper.hpp"
#include "util.hpp"
#include "rsa_utils.hpp"
#include <iostream>
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#include <vector>
#include <cassert>

int main() {
    // (1) Client generates a message (e.g., "hello")
    std::vector<uint8_t> message = {'h', 'e', 'l', 'l', 'o'};  // 40 bits

    // (2) Initialize TFHE parameters, Trivium parameters and RSA key generation
    TFheGateBootstrappingParameterSet* params = TFHEHelper::initializeParams(128);
    TFheGateBootstrappingSecretKeySet* secretKeySet = TFHEHelper::generateKeySet(params);

    RSAUtils rsa;
    const int key_length = 2048;

    if (!rsa.GenerateKeys(key_length)) {
        std::cerr << "Failed to generate RSA keys." << std::endl;
        return 1;
    }

    // Save the private key for later decryption
    if (!rsa.SavePrivateKey("private_key.pem")) {
        std::cerr << "Failed to save RSA private key." << std::endl;
        return 1;
    }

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
    std::vector<LweSample*> homomorphicDecryptedMessage = homTriviumInstance.homEncryptDecrypt(encryptedCiphertext, homTriviumEncryptedKeystream);

    // (7) Re-encrypt the message (homomorphic encryption) with the same keystream (like reversing the encryption)
    std::vector<LweSample*> homomorphicallyEncryptedMessage = homTriviumInstance.homEncryptDecrypt(homomorphicDecryptedMessage, homTriviumEncryptedKeystream);
 
    // (8) Decrypt the result to obtain ciphertext c encrypted under Trivium keystream
    std::vector<uint8_t> ciphertext_c = decryptLweSamples(homomorphicallyEncryptedMessage, secretKeySet);

    // (9) Check if the re-encrypted message matches the original ciphertext
    if (ciphertext_c == ciphertext) {
        std::cout << "Re-encryption successful, ciphertext matches!" << std::endl;
    } else {
        std::cout << "Re-encryption failed, ciphertext does not match!" << std::endl;
    }

    // (10) RSA Encryption of ciphertext_c
    std::vector<uint8_t> rsaEncryptedCiphertext = rsa.Encrypt(ciphertext_c);
    if (rsaEncryptedCiphertext.empty()) {
        std::cerr << "RSA encryption failed." << std::endl;
        return 1;
    }

    // (11) RSA Decryption
    RSAUtils rsaDecryptor;
    if (!rsaDecryptor.LoadPrivateKey("private_key.pem")) {
        std::cerr << "Failed to load RSA private key." << std::endl;
        return 1;
    }

    std::vector<uint8_t> rsaDecryptedCiphertext = rsaDecryptor.Decrypt(rsaEncryptedCiphertext);
    if (rsaDecryptedCiphertext.empty()) {
        std::cerr << "RSA decryption failed." << std::endl;
        return 1;
    }

    // (12) Decrypt the message using Trivium's keystream
    std::vector<uint8_t> decryptedMessage = trivium.decrypt(rsaDecryptedCiphertext, triviumKeystream);
    
    // Trim padding
    decryptedMessage.resize(message.size());
    
    // (13) Verify the decrypted message matches the original
    if (decryptedMessage == message) {
        std::cout << "Final decryption successful: ";
        for (char c : decryptedMessage) {
            std::cout << c;
        }
        std::cout << std::endl;
    } else {
        std::cout << "Final decryption failed, message does not match." << std::endl;
    }

    // Clean up dynamically allocated LweSamples
    for (auto sample : encryptedIV) delete_LweSample(sample);
    for (auto sample : encryptedKey) delete_LweSample(sample);
    for (auto sample : homTriviumEncryptedKeystream) delete_LweSample(sample);
    for (auto sample : encryptedCiphertext) delete_LweSample(sample);
    for (auto sample : homomorphicDecryptedMessage) delete_LweSample(sample);
    for (auto sample : homomorphicallyEncryptedMessage) delete_LweSample(sample);

    // Clean up TFHE secret key set
    delete_gate_bootstrapping_secret_keyset(secretKeySet);
    delete_gate_bootstrapping_parameters(params);

    return 0;
}

