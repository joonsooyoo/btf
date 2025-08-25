#ifndef BTF_KEY_DIST_HPP
#define BTF_KEY_DIST_HPP

#include "Trivium.hpp"
#include <vector>
#include <cstdint>
#include <string>
#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>

// Class to handle key distribution in the Biometric Transciphering Framework (BTF)
class BTFKeyDist {
public:
    // Constructor that initializes key and IV for Trivium
    BTFKeyDist();
    
    // Generates symmetric keys and IV using Trivium
    void generateSymmetricKeys();
    
    // Saves symmetric keys and IV to files
    void saveSymmetricKeysToFile(const std::vector<uint8_t>& symmetricKey, const std::vector<uint8_t>& iv) const;
    
    // Generates public keys as LWE samples
    LweSample* generatePublicKeys(TFheGateBootstrappingParameterSet* params, TFheGateBootstrappingSecretKeySet* secretKey, const std::vector<uint8_t>& symmetricKey);
    
    // Saves public keys to a file
    void savePublicKeysToFile(LweSample* lweSamples, int32_t numSamples, const LweParams* in_out_params, const std::string& filename) const;

    // Generates random key k' for double encryption
    std::vector<uint8_t> generateDoubleEncKey(int size) const;

    // Saves the double encryption key (dk) to a file
    void saveDoubleEncKeyToFile(const std::vector<uint8_t>& doubleEncKey) const;

    // Performs double encryption of public keys using the double encryption key
    void doubleEncryptPublicKeys(LweSample* lweSamples, int32_t numSamples, const std::vector<uint8_t>& doubleEncKey, const LweParams* params) const;

    // Performs double decryption of public keys using the double encryption key
    void doubleDecryptPublicKeys(LweSample* lweSamples, int32_t numSamples, const std::vector<uint8_t>& doubleEncKey, const LweParams* params) const;

    // Getter for the symmetric key
    std::vector<uint8_t> getSymmetricKey() const;
    
    // Getter for the initialization vector (IV)
    std::vector<uint8_t> getIV() const;

private:
    // Symmetric key vector
    std::vector<uint8_t> symmetricKey;
    // Initialization vector (IV)
    std::vector<uint8_t> iv;
};

#endif // BTF_KEY_DIST_HPP
