#ifndef UTIL_HPP
#define UTIL_HPP

#include <vector>
#include <random>
#include <algorithm>
#include <functional>
#include <tfhe/tfhe.h>
#include <vector>
#include <cstdint>
#include "Trivium.hpp"
#include "homTrivium.hpp"

std::vector<uint8_t> generate_secure_random_vector(size_t length);
std::vector<LweSample*> encodeToLweSamples(const std::vector<uint8_t>& data, const LweParams* lweParams);
std::vector<LweSample*> encryptKeyWithPublicKey(const std::vector<uint8_t>& key, const std::vector<LweSample*>& publicKeySet, const LweParams* lweParams);
std::vector<uint8_t> decryptLweSamples(const std::vector<LweSample*>& encryptedData, const TFheGateBootstrappingSecretKeySet* key); 
std::vector<LweSample*> symEncryptKey(const std::vector<uint8_t>& key, const TFheGateBootstrappingSecretKeySet* secretKeySet); 

uint8_t decryptSample(const LweSample* sample, const TFheGateBootstrappingSecretKeySet* secretKeySet); 
bool compareStates(const Trivium& trivium, const HomTrivium& homTrivium, const TFheGateBootstrappingSecretKeySet* secretKeySet); 
void printHomTriviumState(const HomTrivium& homTrivium, const TFheGateBootstrappingSecretKeySet* secretKeySet); 
void printTriviumState(const Trivium& trivium); 
void compareKeystreams(const std::vector<uint8_t>& triviumKeystream, const std::vector<uint8_t>& homTriviumKeystream);
#endif // UTIL_HPP

