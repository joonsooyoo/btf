#ifndef UTIL_BTF_HPP
#define UTIL_BTF_HPP

#include <tfhe/tfhe.h>
#include <tfhe/tfhe_io.h>
#include <iostream>
#include <cstdio>

// Utility function to save LWE samples to a file
void saveLWESamplesToFile(const LweSample* lweSamples, int numSamples, const LweParams* params, const char* filename);

#endif // UTIL_BTF_HPP
