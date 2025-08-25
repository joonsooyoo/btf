#include "utilBTF.hpp"

// Utility function to save LWE samples to a file
void saveLWESamplesToFile(const LweSample* lweSamples, int numSamples, const LweParams* params, const char* filename) {
    FILE* sampleFile = fopen(filename, "wb");
    if (!sampleFile) {
        std::cerr << "Error: Unable to open " << filename << " for writing." << std::endl;
        exit(-1);
    }
    for (int i = 0; i < numSamples; ++i) {
        export_lweSample_toFile(sampleFile, &lweSamples[i], params);
    }
    fclose(sampleFile);
    std::cout << "LWE samples successfully saved to " << filename << "." << std::endl;
}
