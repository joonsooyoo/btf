#include "KeyCtxManager.hpp"
#include <fstream>      // For std::ofstream, std::ifstream
#include <stdexcept>    // For std::runtime_error
#include <iterator>     // For std::istreambuf_iterator
#include <sys/stat.h>   // For mkdir

void KeyCtxManager::saveToFile(const std::string& filename, const std::vector<uint8_t>& data) const {
    // Extract the directory part of the filename
    size_t lastSlashPos = filename.find_last_of('/');
    if (lastSlashPos != std::string::npos) {
        std::string directory = filename.substr(0, lastSlashPos);
        // Create the directory if it doesn't exist
        struct stat info;
        if (stat(directory.c_str(), &info) != 0 || !(info.st_mode & S_IFDIR)) {
            if (mkdir(directory.c_str(), 0755) != 0) {
                throw std::runtime_error("Could not create directory: " + directory);
            }
        }
    }

    // Open the file and write data to it
    std::ofstream outFile(filename, std::ios::binary);
    if (!outFile) {
        throw std::runtime_error("Could not open file for writing: " + filename);
    }
    outFile.write(reinterpret_cast<const char*>(data.data()), data.size());
    outFile.close();
}

std::vector<uint8_t> KeyCtxManager::loadFromFile(const std::string& filename) const {
    std::ifstream inFile(filename, std::ios::binary);
    if (!inFile) {
        throw std::runtime_error("Could not open file for reading: " + filename);
    }
    std::vector<uint8_t> data((std::istreambuf_iterator<char>(inFile)), std::istreambuf_iterator<char>());
    inFile.close();
    return data;
}

