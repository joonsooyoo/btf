#ifndef KEY_CTX_MANAGER_HPP
#define KEY_CTX_MANAGER_HPP

#include <vector>
#include <string>

class KeyCtxManager {
public:
    // Save data (like ciphertext) to a file
    void saveToFile(const std::string& filename, const std::vector<uint8_t>& data) const;

    // Load data (like ciphertext) from a file
    std::vector<uint8_t> loadFromFile(const std::string& filename) const;
};

#endif // KEY_CTX_MANAGER_HPP

