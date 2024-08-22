#include "util.hpp"

std::vector<uint8_t> generate_secure_random_vector(size_t length) {
    std::vector<uint8_t> data(length);
    std::random_device rd;
    std::generate(data.begin(), data.end(), std::ref(rd));
    return data;
}

