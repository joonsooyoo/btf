#ifndef UTIL_HPP
#define UTIL_HPP

#include <vector>
#include <random>
#include <algorithm>
#include <functional>

// Generates a cryptographically secure random vector of the given length
std::vector<uint8_t> generate_secure_random_vector(size_t length);

#endif // UTIL_HPP

