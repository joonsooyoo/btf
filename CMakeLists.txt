cmake_minimum_required(VERSION 3.10)
project(transcipher)

# Specify the C++ standard
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED True)

# Include directories
include_directories(include)

# Add the main library with all related source files
add_library(transcipher_lib
    src/Trivium.cpp
    src/util.cpp
    src/TFHEHelper.cpp
    src/homTrivium.cpp
    src/utilBTF.cpp
    src/btfKeyDist.cpp
#    src/btfInit.cpp
#    src/btfRegister.cpp
#    src/btfVerify.cpp
)

# Find the TFHE library
find_library(TFHE_LIB tfhe-spqlios-fma REQUIRED)

# Find OpenSSL
find_package(OpenSSL REQUIRED)
include_directories(${OPENSSL_INCLUDE_DIR})

# Find OpenMP
find_package(OpenMP REQUIRED)

if(OpenMP_CXX_FOUND)
    # Determine if the compiler is GCC or Clang
    if ("${CMAKE_CXX_COMPILER_ID}" STREQUAL "GNU")
        # For GCC, ensure nvptx offloading is enabled and disable LTO
        target_compile_options(transcipher_lib PUBLIC -fopenmp -foffload=nvptx-none -fno-lto)
        target_link_options(transcipher_lib PUBLIC -fno-lto)
        message(STATUS "Using GCC with OpenMP GPU offloading")
    elseif("${CMAKE_CXX_COMPILER_ID}" STREQUAL "Clang")
        # For Clang, enable the appropriate CUDA offloading
        target_compile_options(transcipher_lib PUBLIC -fopenmp -fopenmp-targets=nvptx64-nvidia-cuda)
        message(STATUS "Using Clang with OpenMP GPU offloading")
    else()
        message(WARNING "Unknown compiler. Falling back to standard OpenMP.")
        target_compile_options(transcipher_lib PUBLIC -fopenmp)
    endif()
    target_link_libraries(transcipher_lib PUBLIC ${TFHE_LIB} OpenMP::OpenMP_CXX ${OPENSSL_LIBRARIES})
else()
    message(FATAL_ERROR "OpenMP not found.")
    target_link_libraries(transcipher_lib PUBLIC ${TFHE_LIB} ${OPENSSL_LIBRARIES})
endif()

# Add subdirectory for tests
add_subdirectory(test)
