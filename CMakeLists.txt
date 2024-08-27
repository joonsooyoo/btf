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
    src/KeyCtxManager.cpp
    src/util.cpp
    src/TFHEHelper.cpp
    src/homTrivium.cpp
    src/homTriviumOPT.cpp
)

# Find the TFHE library
find_library(TFHE_LIB tfhe-spqlios-fma REQUIRED)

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
    target_link_libraries(transcipher_lib PUBLIC ${TFHE_LIB} OpenMP::OpenMP_CXX)
else()
    message(FATAL_ERROR "OpenMP not found.")
    target_link_libraries(transcipher_lib PUBLIC ${TFHE_LIB})
endif()

# Add subdirectory for tests
add_subdirectory(test)
