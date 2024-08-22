add_executable(testKeyGen testKeyGen.cpp)
target_link_libraries(testKeyGen PRIVATE transcipher_lib)

add_executable(testEncrypt testEncrypt.cpp)
target_link_libraries(testEncrypt PRIVATE transcipher_lib)

add_executable(testSave testSave.cpp)
target_link_libraries(testSave PRIVATE transcipher_lib)

