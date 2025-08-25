add_executable(testSymEnc testSymEnc.cpp)
target_link_libraries(testSymEnc PRIVATE transcipher_lib)

add_executable(testInit testInit.cpp)
target_link_libraries(testInit PRIVATE transcipher_lib)

add_executable(testNextBit testNextBit.cpp)
target_link_libraries(testNextBit PRIVATE transcipher_lib)

add_executable(testHomDecrypt testHomDecrypt.cpp)
target_link_libraries(testHomDecrypt PRIVATE transcipher_lib)

add_executable(testHomEncrypt testHomEncrypt.cpp)
target_link_libraries(testHomEncrypt PRIVATE transcipher_lib)

