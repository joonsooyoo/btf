add_executable(testPubEnc testPubEnc.cpp)
target_link_libraries(testPubEnc PRIVATE transcipher_lib)

add_executable(testSymEnc testSymEnc.cpp)
target_link_libraries(testSymEnc PRIVATE transcipher_lib)

add_executable(testPubKey testPubKey.cpp)
target_link_libraries(testPubKey PRIVATE transcipher_lib)

add_executable(testInit testInit.cpp)
target_link_libraries(testInit PRIVATE transcipher_lib)

add_executable(testNextBit testNextBit.cpp)
target_link_libraries(testNextBit PRIVATE transcipher_lib)

