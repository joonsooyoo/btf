add_executable(KeyGen KeyGen.cpp)
target_link_libraries(KeyGen transcipher_lib)

add_executable(testPK testPK.cpp)
target_link_libraries(testPK transcipher_lib)

add_executable(KeyDist KeyDist.cpp)
target_link_libraries(KeyDist transcipher_lib)

add_executable(Init Init.cpp)
target_link_libraries(Init transcipher_lib)

add_executable(Register Register.cpp)
target_link_libraries(Register transcipher_lib)

add_executable(Verify Verify.cpp)
target_link_libraries(Verify transcipher_lib)


