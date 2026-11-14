# AegisRoute cryptographic primitives

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

add_library(aegis-crypto
    src/chacha20_poly1305.cpp
    src/cell_crypto_context.cpp
    src/ed25519.cpp
    src/hkdf_sha256.cpp
    src/hop_key.cpp
    src/onion_layer.cpp
    src/x25519.cpp
)

add_library(AegisRoute::Crypto ALIAS aegis-crypto)

target_compile_features(aegis-crypto
    PUBLIC
        cxx_std_23
)

target_include_directories(aegis-crypto
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(aegis-crypto
    PUBLIC
        AegisRoute::Common
        OpenSSL::Crypto
)

add_executable(aegis-chacha20-poly1305-test
    tests/chacha20_poly1305_test.cpp
)

target_link_libraries(aegis-chacha20-poly1305-test
    PRIVATE
        AegisRoute::Crypto
)

add_executable(aegis-ed25519-test
    tests/ed25519_test.cpp
)

target_link_libraries(aegis-ed25519-test
    PRIVATE
        AegisRoute::Crypto
)

add_executable(aegis-x25519-test
    tests/x25519_test.cpp
)

target_link_libraries(aegis-x25519-test
    PRIVATE
        AegisRoute::Crypto
)

add_executable(aegis-hkdf-sha256-test
    tests/hkdf_sha256_test.cpp
)

target_link_libraries(aegis-hkdf-sha256-test
    PRIVATE
        AegisRoute::Crypto
)

add_executable(aegis-hop-key-test
    tests/hop_key_test.cpp
)

target_link_libraries(aegis-hop-key-test
    PRIVATE
        AegisRoute::Crypto
)

add_executable(aegis-hop-crypto-test
    tests/hop_crypto_test.cpp
)

target_link_libraries(aegis-hop-crypto-test
    PRIVATE
        AegisRoute::Crypto
)

add_executable(aegis-onion-layer-test
    tests/onion_layer_test.cpp
)

target_link_libraries(aegis-onion-layer-test
    PRIVATE
        AegisRoute::Crypto
)

add_executable(aegis-three-hop-onion-test
    tests/three_hop_onion_test.cpp
)

target_link_libraries(aegis-three-hop-onion-test
    PRIVATE
        AegisRoute::Crypto
)

add_executable(aegis-cell-crypto-context-test
    tests/cell_crypto_context_test.cpp
)

target_link_libraries(aegis-cell-crypto-context-test
    PRIVATE
        AegisRoute::Crypto
)
