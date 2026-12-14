# AegisRoute cryptographic primitives

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

add_library(aegis-crypto
    src/chacha20_poly1305.cpp
    src/cell_crypto_context.cpp
    src/ed25519.cpp
    src/hkdf_sha256.cpp
    src/hybrid_key_schedule.cpp
    src/hybrid_signature.cpp
    src/hybrid_transcript.cpp
    src/hop_key.cpp
    src/ml_dsa_65.cpp
    src/ml_kem_768.cpp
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

add_executable(aegis-ml-dsa-65-test
    tests/ml_dsa_65_test.cpp
)

target_link_libraries(aegis-ml-dsa-65-test
    PRIVATE
        AegisRoute::Crypto
)

add_executable(aegis-ml-kem-768-test
    tests/ml_kem_768_test.cpp
)

target_link_libraries(aegis-ml-kem-768-test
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

add_executable(aegis-hybrid-key-schedule-test
    tests/hybrid_key_schedule_test.cpp
)

target_link_libraries(aegis-hybrid-key-schedule-test
    PRIVATE
        AegisRoute::Crypto
)

add_executable(aegis-hybrid-signature-test
    tests/hybrid_signature_test.cpp
)

target_link_libraries(aegis-hybrid-signature-test
    PRIVATE
        AegisRoute::Crypto
)

add_executable(aegis-hybrid-transcript-test
    tests/hybrid_transcript_test.cpp
)

target_link_libraries(aegis-hybrid-transcript-test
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

add_executable(aegis-secure-buffer-test
    tests/secure_buffer_test.cpp
)

target_link_libraries(aegis-secure-buffer-test
    PRIVATE
        AegisRoute::Crypto
)

# AegisRoute CTest registration for cryptographic tests.
if(BUILD_TESTING)
    add_test(
        NAME aegis-chacha20-poly1305-test
        COMMAND aegis-chacha20-poly1305-test
    )
    add_test(
        NAME aegis-ed25519-test
        COMMAND aegis-ed25519-test
    )
    add_test(
        NAME aegis-ml-dsa-65-test
        COMMAND aegis-ml-dsa-65-test
    )
    add_test(
        NAME aegis-ml-kem-768-test
        COMMAND aegis-ml-kem-768-test
    )
    add_test(
        NAME aegis-x25519-test
        COMMAND aegis-x25519-test
    )
    add_test(
        NAME aegis-hkdf-sha256-test
        COMMAND aegis-hkdf-sha256-test
    )
    add_test(
        NAME aegis-hybrid-key-schedule-test
        COMMAND aegis-hybrid-key-schedule-test
    )
    add_test(
        NAME aegis-hybrid-signature-test
        COMMAND aegis-hybrid-signature-test
    )
    add_test(
        NAME aegis-hybrid-transcript-test
        COMMAND aegis-hybrid-transcript-test
    )
    add_test(
        NAME aegis-hop-key-test
        COMMAND aegis-hop-key-test
    )
    add_test(
        NAME aegis-hop-crypto-test
        COMMAND aegis-hop-crypto-test
    )
    add_test(
        NAME aegis-onion-layer-test
        COMMAND aegis-onion-layer-test
    )
    add_test(
        NAME aegis-three-hop-onion-test
        COMMAND aegis-three-hop-onion-test
    )
    add_test(
        NAME aegis-cell-crypto-context-test
        COMMAND aegis-cell-crypto-context-test
    )
    add_test(
        NAME aegis-secure-buffer-test
        COMMAND aegis-secure-buffer-test
    )
endif()
