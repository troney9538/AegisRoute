add_library(
    aegis-protocol
    src/serialization.cpp
    src/validation.cpp
    src/cell_serialization.cpp
    src/circuit_handshake.cpp
    src/circuit_extension.cpp
)

target_include_directories(
    aegis-protocol
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(
    aegis-protocol
    PUBLIC
        AegisRoute::Common
)

target_compile_features(
    aegis-protocol
    PUBLIC
        cxx_std_23
)

add_library(AegisRoute::Protocol ALIAS aegis-protocol)

add_executable(
    aegis-cell-header-test
    tests/cell_header_test.cpp
)

target_link_libraries(
    aegis-cell-header-test
    PRIVATE
        AegisRoute::Protocol
)

add_executable(
    aegis-serialization-test
    tests/serialization_test.cpp
)

target_link_libraries(
    aegis-serialization-test
    PRIVATE
        AegisRoute::Protocol
)

add_executable(
    aegis-validation-test
    tests/validation_test.cpp
)

target_link_libraries(
    aegis-validation-test
    PRIVATE
        AegisRoute::Protocol
)

add_executable(
    aegis-cell-test
    tests/cell_test.cpp
)

target_link_libraries(
    aegis-cell-test
    PRIVATE
        AegisRoute::Protocol
)

add_executable(
    aegis-cell-serialization-test
    tests/cell_serialization_test.cpp
)

target_link_libraries(
    aegis-cell-serialization-test
    PRIVATE
        AegisRoute::Protocol
)

add_executable(
    aegis-circuit-handshake-test
    tests/circuit_handshake_test.cpp
)

target_link_libraries(
    aegis-circuit-handshake-test
    PRIVATE
        AegisRoute::Protocol
)

add_executable(
    aegis-circuit-extension-test
    tests/circuit_extension_test.cpp
)

target_link_libraries(
    aegis-circuit-extension-test
    PRIVATE
        AegisRoute::Protocol
)
