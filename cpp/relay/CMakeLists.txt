add_executable(
    aegis-relay
    src/main.cpp
)

target_link_libraries(
    aegis-relay
    PRIVATE
        AegisRoute::Common
        AegisRoute::Protocol
        AegisRoute::Crypto
)

target_compile_features(
    aegis-relay
    PRIVATE
        cxx_std_23
)

add_executable(
    aegis-circuit-state-test
    src/circuit_state_test.cpp
)

target_link_libraries(
    aegis-circuit-state-test
    PRIVATE
        AegisRoute::Common
        AegisRoute::Crypto
)

target_compile_features(
    aegis-circuit-state-test
    PRIVATE
        cxx_std_23
)
