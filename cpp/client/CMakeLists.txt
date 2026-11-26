add_executable(
    aegis-client
    src/main.cpp
)

target_link_libraries(
    aegis-client
    PRIVATE
        AegisRoute::Common
        AegisRoute::Protocol
        AegisRoute::Crypto
        aegis-control
)

target_compile_features(
    aegis-client
    PRIVATE
        cxx_std_23
)
