find_package(OpenSSL REQUIRED COMPONENTS SSL)

add_executable(aegis-router
    src/main.cpp
)

target_link_libraries(aegis-router
    PRIVATE
        AegisRoute::Common
        AegisRoute::Protocol
        AegisRoute::Control
        AegisRoute::Crypto
        OpenSSL::SSL
)

target_compile_features(aegis-router PRIVATE cxx_std_23)
