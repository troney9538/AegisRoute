add_executable(
    aegis-relay
    src/main.cpp
)

target_link_libraries(
    aegis-relay
    PRIVATE
        AegisRoute::Common
        AegisRoute::Protocol
)

target_compile_features(
    aegis-relay
    PRIVATE
        cxx_std_23
)
