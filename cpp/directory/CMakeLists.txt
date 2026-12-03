# AegisRoute Control Plane Directory executable.

add_executable(
    aegis-directory
    src/main.cpp
)

target_link_libraries(
    aegis-directory
    PRIVATE
        AegisRoute::Common
        AegisRoute::Control
)

target_compile_features(
    aegis-directory
    PRIVATE
        cxx_std_23
)

target_compile_options(
    aegis-directory
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)

add_executable(aegis-sign-inventory src/sign_inventory.cpp)
target_link_libraries(aegis-sign-inventory PRIVATE AegisRoute::Control AegisRoute::Crypto)
target_compile_features(aegis-sign-inventory PRIVATE cxx_std_23)
target_compile_options(aegis-sign-inventory PRIVATE -Wall -Wextra -Wpedantic -Werror)
