add_library(aegis-common INTERFACE)

target_include_directories(
    aegis-common
    INTERFACE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(
    aegis-common
    INTERFACE
        cxx_std_23
)

add_library(AegisRoute::Common ALIAS aegis-common)

add_executable(
    aegis-common-test
    tests/common_test.cpp
)

target_link_libraries(
    aegis-common-test
    PRIVATE
        AegisRoute::Common
)

# AegisRoute CTest registration for common tests.
if(BUILD_TESTING)
    add_test(
        NAME aegis-common-test
        COMMAND aegis-common-test
    )
endif()
