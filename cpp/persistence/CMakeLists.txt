# AegisRoute Control Plane persistent security-state storage.

find_package(SQLite3 REQUIRED)

add_library(
    aegis-persistence
    STATIC
        src/managed_sqlite_connection.cpp
        src/sqlite_replay_state_store.cpp
        src/sqlite_replay_state_store_v2.cpp
        src/sqlite_reporter_authorization_v2.cpp
)

target_include_directories(
    aegis-persistence
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(
    aegis-persistence
    PUBLIC
        cxx_std_23
)

target_compile_options(
    aegis-persistence
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)

target_link_libraries(
    aegis-persistence
    PUBLIC
        SQLite3::SQLite3
)

add_library(
    AegisRoute::Persistence
    ALIAS aegis-persistence
)

add_executable(
    aegis-db-provision
    src/provision_replay_database.cpp
)

target_link_libraries(
    aegis-db-provision
    PRIVATE
        AegisRoute::Persistence
)

target_compile_options(
    aegis-db-provision
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)

# Explicit V1-to-V2 database migration utility.
add_executable(
    aegis-db-migrate
    src/migrate_replay_database.cpp
)

target_link_libraries(
    aegis-db-migrate
    PRIVATE
        AegisRoute::Persistence
)

target_compile_options(
    aegis-db-migrate
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)


# Persistent V2 authorization and replay regression tests.
if(BUILD_TESTING)
    add_executable(
        aegis-sqlite-v2-security-test
        tests/sqlite_v2_security_test.cpp
    )

    target_link_libraries(
        aegis-sqlite-v2-security-test
        PRIVATE
            AegisRoute::Persistence
    )

    target_compile_features(
        aegis-sqlite-v2-security-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-sqlite-v2-security-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
    )

    add_test(
        NAME aegis-sqlite-v2-security-test
        COMMAND aegis-sqlite-v2-security-test
    )
endif()

# AEGIS_STEP13C22_BEGIN
if(BUILD_TESTING)
    add_executable(
        aegis-sqlite-v3-managed-connection-test
        tests/sqlite_v3_managed_connection_test.cpp
    )

    target_link_libraries(
        aegis-sqlite-v3-managed-connection-test
        PRIVATE
            AegisRoute::Persistence
    )

    target_compile_features(
        aegis-sqlite-v3-managed-connection-test
        PRIVATE
            cxx_std_23
    )

    target_compile_options(
        aegis-sqlite-v3-managed-connection-test
        PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
    )

    add_test(
        NAME aegis-sqlite-v3-managed-connection-test
        COMMAND aegis-sqlite-v3-managed-connection-test
    )
endif()
# AEGIS_STEP13C22_END

# AEGIS_STEP13C40_BEGIN
# Explicit, validated V2-to-V3 database migration utility.
add_executable(
    aegis-db-migrate-v2-v3
    src/migrate_replay_database_v2_v3.cpp
)

target_link_libraries(
    aegis-db-migrate-v2-v3
    PRIVATE
        AegisRoute::Persistence
)

target_compile_features(
    aegis-db-migrate-v2-v3
    PRIVATE
        cxx_std_23
)

target_compile_options(
    aegis-db-migrate-v2-v3
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
)
# AEGIS_STEP13C40_END

# AEGIS_STEP13C47_BEGIN
# Durable V3 trusted-reporter credential lifecycle.
# This library API requires a separately authorized caller
# and an already validated V3 SQLite connection.
target_sources(aegis-persistence PRIVATE
    src/sqlite_trusted_reporter_store_v3.cpp
)

target_include_directories(aegis-persistence PRIVATE
    ${PROJECT_SOURCE_DIR}/cpp/crypto/include
)
# AEGIS_STEP13C47_END

# AEGIS_STEP13C48A_BEGIN
# Durable V3 trusted-reporter credential lifecycle regression.
add_executable(
    aegis-sqlite-v3-trusted-reporter-lifecycle-test
    tests/sqlite_v3_trusted_reporter_lifecycle_test.cpp
)

target_include_directories(
    aegis-sqlite-v3-trusted-reporter-lifecycle-test
    PRIVATE
    ${PROJECT_SOURCE_DIR}/cpp/crypto/include
)

target_link_libraries(
    aegis-sqlite-v3-trusted-reporter-lifecycle-test
    PRIVATE
    aegis-persistence
    SQLite3::SQLite3
)

add_test(
    NAME aegis-sqlite-v3-trusted-reporter-lifecycle-test
    COMMAND aegis-sqlite-v3-trusted-reporter-lifecycle-test
)
# AEGIS_STEP13C48A_END

# AEGIS_STEP13C50_BEGIN
# In-memory SQLite authorization and transaction fault injection.
add_executable(
    aegis-sqlite-v3-trusted-reporter-failure-test
    tests/sqlite_v3_trusted_reporter_failure_test.cpp
)

target_include_directories(
    aegis-sqlite-v3-trusted-reporter-failure-test
    PRIVATE
    ${PROJECT_SOURCE_DIR}/cpp/crypto/include
)

target_link_libraries(
    aegis-sqlite-v3-trusted-reporter-failure-test
    PRIVATE
    aegis-persistence
    SQLite3::SQLite3
)

add_test(
    NAME aegis-sqlite-v3-trusted-reporter-failure-test
    COMMAND aegis-sqlite-v3-trusted-reporter-failure-test
)
# AEGIS_STEP13C50_END


# Independent native allocation replay database.
add_executable(
    aegis-allocation-db-provision
    src/provision_allocation_database.cpp
)

target_link_libraries(
    aegis-allocation-db-provision
    PRIVATE AegisRoute::Persistence
)

target_compile_options(
    aegis-allocation-db-provision
    PRIVATE -Wall -Wextra -Wpedantic -Werror
)

if(BUILD_TESTING)
    add_executable(
        aegis-managed-allocation-storage-test
        tests/managed_allocation_storage_test.cpp
    )

    target_link_libraries(
        aegis-managed-allocation-storage-test
        PRIVATE AegisRoute::Persistence
    )

    target_compile_options(
        aegis-managed-allocation-storage-test
        PRIVATE -Wall -Wextra -Wpedantic -Werror
    )

    add_test(
        NAME aegis-managed-allocation-storage-test
        COMMAND aegis-managed-allocation-storage-test
    )
endif()
