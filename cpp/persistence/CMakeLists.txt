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
