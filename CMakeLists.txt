cmake_minimum_required(VERSION 3.20)
project(lu_hash LANGUAGES CXX)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR "This package currently supports only 32-bit (x86) builds.")
endif()

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(unofficial-argon2 CONFIG REQUIRED)
find_package(cryptopp CONFIG REQUIRED)
find_path(SQUIRREL_INCLUDE_DIR squirrel.h REQUIRED)

add_library(lu_hash SHARED
    lu_hash.cpp
    bcrypt-compat/bcrypt_adapter.cpp
    third_party/Bcrypt.cpp/src/bcrypt.cpp
    third_party/Bcrypt.cpp/src/blowfish.cpp
)

target_include_directories(lu_hash PRIVATE
    "${SQUIRREL_INCLUDE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/bcrypt-compat"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/Bcrypt.cpp/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/Bcrypt.cpp/src"
)

target_link_libraries(lu_hash PRIVATE
    OpenSSL::Crypto
    unofficial::argon2::libargon2
    cryptopp::cryptopp
)

set_target_properties(lu_hash PROPERTIES PREFIX "")
if(NOT MSVC)
    set_target_properties(lu_hash PROPERTIES
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN YES
    )
endif()
