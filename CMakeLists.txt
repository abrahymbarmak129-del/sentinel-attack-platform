cmake_minimum_required(VERSION 3.16)
project(attack-platform LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(USE_OPENSSL "Enable HTTPS targets (requires OpenSSL development headers)" OFF)

add_executable(attack-platform
    src/main.cpp
    src/http.cpp
    src/target.cpp
    src/payloads.cpp
    src/scanner.cpp
    src/report.cpp
    src/server.cpp
)

find_package(Threads REQUIRED)
target_link_libraries(attack-platform PRIVATE Threads::Threads)

if(MSVC)
    target_compile_options(attack-platform PRIVATE /W4 /O2)
else()
    target_compile_options(attack-platform PRIVATE -Wall -Wextra -O2)
endif()

if(WIN32)
    target_link_libraries(attack-platform PRIVATE ws2_32)
endif()

if(USE_OPENSSL)
    find_package(OpenSSL REQUIRED)
    target_compile_definitions(attack-platform PRIVATE AP_TLS=1)
    target_link_libraries(attack-platform PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()
