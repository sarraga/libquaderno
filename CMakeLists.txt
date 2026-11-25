cmake_minimum_required(VERSION 3.16)
project(libquaderno VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED)

set(QUADERNO_CORE_SOURCES
    src/core/json.c
    src/core/crypto.c
    src/core/http.c
    src/core/pairing.c
    src/core/credentials.c
    src/core/client.c
    src/core/api.c
    src/transport/transport_openssl.c
    src/transport/mdns_udp.c
    src/platform/discovery.c
    src/platform/paths.c
)

if(APPLE)
    list(APPEND QUADERNO_CORE_SOURCES src/platform/usb_macos.c)
elseif(WIN32)
    list(APPEND QUADERNO_CORE_SOURCES src/platform/usb_win32.c)
else()
    list(APPEND QUADERNO_CORE_SOURCES src/platform/usb_linux.c)
endif()

add_library(quaderno ${QUADERNO_CORE_SOURCES})
add_library(quaderno::quaderno ALIAS quaderno)

option(QUADERNO_USE_SYSTEM_YYJSON "Link against system yyjson instead of vendored copy" OFF)

target_include_directories(quaderno
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(quaderno PUBLIC OpenSSL::SSL OpenSSL::Crypto)

if(QUADERNO_USE_SYSTEM_YYJSON)
    find_package(yyjson REQUIRED)
    target_compile_definitions(quaderno PRIVATE QUADERNO_USE_SYSTEM_YYJSON)
    target_link_libraries(quaderno PRIVATE yyjson::yyjson)
else()
    target_include_directories(quaderno PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party/yyjson)
endif()

if(APPLE)
    target_link_libraries(quaderno PRIVATE "-framework IOKit" "-framework CoreFoundation")
elseif(WIN32)
    target_link_libraries(quaderno PRIVATE ws2_32 setupapi iphlpapi)
endif()

if(MSVC)
    target_compile_options(quaderno PRIVATE /W4)
else()
    target_compile_options(quaderno PRIVATE -Wall -Wextra -Werror)
    if(NOT APPLE)
        target_compile_definitions(quaderno PRIVATE _POSIX_C_SOURCE=200809L)
    endif()
endif()

option(QUADERNO_BUILD_TESTS "Build offline unit tests" ON)
if(QUADERNO_BUILD_TESTS)
    enable_testing()
    add_executable(test_libquaderno tests/test_libquaderno.c)
    target_include_directories(test_libquaderno PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_link_libraries(test_libquaderno PRIVATE quaderno)
    add_test(NAME test_libquaderno COMMAND test_libquaderno)

    add_executable(test_cpp_wrapper tests/test_cpp_wrapper.cpp)
    target_link_libraries(test_cpp_wrapper PRIVATE quaderno)
    add_test(NAME test_cpp_wrapper COMMAND test_cpp_wrapper)
endif()
