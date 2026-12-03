# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.16)
project(libquaderno VERSION 2.1.0 LANGUAGES C CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(QUADERNO_USE_SYSTEM_YYJSON "Link against system yyjson instead of vendored copy" OFF)
option(QUADERNO_BUILD_CLI "Build the example qd CLI executable" ON)
option(QUADERNO_BUILD_TESTS "Build offline unit tests" ON)
option(QUADERNO_INSTALL_COMPLETIONS "Install zsh/bash completion scripts for the CLI" ON)
option(QUADERNO_INSTALL_UDEV_RULES "Install Linux udev rules and NetworkManager profile" OFF)
option(QUADERNO_WERROR "Treat compiler warnings as errors (recommended for CI, OFF for distro builds)" OFF)

set(QUADERNO_CLI_NAME "qd" CACHE STRING "Installed binary name for the example CLI")
set(QUADERNO_UDEV_RULES_DIR "lib/udev/rules.d" CACHE PATH "Install directory for Linux udev rules")

find_package(OpenSSL REQUIRED)

set(QUADERNO_CORE_SOURCES
    src/core/json.c
    src/core/crypto.c
    src/core/http.c
    src/core/pairing.c
    src/core/credentials.c
    src/core/client.c
    src/core/api_transfer.c
    src/core/api_docs.c
    src/core/api_viewer.c
    src/core/api_system.c
    src/transport/transport_openssl.c
    src/transport/mdns_discover.c
    src/transport/mdns_platform.c
    src/transport/mdns_udp.c
    src/platform/discovery.c
    src/platform/paths.c
    src/platform/usb_common.c
)

if(APPLE)
    list(APPEND QUADERNO_CORE_SOURCES src/platform/usb_macos.c)
elseif(WIN32)
    list(APPEND QUADERNO_CORE_SOURCES src/platform/usb_win32.c)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    list(APPEND QUADERNO_CORE_SOURCES src/platform/usb_linux.c)
else()
    list(APPEND QUADERNO_CORE_SOURCES src/platform/usb_bsd.c)
endif()

# System yyjson discovery (CMake config first, then pkg-config fallback)
set(QUADERNO_YYJSON_TARGET "")
set(QUADERNO_PC_REQUIRES_PRIVATE "")
set(QUADERNO_CONFIG_YYJSON_DEP "")
if(QUADERNO_USE_SYSTEM_YYJSON)
    find_package(yyjson CONFIG QUIET)
    if(TARGET yyjson::yyjson)
        set(QUADERNO_YYJSON_TARGET yyjson::yyjson)
        set(QUADERNO_CONFIG_YYJSON_DEP "find_dependency(yyjson CONFIG)")
    else()
        find_package(PkgConfig REQUIRED)
        pkg_check_modules(YYJSON REQUIRED IMPORTED_TARGET yyjson)
        set(QUADERNO_YYJSON_TARGET PkgConfig::YYJSON)
        set(QUADERNO_CONFIG_YYJSON_DEP
            "find_dependency(PkgConfig)\npkg_check_modules(YYJSON REQUIRED IMPORTED_TARGET yyjson)")
    endif()
    set(QUADERNO_PC_REQUIRES_PRIVATE " yyjson")
endif()

# Compile core C11 objects once with hidden symbol visibility so internal
# q_* / qbuf_* / qhttp_* / qjson_* helpers do not leak out of shared builds,
# while offline white-box unit tests can still link against quaderno_obj.
add_library(quaderno_obj OBJECT ${QUADERNO_CORE_SOURCES})
set_target_properties(quaderno_obj PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    C_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)
target_include_directories(quaderno_obj
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(quaderno_obj PRIVATE OpenSSL::SSL OpenSSL::Crypto)

if(QUADERNO_USE_SYSTEM_YYJSON)
    target_compile_definitions(quaderno_obj PRIVATE QUADERNO_USE_SYSTEM_YYJSON)
    target_link_libraries(quaderno_obj PRIVATE ${QUADERNO_YYJSON_TARGET})
else()
    target_include_directories(quaderno_obj PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party/yyjson)
endif()

set(QUADERNO_WARN_FLAGS "")
if(MSVC)
    set(QUADERNO_WARN_FLAGS /W4)
    if(QUADERNO_WERROR)
        list(APPEND QUADERNO_WARN_FLAGS /WX)
    endif()
else()
    set(QUADERNO_WARN_FLAGS -Wall -Wextra)
    if(QUADERNO_WERROR)
        list(APPEND QUADERNO_WARN_FLAGS -Werror)
    endif()
endif()

if(MSVC)
    target_compile_options(quaderno_obj PRIVATE ${QUADERNO_WARN_FLAGS})
    target_compile_definitions(quaderno_obj PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(quaderno_obj PRIVATE ${QUADERNO_WARN_FLAGS})
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_definitions(quaderno_obj PRIVATE _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE)
    endif()
endif()

# Public library target (static or shared according to BUILD_SHARED_LIBS)
add_library(quaderno $<TARGET_OBJECTS:quaderno_obj>)
add_library(quaderno::quaderno ALIAS quaderno)
add_library(libquaderno::quaderno ALIAS quaderno)

set_target_properties(quaderno PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    EXPORT_NAME quaderno
    C_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)

target_include_directories(quaderno
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(quaderno PRIVATE OpenSSL::SSL OpenSSL::Crypto)
if(QUADERNO_USE_SYSTEM_YYJSON)
    target_link_libraries(quaderno PRIVATE ${QUADERNO_YYJSON_TARGET})
endif()

set(QUADERNO_PC_LIBS_PRIVATE "")
if(APPLE)
    target_link_libraries(quaderno PRIVATE "-framework IOKit" "-framework CoreFoundation")
    set(QUADERNO_PC_LIBS_PRIVATE "-framework IOKit -framework CoreFoundation")
elseif(WIN32)
    target_link_libraries(quaderno PRIVATE ws2_32 setupapi iphlpapi)
    set(QUADERNO_PC_LIBS_PRIVATE "-lws2_32 -lsetupapi -liphlpapi")
elseif(UNIX)
    find_package(Threads REQUIRED)
    target_link_libraries(quaderno PRIVATE Threads::Threads)
    if(CMAKE_THREAD_LIBS_INIT)
        set(QUADERNO_PC_LIBS_PRIVATE "${CMAKE_THREAD_LIBS_INIT}")
    endif()
endif()

set(QUADERNO_PC_CFLAGS_EXTRA "")
if(BUILD_SHARED_LIBS)
    target_compile_definitions(quaderno_obj PRIVATE QUADERNO_BUILDING_DLL)
    target_compile_definitions(quaderno INTERFACE QUADERNO_SHARED)
    if(WIN32)
        set(QUADERNO_PC_CFLAGS_EXTRA " -DQUADERNO_SHARED")
    endif()
endif()

# Example C++17 CLI client
if(QUADERNO_BUILD_CLI)
    add_executable(qd
        examples/quaderno_cli/main.cpp
        examples/quaderno_cli/cli_core.cpp
        examples/quaderno_cli/cli_files.cpp
        examples/quaderno_cli/cli_device.cpp
    )
    set_target_properties(qd PROPERTIES OUTPUT_NAME "${QUADERNO_CLI_NAME}")
    if(APPLE)
        set_target_properties(qd PROPERTIES INSTALL_RPATH "@loader_path/../${CMAKE_INSTALL_LIBDIR}")
    endif()
    target_link_libraries(qd PRIVATE quaderno)
    target_compile_options(qd PRIVATE ${QUADERNO_WARN_FLAGS})
    if(MSVC)
        target_compile_definitions(qd PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
endif()

# Offline unit tests
if(QUADERNO_BUILD_TESTS)
    enable_testing()

    # White-box C test links quaderno_obj directly so it can exercise internal helpers
    # even when BUILD_SHARED_LIBS=ON with hidden visibility.
    add_executable(test_libquaderno tests/test_libquaderno.c)
    target_include_directories(test_libquaderno
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
            ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(test_libquaderno PRIVATE quaderno_obj OpenSSL::SSL OpenSSL::Crypto)
    if(QUADERNO_USE_SYSTEM_YYJSON)
        target_link_libraries(test_libquaderno PRIVATE ${QUADERNO_YYJSON_TARGET})
    endif()
    if(APPLE)
        target_link_libraries(test_libquaderno PRIVATE "-framework IOKit" "-framework CoreFoundation")
    elseif(WIN32)
        target_link_libraries(test_libquaderno PRIVATE ws2_32 setupapi iphlpapi)
    elseif(UNIX)
        target_link_libraries(test_libquaderno PRIVATE Threads::Threads)
    endif()
    target_compile_options(test_libquaderno PRIVATE ${QUADERNO_WARN_FLAGS})
    if(MSVC)
        target_compile_definitions(test_libquaderno PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
    add_test(NAME test_libquaderno COMMAND test_libquaderno)

    # Black-box C++17 test links ONLY the public quaderno target (verifying exported ABI);
    # OpenSSL::Crypto is linked solely for the test's own ephemeral RSA key generation.
    add_executable(test_cpp_wrapper tests/test_cpp_wrapper.cpp)
    target_link_libraries(test_cpp_wrapper PRIVATE quaderno OpenSSL::Crypto)
    target_compile_options(test_cpp_wrapper PRIVATE ${QUADERNO_WARN_FLAGS})
    if(MSVC)
        target_compile_definitions(test_cpp_wrapper PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
    add_test(NAME test_cpp_wrapper COMMAND test_cpp_wrapper)

    if(QUADERNO_BUILD_CLI)
        add_executable(test_cli_put
            tests/test_cli_put.cpp
            examples/quaderno_cli/cli_core.cpp
            examples/quaderno_cli/cli_files.cpp
            examples/quaderno_cli/cli_device.cpp
        )
        target_include_directories(test_cli_put PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/examples/quaderno_cli)
        target_link_libraries(test_cli_put PRIVATE quaderno OpenSSL::Crypto)
        target_compile_options(test_cli_put PRIVATE ${QUADERNO_WARN_FLAGS})
        if(MSVC)
            target_compile_definitions(test_cli_put PRIVATE _CRT_SECURE_NO_WARNINGS)
        endif()
        add_test(NAME test_cli_put COMMAND test_cli_put)
    endif()
endif()

# --- Install & packaging rules -------------------------------------------------

if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
    set(QUADERNO_PC_LIBDIR "${CMAKE_INSTALL_LIBDIR}")
else()
    set(QUADERNO_PC_LIBDIR "\${exec_prefix}/${CMAKE_INSTALL_LIBDIR}")
endif()

if(IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
    set(QUADERNO_PC_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}")
else()
    set(QUADERNO_PC_INCLUDEDIR "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
endif()

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/libquaderno.pc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/libquaderno.pc"
    @ONLY
)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/libquadernoConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/libquadernoConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/libquaderno"
)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/libquadernoConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(TARGETS quaderno
    EXPORT libquadernoTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)

install(FILES
    include/quaderno.h
    include/quaderno_transport.h
    include/quaderno.hpp
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/libquaderno.pc"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
)

install(EXPORT libquadernoTargets
    FILE libquadernoTargets.cmake
    NAMESPACE libquaderno::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/libquaderno"
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/libquadernoConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/libquadernoConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/libquaderno"
)

if(QUADERNO_BUILD_CLI)
    install(TARGETS qd
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    )
    install(FILES docs/qd.1
        DESTINATION "${CMAKE_INSTALL_MANDIR}/man1"
        RENAME "${QUADERNO_CLI_NAME}.1"
    )
    if(QUADERNO_INSTALL_COMPLETIONS)
        file(READ "${CMAKE_CURRENT_SOURCE_DIR}/completions/_qd" _qd_zsh_content)
        file(READ "${CMAKE_CURRENT_SOURCE_DIR}/completions/qd.bash" _qd_bash_content)
        if(NOT QUADERNO_CLI_NAME STREQUAL "qd")
            string(REPLACE "#compdef qd" "#compdef ${QUADERNO_CLI_NAME}" _qd_zsh_content "${_qd_zsh_content}")
            string(REPLACE "qd __complete" "${QUADERNO_CLI_NAME} __complete" _qd_zsh_content "${_qd_zsh_content}")
            string(REPLACE "qd __complete" "${QUADERNO_CLI_NAME} __complete" _qd_bash_content "${_qd_bash_content}")
            string(REPLACE "complete -F _qd qd" "complete -F _qd ${QUADERNO_CLI_NAME}" _qd_bash_content "${_qd_bash_content}")
        endif()
        file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/_${QUADERNO_CLI_NAME}" "${_qd_zsh_content}")
        file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/${QUADERNO_CLI_NAME}.bash" "${_qd_bash_content}")
        install(FILES "${CMAKE_CURRENT_BINARY_DIR}/_${QUADERNO_CLI_NAME}"
            DESTINATION "${CMAKE_INSTALL_DATADIR}/zsh/site-functions"
        )
        install(FILES "${CMAKE_CURRENT_BINARY_DIR}/${QUADERNO_CLI_NAME}.bash"
            DESTINATION "${CMAKE_INSTALL_DATADIR}/bash-completion/completions"
            RENAME "${QUADERNO_CLI_NAME}"
        )
    endif()
endif()

if(QUADERNO_INSTALL_UDEV_RULES AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    install(FILES contrib/linux/60-quaderno.rules
        DESTINATION "${QUADERNO_UDEV_RULES_DIR}"
    )
    install(FILES
        contrib/linux/quaderno.nmconnection
        contrib/linux/99-quaderno.network
        DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/libquaderno/examples"
    )
endif()
