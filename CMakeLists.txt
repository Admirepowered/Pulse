cmake_minimum_required(VERSION 3.20)

project(PulseCClash C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

include(CheckIncludeFile)
include(CTest)

find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
find_package(ZLIB QUIET)

pkg_check_modules(PULSE_OPENSSL REQUIRED IMPORTED_TARGET openssl)
pkg_check_modules(PULSE_NGHTTP3 QUIET IMPORTED_TARGET libnghttp3)
pkg_check_modules(PULSE_ZLIB QUIET IMPORTED_TARGET zlib)

set(CMAKE_REQUIRED_INCLUDES ${PULSE_OPENSSL_INCLUDE_DIRS})
set(CMAKE_REQUIRED_DEFINITIONS ${PULSE_OPENSSL_CFLAGS_OTHER})
check_include_file("openssl/quic.h" PULSE_OPENSSL_HAS_QUIC)
unset(CMAKE_REQUIRED_INCLUDES)
unset(CMAKE_REQUIRED_DEFINITIONS)

option(PULSE_BUILD_CUI "Build the CUI cross-platform desktop application" ON)
option(PULSE_BUILD_TESTS "Build Pulse C Clash test suite" ON)
set(PULSE_CUI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/cui" CACHE PATH "Path to CUI library")

# --- Core Pure-C Clash Engine Library ---
add_library(pulse_clash_core STATIC
    src/core/pulse.c
    src/core/android_tls_align.c
    src/core/mmdb.c
    src/core/socket_io.c
    src/inbounds/server.c
    src/manager/config.c
    src/manager/subscription.c
    src/outbounds/stream.c
    src/outbounds/protocol_helpers.c
    src/outbounds/anytls.c
    src/outbounds/shadowsocks.c
    src/outbounds/shadowsocksr.c
    src/outbounds/socks_http.c
    src/outbounds/trojan.c
    src/outbounds/tuic.c
    src/outbounds/vmess.c
    src/outbounds/vless.c
    src/outbounds/hysteria2.c
    src/clash/hosts.c
    src/clash/rules.c
    src/clash/yaml_parser.c
    src/clash/dns.c
    src/clash/tun_stack.c
    src/clash/tun_device_win.c
    src/clash/tun_device_posix.c
    src/clash/engine.c
    src/clash/controller.c
    src/clash/profiles.c
    src/clash/sysproxy.c
)

target_include_directories(pulse_clash_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/core
)
target_link_libraries(pulse_clash_core PUBLIC PkgConfig::PULSE_OPENSSL)

if(PULSE_OPENSSL_HAS_QUIC AND PULSE_NGHTTP3_FOUND)
    target_compile_definitions(pulse_clash_core PUBLIC PULSE_HAVE_HYSTERIA2=1 NGHTTP3_STATICLIB)
    target_link_libraries(pulse_clash_core PUBLIC PkgConfig::PULSE_NGHTTP3)
else()
    message(STATUS "OpenSSL QUIC or libnghttp3 not found; building without Hysteria2/TUIC QUIC")
endif()

if(PULSE_ZLIB_FOUND)
    target_compile_definitions(pulse_clash_core PUBLIC PULSE_HAVE_ZLIB=1)
    target_link_libraries(pulse_clash_core PUBLIC PkgConfig::PULSE_ZLIB)
elseif(ZLIB_FOUND)
    target_compile_definitions(pulse_clash_core PUBLIC PULSE_HAVE_ZLIB=1)
    target_link_libraries(pulse_clash_core PUBLIC ZLIB::ZLIB)
endif()

if(MSVC)
    target_compile_options(pulse_clash_core PRIVATE /W4)
else()
    target_compile_options(pulse_clash_core PRIVATE -Wall -Wextra -O2)
endif()

if(WIN32)
    target_link_libraries(pulse_clash_core PUBLIC ws2_32 wininet advapi32 iphlpapi shell32 psapi)
else()
    target_link_libraries(pulse_clash_core PUBLIC Threads::Threads)
endif()

# --- 1. Pure-C Clash CLI (pulse_clash) ---
add_executable(pulse_clash src/app/clash_cli.c)
target_link_libraries(pulse_clash PRIVATE pulse_clash_core)
set_target_properties(pulse_clash PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}/bin")

# --- 2. Legacy vless_proxy CLI (preserved from c branch) ---
add_executable(vless_proxy src/app/main.c)
target_link_libraries(vless_proxy PRIVATE pulse_clash_core)
set_target_properties(vless_proxy PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}/bin")

# --- 3. Cross-Platform CUI Desktop App (pulse_cui) ---
if(PULSE_BUILD_CUI AND EXISTS "${PULSE_CUI_DIR}/CMakeLists.txt")
    set(CUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(CUI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    add_subdirectory("${PULSE_CUI_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/cui")

    set(PULSE_CUI_SOURCES src/ui/pulse_cui.c)
    if(WIN32 AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/assets/pulse_cui.rc")
        list(APPEND PULSE_CUI_SOURCES assets/pulse_cui.rc)
    endif()
    add_executable(pulse_cui ${PULSE_CUI_SOURCES})
    target_link_libraries(pulse_cui PRIVATE pulse_clash_core cui::cui)
    set_target_properties(pulse_cui PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}/bin")
    if(COMMAND cui_app_target)
        cui_app_target(pulse_cui)
    endif()
endif()

# --- 4. CTest Automated Test Suite ---
if(PULSE_BUILD_TESTS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_clash.c")
    add_executable(pulse_tests tests/test_clash.c)
    target_link_libraries(pulse_tests PRIVATE pulse_clash_core)
    set_target_properties(pulse_tests PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}/bin")
    add_test(NAME pulse_clash_unit_tests COMMAND pulse_tests)
endif()

# Copy MinGW runtime DLLs & TUN driver archives alongside built executables on Windows
if(WIN32)
    get_filename_component(PULSE_TOOLCHAIN_BIN_DIR "${CMAKE_C_COMPILER}" DIRECTORY)
    set(PULSE_RUNTIME_DLLS
        libcrypto-3-x64.dll
        libssl-3-x64.dll
        libnghttp3-9.dll
        libgcc_s_seh-1.dll
        libwinpthread-1.dll
        libstdc++-6.dll
        zlib1.dll
    )
    foreach(pulse_dll IN LISTS PULSE_RUNTIME_DLLS)
        if(EXISTS "${PULSE_TOOLCHAIN_BIN_DIR}/${pulse_dll}")
            add_custom_command(TARGET pulse_clash POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${PULSE_TOOLCHAIN_BIN_DIR}/${pulse_dll}"
                    "$<TARGET_FILE_DIR:pulse_clash>/${pulse_dll}"
                VERBATIM
            )
        endif()
    endforeach()

    if(EXISTS "${CMAKE_SOURCE_DIR}/assets/tun")
        add_custom_command(TARGET pulse_clash POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:pulse_clash>/assets/tun"
            COMMAND ${CMAKE_COMMAND} -E copy_directory
                "${CMAKE_SOURCE_DIR}/assets/tun"
                "$<TARGET_FILE_DIR:pulse_clash>/assets/tun"
            VERBATIM
        )
    endif()
endif()
