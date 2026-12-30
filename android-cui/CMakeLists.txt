cmake_minimum_required(VERSION 3.20)
project(pulse-cui-android LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

set(PULSE_ROOT "${CMAKE_CURRENT_LIST_DIR}/..")
set(PULSE_ANDROID_DEPS_DIR "${CMAKE_CURRENT_LIST_DIR}/.deps/${ANDROID_ABI}" CACHE PATH "Prebuilt Android OpenSSL/nghttp3 directory")

# Configure CUI for Android NativeActivity backend
set(CUI_PLATFORM android CACHE STRING "" FORCE)
set(CUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CUI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CUI_WITH_APP ON CACHE BOOL "" FORCE)

set(CUI_ANDROID_GLUE "" CACHE PATH "directory with android_native_app_glue.c")
if(NOT CUI_ANDROID_GLUE)
    if(ANDROID_NDK)
        set(CUI_ANDROID_GLUE "${ANDROID_NDK}/sources/android/native_app_glue")
    elseif(DEFINED ENV{ANDROID_NDK_HOME})
        set(CUI_ANDROID_GLUE "$ENV{ANDROID_NDK_HOME}/sources/android/native_app_glue")
    endif()
endif()
if(NOT EXISTS "${CUI_ANDROID_GLUE}/android_native_app_glue.c")
    message(FATAL_ERROR "android_native_app_glue.c not found at '${CUI_ANDROID_GLUE}'")
endif()

add_subdirectory("${PULSE_ROOT}/third_party/cui" "${CMAKE_CURRENT_BINARY_DIR}/cui")

add_library(cui_glue STATIC "${CUI_ANDROID_GLUE}/android_native_app_glue.c")
target_include_directories(cui_glue PUBLIC "${CUI_ANDROID_GLUE}")
target_compile_definitions(cui_glue PRIVATE NDEBUG=)
target_link_libraries(cui_glue PUBLIC android log)
target_include_directories(cui PUBLIC "${CUI_ANDROID_GLUE}")

# Pure-C Clash Engine + TUN + Android JNI VpnService Bridge
add_library(pulse_clash_core STATIC
    "${PULSE_ROOT}/src/core/pulse.c"
    "${PULSE_ROOT}/src/core/android_tls_align.c"
    "${PULSE_ROOT}/src/core/mmdb.c"
    "${PULSE_ROOT}/src/core/socket_io.c"
    "${PULSE_ROOT}/src/inbounds/server.c"
    "${PULSE_ROOT}/src/manager/config.c"
    "${PULSE_ROOT}/src/manager/subscription.c"
    "${PULSE_ROOT}/src/outbounds/stream.c"
    "${PULSE_ROOT}/src/outbounds/protocol_helpers.c"
    "${PULSE_ROOT}/src/outbounds/anytls.c"
    "${PULSE_ROOT}/src/outbounds/shadowsocks.c"
    "${PULSE_ROOT}/src/outbounds/shadowsocksr.c"
    "${PULSE_ROOT}/src/outbounds/socks_http.c"
    "${PULSE_ROOT}/src/outbounds/trojan.c"
    "${PULSE_ROOT}/src/outbounds/tuic.c"
    "${PULSE_ROOT}/src/outbounds/vmess.c"
    "${PULSE_ROOT}/src/outbounds/vless.c"
    "${PULSE_ROOT}/src/outbounds/hysteria2.c"
    "${PULSE_ROOT}/src/clash/hosts.c"
    "${PULSE_ROOT}/src/clash/rules.c"
    "${PULSE_ROOT}/src/clash/yaml_parser.c"
    "${PULSE_ROOT}/src/clash/dns.c"
    "${PULSE_ROOT}/src/clash/tun_stack.c"
    "${PULSE_ROOT}/src/clash/tun_device_posix.c"
    "${PULSE_ROOT}/src/clash/android_bridge.c"
    "${PULSE_ROOT}/src/clash/engine.c"
    "${PULSE_ROOT}/src/clash/controller.c"
    "${PULSE_ROOT}/src/clash/profiles.c"
    "${PULSE_ROOT}/src/clash/sysproxy.c"
)

target_include_directories(pulse_clash_core PUBLIC
    "${PULSE_ROOT}/src"
    "${PULSE_ROOT}/src/core"
    "${PULSE_ANDROID_DEPS_DIR}/include"
)

# Static OpenSSL 3 (required) + optional nghttp3 (Hysteria2/TUIC QUIC)
set(PULSE_SSL_LIB "${PULSE_ANDROID_DEPS_DIR}/lib/libssl.a")
set(PULSE_CRYPTO_LIB "${PULSE_ANDROID_DEPS_DIR}/lib/libcrypto.a")
set(PULSE_NGHTTP3_LIB "${PULSE_ANDROID_DEPS_DIR}/lib/libnghttp3.a")

if(NOT EXISTS "${PULSE_SSL_LIB}" OR NOT EXISTS "${PULSE_CRYPTO_LIB}")
    message(FATAL_ERROR "Android OpenSSL static libs not found in ${PULSE_ANDROID_DEPS_DIR}/lib. Run scripts/build-android-deps.sh first.")
endif()

target_link_libraries(pulse_clash_core PUBLIC "${PULSE_SSL_LIB}" "${PULSE_CRYPTO_LIB}" z android log)
target_compile_definitions(pulse_clash_core PUBLIC PULSE_HAVE_ZLIB=1)

if(EXISTS "${PULSE_ANDROID_DEPS_DIR}/include/openssl/quic.h" AND EXISTS "${PULSE_NGHTTP3_LIB}")
    target_compile_definitions(pulse_clash_core PUBLIC PULSE_HAVE_HYSTERIA2=1 NGHTTP3_STATICLIB)
    target_link_libraries(pulse_clash_core PUBLIC "${PULSE_NGHTTP3_LIB}")
    message(STATUS "Android: OpenSSL QUIC + nghttp3 enabled (Hysteria2/TUIC active)")
else()
    message(STATUS "Android: Building without Hysteria2/TUIC QUIC")
endif()

target_compile_options(pulse_clash_core PRIVATE -Wall -Wextra -Wno-unused-parameter -O2)

# NativeActivity shared library (libpulse_cui.so)
add_library(pulse_cui SHARED "${PULSE_ROOT}/src/ui/pulse_cui.c")
target_link_options(pulse_cui PRIVATE
    "-Wl,-z,max-page-size=16384"
    "-Wl,-z,common-page-size=16384"
    "-Wl,--gc-sections"
)
target_link_libraries(pulse_cui PRIVATE
    pulse_clash_core
    cui::cui
    -Wl,--whole-archive cui_glue -Wl,--no-whole-archive
    EGL
    GLESv3
    android
    log
    m
)
