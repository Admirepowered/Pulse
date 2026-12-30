#!/usr/bin/env bash
set -euo pipefail

ARCH="${ARCH:-arm64}"
OPENSSL_VER="3.4.1"
NGHTTP3_VER="1.8.0"

case "$ARCH" in
  arm64)
    CC_NAME="oa64-clang"
    CXX_NAME="oa64-clang++"
    CMAKE_ARCH="arm64"
    OPENSSL_TARGET="darwin64-arm64-cc"
    MIN_MACOS="11.0"
    ;;
  amd64|x86_64)
    CC_NAME="o64-clang"
    CXX_NAME="o64-clang++"
    CMAKE_ARCH="x86_64"
    OPENSSL_TARGET="darwin64-x86_64-cc"
    MIN_MACOS="10.15"
    ;;
  *)
    echo "Unsupported macOS ARCH: $ARCH" >&2
    exit 1
    ;;
esac

export PATH="/usr/local/osxcross/bin:${PATH}"

# Ensure build host tools (cmake, ninja, pkg-config, perl) exist in container
NEED_APT=()
command -v cmake >/dev/null 2>&1 || NEED_APT+=(cmake)
command -v ninja >/dev/null 2>&1 || NEED_APT+=(ninja-build)
command -v pkg-config >/dev/null 2>&1 || NEED_APT+=(pkg-config)
command -v perl >/dev/null 2>&1 || NEED_APT+=(perl)
command -v curl >/dev/null 2>&1 || NEED_APT+=(curl)
if [ "${#NEED_APT[@]}" -gt 0 ]; then
  echo "Installing host build tools: ${NEED_APT[*]}"
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${NEED_APT[@]}"
fi

CC_PATH="$(command -v "$CC_NAME")"
CXX_PATH="$(command -v "$CXX_NAME")"
SDK_ROOT="$(find /usr/local/osxcross/SDK -maxdepth 1 -type d -name 'MacOSX*.sdk' | sort -V | tail -n 1)"
if [ -z "$SDK_ROOT" ]; then
  echo "osxcross macOS SDK not found under /usr/local/osxcross/SDK" >&2
  exit 1
fi

AR_BIN="$(find /usr/local/osxcross/bin -maxdepth 1 -name "${CMAKE_ARCH}-apple-darwin*-ar" 2>/dev/null | head -n 1 || true)"
[ -n "$AR_BIN" ] || AR_BIN="$(find /usr/local/osxcross/bin -maxdepth 1 -name '*-ar' 2>/dev/null | head -n 1 || true)"
RANLIB_BIN="$(find /usr/local/osxcross/bin -maxdepth 1 -name "${CMAKE_ARCH}-apple-darwin*-ranlib" 2>/dev/null | head -n 1 || true)"
[ -n "$RANLIB_BIN" ] || RANLIB_BIN="$(find /usr/local/osxcross/bin -maxdepth 1 -name '*-ranlib' 2>/dev/null | head -n 1 || true)"
INSTALL_NAME_TOOL_BIN="$(find /usr/local/osxcross/bin -maxdepth 1 -name "${CMAKE_ARCH}-apple-darwin*-install_name_tool" 2>/dev/null | head -n 1 || true)"
[ -n "$INSTALL_NAME_TOOL_BIN" ] || INSTALL_NAME_TOOL_BIN="$(find /usr/local/osxcross/bin -maxdepth 1 -name '*-install_name_tool' 2>/dev/null | head -n 1 || true)"
STRIP_BIN="$(find /usr/local/osxcross/bin -maxdepth 1 -name "${CMAKE_ARCH}-apple-darwin*-strip" 2>/dev/null | head -n 1 || true)"
[ -n "$STRIP_BIN" ] || STRIP_BIN="$(find /usr/local/osxcross/bin -maxdepth 1 -name '*-strip' 2>/dev/null | head -n 1 || true)"
NM_BIN="$(find /usr/local/osxcross/bin -maxdepth 1 -name "${CMAKE_ARCH}-apple-darwin*-nm" 2>/dev/null | head -n 1 || true)"
[ -n "$NM_BIN" ] || NM_BIN="$(find /usr/local/osxcross/bin -maxdepth 1 -name '*-nm' 2>/dev/null | head -n 1 || true)"
[ -n "$AR_BIN" ] || AR_BIN="$(command -v llvm-ar || command -v ar)"
[ -n "$RANLIB_BIN" ] || RANLIB_BIN="$(command -v llvm-ranlib || command -v ranlib)"
[ -n "$INSTALL_NAME_TOOL_BIN" ] || INSTALL_NAME_TOOL_BIN="$(find /usr -name '*install_name_tool*' 2>/dev/null | head -n 1 || true)"
[ -n "$INSTALL_NAME_TOOL_BIN" ] || INSTALL_NAME_TOOL_BIN="$(command -v true)"
[ -n "$STRIP_BIN" ] || STRIP_BIN="$(command -v llvm-strip || command -v strip)"
[ -n "$NM_BIN" ] || NM_BIN="$(command -v llvm-nm || command -v nm)"

echo "=== Cross-compiling Pulse C + CUI for darwin/${CMAKE_ARCH} ==="
echo "CC:                $CC_PATH"
echo "SDK:               $SDK_ROOT"
echo "AR:                $AR_BIN"
echo "RANLIB:            $RANLIB_BIN"
echo "INSTALL_NAME_TOOL: $INSTALL_NAME_TOOL_BIN"
"$CC_PATH" --version | head -n 2

DEPS_PREFIX="/workspace/.cross-deps/darwin-${CMAKE_ARCH}"
mkdir -p "$DEPS_PREFIX"

# Generate shared CMake Darwin cross-compilation toolchain file
TOOLCHAIN_FILE="/tmp/darwin-${CMAKE_ARCH}-toolchain.cmake"
cat > "$TOOLCHAIN_FILE" <<EOF
set(CMAKE_SYSTEM_NAME Darwin)
set(CMAKE_SYSTEM_PROCESSOR ${CMAKE_ARCH})
set(CMAKE_OSX_ARCHITECTURES ${CMAKE_ARCH})
set(CMAKE_OSX_DEPLOYMENT_TARGET ${MIN_MACOS})
set(CMAKE_OSX_SYSROOT "${SDK_ROOT}")
set(CMAKE_C_COMPILER "${CC_PATH}")
set(CMAKE_CXX_COMPILER "${CXX_PATH}")
set(CMAKE_OBJC_COMPILER "${CC_PATH}")
set(CMAKE_AR "${AR_BIN}" CACHE FILEPATH "Archiver" FORCE)
set(CMAKE_RANLIB "${RANLIB_BIN}" CACHE FILEPATH "Ranlib" FORCE)
set(CMAKE_INSTALL_NAME_TOOL "${INSTALL_NAME_TOOL_BIN}" CACHE FILEPATH "install_name_tool" FORCE)
set(CMAKE_STRIP "${STRIP_BIN}" CACHE FILEPATH "strip" FORCE)
set(CMAKE_NM "${NM_BIN}" CACHE FILEPATH "nm" FORCE)
set(CMAKE_PREFIX_PATH "${DEPS_PREFIX}")
set(CMAKE_FIND_ROOT_PATH "${DEPS_PREFIX}" "${SDK_ROOT}")
set(CMAKE_IGNORE_PATH "/usr/lib;/usr/lib/x86_64-linux-gnu;/lib;/lib/x86_64-linux-gnu;/usr/include;/usr/local/lib;/usr/local/include")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE BOTH)
EOF

# 1. Cross-compile OpenSSL 3 static libraries (cached across CI runs)
if [ ! -f "${DEPS_PREFIX}/lib/libssl.a" ] || [ ! -f "${DEPS_PREFIX}/lib/libcrypto.a" ] || [ ! -f "${DEPS_PREFIX}/lib/pkgconfig/openssl.pc" ]; then
  echo "=== Building OpenSSL ${OPENSSL_VER} (static) for darwin/${CMAKE_ARCH} ==="
  TMP_OSSL="$(mktemp -d)"
  curl -fL --retry 3 --retry-delay 2 -o "${TMP_OSSL}/openssl.tar.gz" \
    "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz"
  tar -xzf "${TMP_OSSL}/openssl.tar.gz" -C "${TMP_OSSL}"
  pushd "${TMP_OSSL}/openssl-${OPENSSL_VER}" >/dev/null
  CC="$CC_PATH" AR="$AR_BIN" RANLIB="$RANLIB_BIN" CROSS_COMPILE="" \
    ./Configure "${OPENSSL_TARGET}" \
      --prefix="${DEPS_PREFIX}" \
      --libdir=lib \
      --openssldir=/etc/ssl \
      no-shared no-tests no-apps no-docs \
      "-mmacosx-version-min=${MIN_MACOS}"
  make -j"$(nproc)" build_libs
  make install_dev
  popd >/dev/null
  rm -rf "${TMP_OSSL}"
else
  echo "=== Reusing cached OpenSSL in ${DEPS_PREFIX} ==="
fi

# 2. Cross-compile nghttp3 static library (for Hysteria2/TUIC QUIC support)
if [ ! -f "${DEPS_PREFIX}/lib/libnghttp3.a" ] || [ ! -f "${DEPS_PREFIX}/lib/pkgconfig/libnghttp3.pc" ]; then
  echo "=== Building nghttp3 ${NGHTTP3_VER} (static) for darwin/${CMAKE_ARCH} ==="
  TMP_NG="$(mktemp -d)"
  curl -fL --retry 3 --retry-delay 2 -o "${TMP_NG}/nghttp3.tar.gz" \
    "https://github.com/ngtcp2/nghttp3/releases/download/v${NGHTTP3_VER}/nghttp3-${NGHTTP3_VER}.tar.gz"
  tar -xzf "${TMP_NG}/nghttp3.tar.gz" -C "${TMP_NG}"
  cmake -S "${TMP_NG}/nghttp3-${NGHTTP3_VER}" -B "${TMP_NG}/build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TOOLCHAIN_FILE="${TOOLCHAIN_FILE}" \
    -DCMAKE_INSTALL_PREFIX="${DEPS_PREFIX}" \
    -DENABLE_LIB_ONLY=ON \
    -DENABLE_SHARED_LIB=OFF \
    -DBUILD_SHARED_LIBS=OFF \
    -DENABLE_STATIC_LIB=ON
  cmake --build "${TMP_NG}/build"
  cmake --install "${TMP_NG}/build"
  rm -rf "${TMP_NG}"
else
  echo "=== Reusing cached nghttp3 in ${DEPS_PREFIX} ==="
fi

# Ensure static-only linking against OpenSSL and nghttp3 (no stray .dylib references)
rm -f "${DEPS_PREFIX}"/lib/*.dylib

# 3. Optional __isPlatformVersionAtLeast shim when osxcross lacks libclang_rt.osx.a
EXTRA_LDFLAGS="-mmacosx-version-min=${MIN_MACOS}"
CLANG_RT_OSX="$(find /usr -name 'libclang_rt.osx.a' 2>/dev/null | head -n 1 || true)"
if [ -n "$CLANG_RT_OSX" ]; then
  echo "Using compiler-rt: $CLANG_RT_OSX"
  EXTRA_LDFLAGS="${EXTRA_LDFLAGS} ${CLANG_RT_OSX}"
else
  cat > /tmp/platform_avail.m <<'OBJC'
#import <Foundation/Foundation.h>
#include <stdint.h>

__attribute__((weak))
int32_t __isPlatformVersionAtLeast(uint32_t Platform, uint32_t Major, uint32_t Minor, uint32_t Subminor) {
    (void)Platform;
    NSOperatingSystemVersion ver = { (NSInteger)Major, (NSInteger)Minor, (NSInteger)Subminor };
    return [[NSProcessInfo processInfo] isOperatingSystemAtLeastVersion:ver] ? 1 : 0;
}
OBJC
  "$CC_PATH" -c -x objective-c -fobjc-arc "-mmacosx-version-min=${MIN_MACOS}" /tmp/platform_avail.m -o /tmp/platform_avail.o
  rm -f /tmp/libplatform_avail.a
  "$AR_BIN" rcs /tmp/libplatform_avail.a /tmp/platform_avail.o
  EXTRA_LDFLAGS="${EXTRA_LDFLAGS} -L/tmp -lplatform_avail"
fi

# 4. Configure and build Pulse C + CUI
BUILD_DIR="build-macos-${CMAKE_ARCH}"
rm -rf "$BUILD_DIR"

export PKG_CONFIG_LIBDIR="${DEPS_PREFIX}/lib/pkgconfig"
export PKG_CONFIG_PATH=""

cmake -S . -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="${TOOLCHAIN_FILE}" \
  -DPULSE_BUILD_TESTS=OFF \
  -DZLIB_INCLUDE_DIR="${SDK_ROOT}/usr/include" \
  -DZLIB_LIBRARY="${SDK_ROOT}/usr/lib/libz.tbd" \
  -DCMAKE_EXE_LINKER_FLAGS="${EXTRA_LDFLAGS}"

cmake --build "$BUILD_DIR"

# 5. Assemble macOS PulseC.app bundle
APP_DIR="bin/PulseC.app"
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
cp bin/pulse_cui "$APP_DIR/Contents/MacOS/pulse_cui"
chmod +x "$APP_DIR/Contents/MacOS/pulse_cui" bin/pulse_cui bin/pulse_clash bin/vless_proxy

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleName</key>
    <string>Pulse C</string>
    <key>CFBundleExecutable</key>
    <string>pulse_cui</string>
    <key>CFBundleIdentifier</key>
    <string>com.pulse.cui</string>
    <key>CFBundleVersion</key>
    <string>2.0.0</string>
    <key>CFBundleShortVersionString</key>
    <string>2.0.0</string>
    <key>LSMinimumSystemVersion</key>
    <string>${MIN_MACOS}.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

echo "=== macOS cross-build outputs ==="
file bin/pulse_cui bin/pulse_clash bin/vless_proxy || true
ls -lh bin/pulse_cui bin/pulse_clash bin/vless_proxy
rm -rf "$BUILD_DIR"
