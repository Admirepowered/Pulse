#!/usr/bin/env bash
set -euo pipefail

# Cross-compile static OpenSSL 3 + nghttp3 for Android (arm64-v8a)
# Works on both Linux CI (ubuntu-latest) and Windows MSYS2 bash.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ABI="${ABI:-arm64-v8a}"
API="${API:-24}"
OPENSSL_VER="3.4.1"
NGHTTP3_VER="1.8.0"

if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  if [ -n "${ANDROID_NDK_ROOT:-}" ]; then
    ANDROID_NDK_HOME="$ANDROID_NDK_ROOT"
  elif [ -n "${ANDROID_HOME:-}" ] && [ -d "${ANDROID_HOME}/ndk" ]; then
    ANDROID_NDK_HOME="$(find "${ANDROID_HOME}/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
  fi
fi

if [ -z "${ANDROID_NDK_HOME:-}" ] || [ ! -d "${ANDROID_NDK_HOME}" ]; then
  echo "Error: ANDROID_NDK_HOME is not set or does not exist" >&2
  exit 1
fi

case "$(uname -s)" in
  Linux*)  HOST_TAG="linux-x86_64" ;;
  Darwin*) HOST_TAG="darwin-x86_64" ;;
  *)       HOST_TAG="windows-x86_64" ;;
esac

TOOLCHAIN="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/${HOST_TAG}"
if [ ! -d "$TOOLCHAIN" ]; then
  echo "Error: NDK LLVM toolchain not found at $TOOLCHAIN" >&2
  exit 1
fi

case "$ABI" in
  arm64-v8a)
    TRIPLE="aarch64-linux-android"
    OSSL_TARGET="android-arm64"
    ;;
  armeabi-v7a)
    TRIPLE="armv7a-linux-androideabi"
    OSSL_TARGET="android-arm"
    ;;
  x86_64)
    TRIPLE="x86_64-linux-android"
    OSSL_TARGET="android-x86_64"
    ;;
  *)
    echo "Unsupported Android ABI: $ABI" >&2
    exit 1
    ;;
esac

DEPS_PREFIX="${ROOT_DIR}/android-cui/.deps/${ABI}"
mkdir -p "${DEPS_PREFIX}/lib" "${DEPS_PREFIX}/include"

CURL_EXTRA=()
if [ -n "${PULSE_PROXY:-}" ]; then
  CURL_EXTRA=(-x "$PULSE_PROXY")
fi

export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
export ANDROID_NDK_HOME="$ANDROID_NDK_HOME"
export PATH="${TOOLCHAIN}/bin:${PATH}"

CC_BIN="${TOOLCHAIN}/bin/${TRIPLE}${API}-clang"
if [ "$HOST_TAG" = "windows-x86_64" ]; then
  # Use clang directly with --target on Windows MSYS2 to avoid .cmd wrapper quoting issues
  CC_WRAPPER="/tmp/ndk-cc-${ABI}.sh"
  cat > "$CC_WRAPPER" <<EOF
#!/usr/bin/env bash
exec "${TOOLCHAIN}/bin/clang.exe" --target=${TRIPLE}${API} "\$@"
EOF
  chmod +x "$CC_WRAPPER"
  CC_BIN="$CC_WRAPPER"
  AR_BIN="${TOOLCHAIN}/bin/llvm-ar.exe"
  RANLIB_BIN="${TOOLCHAIN}/bin/llvm-ranlib.exe"
else
  AR_BIN="${TOOLCHAIN}/bin/llvm-ar"
  RANLIB_BIN="${TOOLCHAIN}/bin/llvm-ranlib"
fi

JOBS="$(nproc 2>/dev/null || echo 4)"

# 1. Static OpenSSL 3.4.1 (with QUIC)
if [ ! -f "${DEPS_PREFIX}/lib/libssl.a" ] || [ ! -f "${DEPS_PREFIX}/lib/libcrypto.a" ] || [ ! -f "${DEPS_PREFIX}/include/openssl/quic.h" ]; then
  echo "=== Building OpenSSL ${OPENSSL_VER} (static) for Android ${ABI} (API ${API}) ==="
  TMP_OSSL="$(mktemp -d)"
  curl -fL --retry 3 --retry-delay 2 "${CURL_EXTRA[@]}" -o "${TMP_OSSL}/openssl.tar.gz" \
    "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz"
  tar -xzf "${TMP_OSSL}/openssl.tar.gz" -C "${TMP_OSSL}"
  pushd "${TMP_OSSL}/openssl-${OPENSSL_VER}" >/dev/null
  perl ./Configure "${OSSL_TARGET}" "-D__ANDROID_API__=${API}" \
    --prefix="${DEPS_PREFIX}" \
    --libdir=lib \
    --openssldir=/etc/ssl \
    no-shared no-tests no-apps no-docs no-ui-console \
    CC="$CC_BIN" AR="$AR_BIN" RANLIB="$RANLIB_BIN"
  make -j"${JOBS}" build_libs
  make install_dev
  cp -f libssl.a libcrypto.a "${DEPS_PREFIX}/lib/" 2>/dev/null || true
  popd >/dev/null
  rm -rf "${TMP_OSSL}"
else
  echo "=== Reusing cached Android OpenSSL (${ABI}) ==="
fi

# 2. Static nghttp3 1.8.0 (pure C, ~3 seconds)
if [ ! -f "${DEPS_PREFIX}/lib/libnghttp3.a" ] || [ ! -f "${DEPS_PREFIX}/include/nghttp3/nghttp3.h" ]; then
  echo "=== Building nghttp3 ${NGHTTP3_VER} (static) for Android ${ABI} ==="
  TMP_NG="$(mktemp -d)"
  curl -fL --retry 3 --retry-delay 2 "${CURL_EXTRA[@]}" -o "${TMP_NG}/nghttp3.tar.gz" \
    "https://github.com/ngtcp2/nghttp3/releases/download/v${NGHTTP3_VER}/nghttp3-${NGHTTP3_VER}.tar.gz"
  tar -xzf "${TMP_NG}/nghttp3.tar.gz" -C "${TMP_NG}"
  pushd "${TMP_NG}/nghttp3-${NGHTTP3_VER}" >/dev/null
  mkdir -p build-ng3 && cd build-ng3
  cat > config.h <<'CFG'
#define HAVE_ARPA_INET_H 1
#define HAVE_STDDEF_H 1
#define HAVE_STDINT_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1
#define HAVE_UNISTD_H 1
#define PACKAGE_NAME "nghttp3"
#define PACKAGE_VERSION "1.8.0"
#define HAVE_DECL_HTONL 1
#define HAVE_DECL_NTOHL 1
CFG
  sed 's/@PACKAGE_VERSION@/1.8.0/; s/@PACKAGE_VERSION_NUM@/0x010800/' \
    ../lib/includes/nghttp3/version.h.in > ../lib/includes/nghttp3/version.h
  for src in ../lib/*.c ../lib/sfparse/sfparse.c; do
    "$CC_BIN" -std=c11 -O2 -fPIC -DHAVE_CONFIG_H=1 -DANDROID \
      -DNGHTTP3_STATICLIB -I../lib/includes -I../lib -I../lib/sfparse -I. -c "$src"
  done
  "$AR_BIN" rcs libnghttp3.a ./*.o
  "$RANLIB_BIN" libnghttp3.a
  cp -f libnghttp3.a "${DEPS_PREFIX}/lib/"
  mkdir -p "${DEPS_PREFIX}/include/nghttp3"
  cp -f ../lib/includes/nghttp3/*.h "${DEPS_PREFIX}/include/nghttp3/"
  popd >/dev/null
  rm -rf "${TMP_NG}"
else
  echo "=== Reusing cached Android nghttp3 (${ABI}) ==="
fi

ls -lh "${DEPS_PREFIX}/lib/libssl.a" "${DEPS_PREFIX}/lib/libcrypto.a" "${DEPS_PREFIX}/lib/libnghttp3.a"
