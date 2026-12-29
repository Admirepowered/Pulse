#!/usr/bin/env bash
set -euo pipefail

ARCH="${ARCH:-arm64}"
VERSION="${VERSION:-dev}"
COUNT="${COUNT:-0}"
SERVICE_NUMBER="${SERVICE_NUMBER:-1}"

case "$ARCH" in
  arm64)
    export CC="${CC:-oa64-clang}"
    export CXX="${CXX:-oa64-clang++}"
    MIN_MACOS="11.0"
    ;;
  amd64)
    export CC="${CC:-o64-clang}"
    export CXX="${CXX:-o64-clang++}"
    MIN_MACOS="10.15"
    ;;
  *)
    echo "Unsupported macOS ARCH: $ARCH" >&2
    exit 1
    ;;
esac

export CGO_ENABLED=1
export GOOS=darwin
export GOARCH="$ARCH"
export MACOSX_DEPLOYMENT_TARGET="$MIN_MACOS"
export CGO_CFLAGS="-mmacosx-version-min=${MIN_MACOS}"

# Locate compiler-rt for @available (__isPlatformVersionAtLeast), or build a
# Foundation-backed Objective-C implementation when osxcross lacks libclang_rt.osx.a.
EXTRA_LDFLAGS="-framework UniformTypeIdentifiers"
CLANG_RT_OSX="$(find /usr -name 'libclang_rt.osx.a' 2>/dev/null | head -n 1 || true)"
if [ -n "$CLANG_RT_OSX" ]; then
  echo "Using compiler-rt: $CLANG_RT_OSX"
  EXTRA_LDFLAGS="${EXTRA_LDFLAGS} ${CLANG_RT_OSX}"
else
  echo "libclang_rt.osx.a not found; building Foundation __isPlatformVersionAtLeast shim"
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
  "$CC" -c -x objective-c -fobjc-arc "-mmacosx-version-min=${MIN_MACOS}" /tmp/platform_avail.m -o /tmp/platform_avail.o
  AR_BIN="$(find /usr/local/osxcross/bin -name '*-ar' 2>/dev/null | head -n 1 || true)"
  if [ -z "$AR_BIN" ]; then
    AR_BIN="$(command -v llvm-ar || command -v ar)"
  fi
  rm -f /tmp/libplatform_avail.a
  "$AR_BIN" rcs /tmp/libplatform_avail.a /tmp/platform_avail.o
  EXTRA_LDFLAGS="${EXTRA_LDFLAGS} -L/tmp -lplatform_avail"
fi

export CGO_LDFLAGS="-mmacosx-version-min=${MIN_MACOS} ${EXTRA_LDFLAGS}"
export CGO_LDFLAGS_ALLOW='.*'

echo "=== Cross-compiling Pulse for darwin/${ARCH} ==="
go version
"$CC" --version | head -n 2

APP_DIR="build/bin/Pulse.app"
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

LD_FLAGS="-s -w -X Pulse/internal/pulse.AppVersion=${VERSION} -X Pulse/internal/pulse.BuildNumber=${COUNT} -X Pulse/internal/pulse.ServiceBuildNumber=${SERVICE_NUMBER}"

go build \
  -buildvcs=false \
  -trimpath \
  -tags "desktop,production" \
  -ldflags "$LD_FLAGS" \
  -o "$APP_DIR/Contents/MacOS/Pulse" \
  .

chmod +x "$APP_DIR/Contents/MacOS/Pulse"

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleName</key>
    <string>Pulse</string>
    <key>CFBundleExecutable</key>
    <string>Pulse</string>
    <key>CFBundleIdentifier</key>
    <string>com.wails.Pulse</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>CFBundleGetInfoString</key>
    <string>Pulse proxy client</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleIconFile</key>
    <string>iconfile</string>
    <key>LSMinimumSystemVersion</key>
    <string>${MIN_MACOS}.0</string>
    <key>NSHighResolutionCapable</key>
    <string>true</string>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleURLName</key>
            <string>com.wails.clash</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>clash</string>
            </array>
            <key>CFBundleTypeRole</key>
            <string>Viewer</string>
        </dict>
    </array>
</dict>
</plist>
EOF

file "$APP_DIR/Contents/MacOS/Pulse" || true
ls -lh "$APP_DIR/Contents/MacOS/Pulse"
