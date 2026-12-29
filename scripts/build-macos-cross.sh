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
export CGO_LDFLAGS="-mmacosx-version-min=${MIN_MACOS}"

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
