#!/usr/bin/env bash
set -euo pipefail

# Build a self-contained, signed Android APK for Pulse C + CUI using only Android SDK + NDK + JDK.
# Works on both Linux (GitHub Actions ubuntu-latest) and Windows (MSYS2 bash).

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ABI="${ABI:-arm64-v8a}"
API="${API:-24}"
TARGET_SDK="${TARGET_SDK:-35}"

IS_WINDOWS=0
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) IS_WINDOWS=1 ;;
esac

# Convert MSYS paths (/d/...) to Windows native paths (D:/...) when invoking Windows .exe/.bat tools
to_host_path() {
  if [ "$IS_WINDOWS" -eq 1 ]; then
    cygpath -m "$1"
  else
    printf '%s\n' "$1"
  fi
}

# Locate Android SDK
if [ -z "${ANDROID_HOME:-}" ]; then
  if [ -n "${ANDROID_SDK_ROOT:-}" ]; then
    ANDROID_HOME="$ANDROID_SDK_ROOT"
  elif [ -d "/d/Android/SDK" ]; then
    ANDROID_HOME="/d/Android/SDK"
  elif [ -d "${HOME}/Android/Sdk" ]; then
    ANDROID_HOME="${HOME}/Android/Sdk"
  fi
fi
if [ -z "${ANDROID_HOME:-}" ] || [ ! -d "$ANDROID_HOME" ]; then
  echo "Error: ANDROID_HOME not found" >&2
  exit 1
fi

# Locate Android NDK
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  if [ -n "${ANDROID_NDK_ROOT:-}" ] && [ -d "${ANDROID_NDK_ROOT}" ]; then
    ANDROID_NDK_HOME="$ANDROID_NDK_ROOT"
  elif [ -d "${ANDROID_HOME}/ndk" ]; then
    ANDROID_NDK_HOME="$(find "${ANDROID_HOME}/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
  fi
fi
if [ -z "${ANDROID_NDK_HOME:-}" ] || [ ! -d "$ANDROID_NDK_HOME" ]; then
  echo "Error: ANDROID_NDK_HOME not found" >&2
  exit 1
fi

# Locate SDK build-tools (pick newest version that has aapt2 + d8 + apksigner) & platform android.jar
AAPT2_NAME="aapt2"
ZIPALIGN_NAME="zipalign"
if [ "$IS_WINDOWS" -eq 1 ]; then
  AAPT2_NAME="aapt2.exe"
  ZIPALIGN_NAME="zipalign.exe"
fi

BUILD_TOOLS_DIR=""
while IFS= read -r dir; do
  if [ -f "${dir}/${AAPT2_NAME}" ] && [ -f "${dir}/${ZIPALIGN_NAME}" ] && \
     [ -f "${dir}/lib/d8.jar" ] && [ -f "${dir}/lib/apksigner.jar" ]; then
    BUILD_TOOLS_DIR="$dir"
  fi
done < <(find "${ANDROID_HOME}/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V)

if [ -z "$BUILD_TOOLS_DIR" ]; then
  echo "Error: No complete Android build-tools (with ${AAPT2_NAME}, d8.jar, apksigner.jar) found in ${ANDROID_HOME}/build-tools" >&2
  exit 1
fi

PLATFORM_DIR="${ANDROID_HOME}/platforms/android-${TARGET_SDK}"
if [ ! -f "${PLATFORM_DIR}/android.jar" ]; then
  PLATFORM_DIR="$(find "${ANDROID_HOME}/platforms" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
fi
PLATFORM_JAR="${PLATFORM_DIR}/android.jar"

# Locate CMake & Ninja (prefer Android SDK bundled versions if present)
CMAKE_BIN=""
NINJA_BIN=""
if [ -d "${ANDROID_HOME}/cmake" ]; then
  while IFS= read -r cdir; do
    if [ -x "${cdir}/bin/cmake" ] || [ -x "${cdir}/bin/cmake.exe" ]; then
      CMAKE_BIN="${cdir}/bin/cmake"
      if [ -x "${cdir}/bin/ninja" ] || [ -x "${cdir}/bin/ninja.exe" ]; then
        NINJA_BIN="${cdir}/bin/ninja"
      fi
    fi
  done < <(find "${ANDROID_HOME}/cmake" -mindepth 1 -maxdepth 1 -type d | sort -V)
fi
[ -n "$CMAKE_BIN" ] || CMAKE_BIN="$(command -v cmake)"
[ -n "$NINJA_BIN" ] || NINJA_BIN="$(command -v ninja)"

# Locate JDK tools
if [ -n "${JAVA_HOME:-}" ]; then
  JAVAC_BIN="${JAVA_HOME}/bin/javac"
  JAVA_BIN="${JAVA_HOME}/bin/java"
  KEYTOOL_BIN="${JAVA_HOME}/bin/keytool"
else
  JAVAC_BIN="$(command -v javac)"
  JAVA_BIN="$(command -v java)"
  KEYTOOL_BIN="$(command -v keytool)"
fi

AAPT2_BIN="${BUILD_TOOLS_DIR}/${AAPT2_NAME}"
ZIPALIGN_BIN="${BUILD_TOOLS_DIR}/${ZIPALIGN_NAME}"
D8_JAR="${BUILD_TOOLS_DIR}/lib/d8.jar"
APKSIGNER_JAR="${BUILD_TOOLS_DIR}/lib/apksigner.jar"

echo "=== Pulse C Android APK Build (${ABI}, API ${API}) ==="
echo "SDK:         $ANDROID_HOME"
echo "NDK:         $ANDROID_NDK_HOME"
echo "Build-Tools: $BUILD_TOOLS_DIR"
echo "Platform:    $PLATFORM_JAR"
echo "CMake:       $CMAKE_BIN"

# 1. Ensure static OpenSSL + nghttp3 are built for this ABI
if [ ! -f "${ROOT_DIR}/android-cui/.deps/${ABI}/lib/libssl.a" ] || \
   [ ! -f "${ROOT_DIR}/android-cui/.deps/${ABI}/lib/libcrypto.a" ]; then
  ANDROID_NDK_HOME="$ANDROID_NDK_HOME" ABI="$ABI" API="$API" bash "${ROOT_DIR}/scripts/build-android-deps.sh"
fi

# 2. Cross-compile libpulse_cui.so via CMake + NDK
NATIVE_BUILD="${ROOT_DIR}/android-cui/build-native-${ABI}"
"$CMAKE_BIN" \
  -S "$(to_host_path "${ROOT_DIR}/android-cui")" \
  -B "$(to_host_path "$NATIVE_BUILD")" \
  -G Ninja \
  -DCMAKE_MAKE_PROGRAM="$(to_host_path "$NINJA_BIN")" \
  -DCMAKE_TOOLCHAIN_FILE="$(to_host_path "${ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake")" \
  -DANDROID_ABI="${ABI}" \
  -DANDROID_PLATFORM="android-${API}" \
  -DANDROID_STL=none \
  -DCMAKE_BUILD_TYPE=Release

"$CMAKE_BIN" --build "$(to_host_path "$NATIVE_BUILD")"

LIB_SO="${NATIVE_BUILD}/libpulse_cui.so"
if [ ! -f "$LIB_SO" ]; then
  echo "Error: libpulse_cui.so not produced at $LIB_SO" >&2
  exit 1
fi
ls -lh "$LIB_SO"

# 3. Compile Android resources & link base APK with aapt2
STAGE="${ROOT_DIR}/android-cui/build-apk-${ABI}"
rm -rf "$STAGE"
mkdir -p "${STAGE}/gen/com/pulse/cui" "${STAGE}/classes" "${STAGE}/dex" "${STAGE}/packer"

# Strip debug symbols from staged libpulse_cui.so (keep dynamic/JNI exports)
PACKED_SO="${STAGE}/libpulse_cui.so"
cp -f "$LIB_SO" "$PACKED_SO"
case "$(uname -s)" in
  Linux*)  NDK_HOST="linux-x86_64" ;;
  Darwin*) NDK_HOST="darwin-x86_64" ;;
  *)       NDK_HOST="windows-x86_64" ;;
esac
STRIP_BIN="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/${NDK_HOST}/bin/llvm-strip"
[ "$IS_WINDOWS" -eq 1 ] && STRIP_BIN="${STRIP_BIN}.exe"
if [ -x "$STRIP_BIN" ]; then
  "$STRIP_BIN" --strip-unneeded "$(to_host_path "$PACKED_SO")"
  echo "Stripped libpulse_cui.so:"
  ls -lh "$PACKED_SO"
fi

"$AAPT2_BIN" compile --dir "$(to_host_path "${ROOT_DIR}/android-cui/app/src/main/res")" \
  -o "$(to_host_path "${STAGE}/res.zip")"

sed 's/<manifest /<manifest package="com.pulse.cui" /' \
  "${ROOT_DIR}/android-cui/app/src/main/AndroidManifest.xml" > "${STAGE}/AndroidManifest.xml"

"$AAPT2_BIN" link \
  -o "$(to_host_path "${STAGE}/base.apk")" \
  -I "$(to_host_path "$PLATFORM_JAR")" \
  --manifest "$(to_host_path "${STAGE}/AndroidManifest.xml")" \
  --java "$(to_host_path "${STAGE}/gen")" \
  --auto-add-overlay \
  --min-sdk-version "${API}" \
  --target-sdk-version "${TARGET_SDK}" \
  --version-code 1 \
  --version-name "2.0.0" \
  "$(to_host_path "${STAGE}/res.zip")"

# 4. Generate BuildConfig.java and compile Java sources with javac
cat > "${STAGE}/gen/com/pulse/cui/BuildConfig.java" <<'EOF'
package com.pulse.cui;
public final class BuildConfig {
    public static final boolean DEBUG = false;
    public static final String APPLICATION_ID = "com.pulse.cui";
    public static final String LIB_NAME = "pulse_cui";
}
EOF

JAVA_SRCS=()
while IFS= read -r f; do
  JAVA_SRCS+=("$(to_host_path "$f")")
done < <(find "${ROOT_DIR}/android-cui/app/src/main/java" "${STAGE}/gen" -name '*.java')

"$JAVAC_BIN" --release 11 -encoding UTF-8 \
  -cp "$(to_host_path "$PLATFORM_JAR")" \
  -d "$(to_host_path "${STAGE}/classes")" \
  "${JAVA_SRCS[@]}"

# 5. Convert .class files to classes.dex using d8
CLASS_FILES=()
while IFS= read -r f; do
  CLASS_FILES+=("$(to_host_path "$f")")
done < <(find "${STAGE}/classes" -name '*.class')

"$JAVA_BIN" -Xmx1024m -cp "$(to_host_path "$D8_JAR")" com.android.tools.r8.D8 \
  --release \
  --min-api "${API}" \
  --lib "$(to_host_path "$PLATFORM_JAR")" \
  --output "$(to_host_path "${STAGE}/dex")" \
  "${CLASS_FILES[@]}"

# 6. Merge base.apk + classes.dex + lib/<ABI>/libpulse_cui.so (+ optional Country.mmdb)
#    preserving resources.arsc as STORED (required by Android 11+ / targetSdk 30+)
cat > "${STAGE}/packer/ApkPacker.java" <<'EOF'
import java.io.*;
import java.util.zip.*;

public class ApkPacker {
    static void addFile(ZipOutputStream zos, String entryName, File file, boolean store) throws IOException {
        byte[] data = readAll(file);
        ZipEntry e = new ZipEntry(entryName);
        if (store) {
            e.setMethod(ZipEntry.STORED);
            e.setSize(data.length);
            e.setCompressedSize(data.length);
            CRC32 crc = new CRC32();
            crc.update(data);
            e.setCrc(crc.getValue());
        } else {
            e.setMethod(ZipEntry.DEFLATED);
        }
        zos.putNextEntry(e);
        zos.write(data);
        zos.closeEntry();
    }

    static byte[] readAll(File f) throws IOException {
        try (FileInputStream in = new FileInputStream(f);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return out.toByteArray();
        }
    }

    public static void main(String[] args) throws Exception {
        File baseApk = new File(args[0]);
        File outApk  = new File(args[1]);
        File dexFile = new File(args[2]);
        String soEntry = args[3];
        File soFile  = new File(args[4]);
        File mmdbFile = args.length > 5 && !args[5].isEmpty() ? new File(args[5]) : null;

        try (ZipFile zf = new ZipFile(baseApk);
             ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(outApk))) {
            var entries = zf.entries();
            while (entries.hasMoreElements()) {
                ZipEntry src = entries.nextElement();
                try (InputStream is = zf.getInputStream(src);
                     ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = is.read(buf)) > 0) baos.write(buf, 0, n);
                    byte[] data = baos.toByteArray();
                    ZipEntry dst = new ZipEntry(src.getName());
                    if (src.getMethod() == ZipEntry.STORED || src.getName().equals("resources.arsc")) {
                        dst.setMethod(ZipEntry.STORED);
                        dst.setSize(data.length);
                        dst.setCompressedSize(data.length);
                        CRC32 crc = new CRC32();
                        crc.update(data);
                        dst.setCrc(crc.getValue());
                    } else {
                        dst.setMethod(ZipEntry.DEFLATED);
                    }
                    zos.putNextEntry(dst);
                    zos.write(data);
                    zos.closeEntry();
                }
            }
            addFile(zos, "classes.dex", dexFile, false);
            addFile(zos, soEntry, soFile, false);
            if (mmdbFile != null && mmdbFile.isFile() && mmdbFile.length() > 0) {
                addFile(zos, "assets/Country.mmdb", mmdbFile, false);
            }
        }
    }
}
EOF

"$JAVAC_BIN" -encoding UTF-8 -d "$(to_host_path "${STAGE}/packer")" "$(to_host_path "${STAGE}/packer/ApkPacker.java")"

MMDB_OPT=""
if [ -f "${ROOT_DIR}/android-cui/app/src/main/assets/Country.mmdb" ]; then
  MMDB_OPT="$(to_host_path "${ROOT_DIR}/android-cui/app/src/main/assets/Country.mmdb")"
fi

"$JAVA_BIN" -cp "$(to_host_path "${STAGE}/packer")" ApkPacker \
  "$(to_host_path "${STAGE}/base.apk")" \
  "$(to_host_path "${STAGE}/unaligned.apk")" \
  "$(to_host_path "${STAGE}/dex/classes.dex")" \
  "lib/${ABI}/libpulse_cui.so" \
  "$(to_host_path "$PACKED_SO")" \
  "$MMDB_OPT"

# 7. Align & sign APK
"$ZIPALIGN_BIN" -p -f 4 "$(to_host_path "${STAGE}/unaligned.apk")" "$(to_host_path "${STAGE}/aligned.apk")"

KEYSTORE="${ROOT_DIR}/android-cui/.deps/debug.keystore"
if [ ! -f "$KEYSTORE" ]; then
  "$KEYTOOL_BIN" -genkeypair -v \
    -keystore "$(to_host_path "$KEYSTORE")" \
    -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Pulse C,O=Pulse,C=US" >/dev/null 2>&1
fi

mkdir -p "${ROOT_DIR}/bin"
OUT_APK="${ROOT_DIR}/bin/PulseC-android-${ABI}.apk"
"$JAVA_BIN" -jar "$(to_host_path "$APKSIGNER_JAR")" sign \
  --ks "$(to_host_path "$KEYSTORE")" \
  --ks-pass pass:android \
  --key-pass pass:android \
  --ks-key-alias androiddebugkey \
  --out "$(to_host_path "$OUT_APK")" \
  "$(to_host_path "${STAGE}/aligned.apk")"

"$JAVA_BIN" -jar "$(to_host_path "$APKSIGNER_JAR")" verify --print-certs "$(to_host_path "$OUT_APK")"

echo "=== SUCCESS: Built signed Android APK ==="
ls -lh "$OUT_APK"
