#!/bin/sh
# Configures and builds AWS s2n-tls for Windows (MinGW-w64) with a static
# OpenSSL libcrypto from the target toolchain installation.
#
# Usage:
#   s2n_build_win.sh <src-dir> <build-dir> <openssl-dir> <cc> <ar> <ranlib> [cmake args...]
set -eu

SRC="$1"
BUILD="$2"
OPENSSL_DIR="$3"
CC="$4"
AR="$5"
RANLIB="$6"
shift 6

resolve_tool() {
  case "$1" in
    /*) printf '%s' "$1" ;;
    *) command -v "$1" 2>/dev/null || printf '%s' "$1" ;;
  esac
}

CC="$(resolve_tool "$CC")"
AR="$(resolve_tool "$AR")"
RANLIB="$(resolve_tool "$RANLIB")"

if [ -z "$OPENSSL_DIR" ] || [ ! -f "$OPENSSL_DIR/include/openssl/crypto.h" ]; then
  echo "s2n_build_win.sh: OpenSSL headers not found in '${OPENSSL_DIR}/include/openssl'" >&2
  echo "Set IWN_S2N_OPENSSL_DIR to the OpenSSL installation prefix for the MinGW target" >&2
  exit 1
fi

LIBCRYPTO=""
for d in "$OPENSSL_DIR/lib64" "$OPENSSL_DIR/lib"; do
  if [ -f "$d/libcrypto.a" ]; then
    LIBCRYPTO="$d/libcrypto.a"
    break
  fi
done
if [ -z "$LIBCRYPTO" ]; then
  echo "s2n_build_win.sh: static libcrypto.a not found under '${OPENSSL_DIR}'" >&2
  exit 1
fi

# s2n-tls 1.7.13 uses an ELF stack flag and two Unix-only translation units.
CM="$SRC/CMakeLists.txt"
sed -i.bak -e 's/-Wa,--noexecstack//g' \
  -e '/^list(FILTER S2N_SRC EXCLUDE REGEX .*s2n_ktls_io/d' \
  -e '/^add_library(\${PROJECT_NAME} .*\${S2N_SRC})/i\
list(FILTER S2N_SRC EXCLUDE REGEX "/(s2n_ktls_io|s2n_socket)[.]c$")' "$CM"
rm -f "$CM.bak"

mkdir -p "$BUILD"
# CMake probe links against crypto without the Windows import libraries;
# wrap libcrypto.a in a linker script which supplies them after the archive.
LDSCRIPT="$BUILD/libcrypto-win.ld"
# MSYS2 does not translate paths embedded in linker scripts.
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) LIBCRYPTO="$(cygpath -m "$LIBCRYPTO")" ;;
esac
printf 'INPUT("%s" -lws2_32 -lcrypt32 -lbcrypt -ladvapi32 -luser32)\n' "$LIBCRYPTO" > "$LDSCRIPT"

cmake -S "$SRC" -B "$BUILD" \
  -DCMAKE_SYSTEM_NAME=Windows \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_AR="$AR" \
  -DCMAKE_RANLIB="$RANLIB" \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF \
  -DBUILD_TESTING=OFF \
  -DUNSAFE_TREAT_WARNINGS_AS_ERRORS=OFF \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DS2N_STACKTRACE=OFF \
  -DS2N_ENFORCE_PROPER_LIBCRYPTO_FEATURE_PROBE=ON \
  -Dcrypto_INCLUDE_DIR="$OPENSSL_DIR/include" \
  -Dcrypto_STATIC_LIBRARY="$LIBCRYPTO" \
  -Dcrypto_LIBRARY="$LDSCRIPT" \
  -DCMAKE_C_FLAGS="-D__USE_MINGW_ANSI_STDIO -Wno-pedantic-ms-format" \
  "$@"

cmake --build "$BUILD" --target s2n --parallel
