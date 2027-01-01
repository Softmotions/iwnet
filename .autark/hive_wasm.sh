#!/bin/sh
# Keep the fetched sources intact. Three pointers in hive_stream_t shrink
# from 8 to 4 bytes, with four bytes of tail padding on wasm32.
set -eu
src=$1
dst=$2
autark dep "$src/include/hive.h"
autark dep "$src/src/hive_internal.h"
mkdir -p "$dst"
cp -R "$src/Makefile" "$src/include" "$src/src" "$dst/"
sed 's/^#if defined(__SIZEOF_POINTER__) \&\& __SIZEOF_POINTER__ < 8$/& \&\& !defined(__wasm32__)/' \
  "$src/include/hive.h" > "$dst/include/hive.h"
sed 's/sizeof(hive_stream_t) == 64/sizeof(hive_stream_t) == (sizeof(void *) == 4 ? 56 : 64)/' \
  "$src/src/hive_internal.h" > "$dst/src/hive_internal.h"
