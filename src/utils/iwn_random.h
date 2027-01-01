#pragma once

#include <iowow/iwlog.h>

#ifdef _WIN32
#include <windows.h>
#include <ntsecapi.h>
#else
IW_EXTERN_C_START;
#include <iowow/iwp.h>
IW_EXTERN_C_END;
#endif

/// Fills `out` with `len` random bytes, restricted to ASCII letters and digits if `ascii` is true.
static inline iwrc iwn_random_fill(char *out, int len, bool ascii) {
  if (!out || len < 1) {
    return IW_ERROR_INVALID_ARGS;
  }
#ifdef _WIN32
  if (!RtlGenRandom(out, len)) {
    return IW_ERROR_IO;
  }
  if (ascii) {
    static const char cset[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (int i = 0; i < len; ++i) {
      out[i] = cset[(unsigned char) out[i] % (sizeof(cset) - 1)];
    }
  }
  return 0;
#else
  return iwp_random_fill(out, len, ascii);
#endif
}
