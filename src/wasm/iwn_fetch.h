#pragma once

/// Asynchronous HTTP for the Emscripten browser target.
#include <iowow/basedefs.h>

IW_EXTERN_C_START;

struct iwn_fetch;

struct iwn_fetch_response {
  unsigned    status;  ///< HTTP status, zero on transport failure or cancellation.
  const char *headers; ///< Browser-visible response headers, CRLF separated.
  const void *body;
  size_t      body_len;
  bool cancelled;
};

struct iwn_fetch_spec {
  const char *url;
  const char *method;          ///< Defaults to GET.
  const char* const *headers;  ///< Alternating names and values, terminated by a null pointer.
  const void *body;
  size_t      body_len;
  uint32_t    timeout_ms;
  bool  with_credentials;
  void *user_data;
  void  (*on_complete)(const struct iwn_fetch_response*, void*);
};

/// Copies request data. On success calls on_complete once, including on HTTP
/// errors and cancellation. The response is borrowed for the callback only.
/// The optional output handle expires when the callback begins.
IW_EXPORT iwrc iwn_fetch_start(const struct iwn_fetch_spec *spec, struct iwn_fetch **out);

/// Cancels a pending request and invokes its completion callback synchronously.
IW_EXPORT void iwn_fetch_cancel(struct iwn_fetch *request);

IW_EXTERN_C_END;
