#pragma once

/// Binary gRPC-Web client for browsers. The endpoint must speak gRPC-Web.
#include "iwn_fetch.h"
#include "iwn_grpc.h" // IWYU pragma: export

IW_EXTERN_C_START;

struct iwn_grpc_web_spec {
  const char *url; ///< Full URL including the service and method.
  const char *authorization;
  const void *message; ///< One serialized protobuf request, copied on start.
  size_t      message_len;
  uint32_t    timeout_ms;
  uint32_t    max_message_bytes; ///< Per response message, defaults to 1 MiB.
  void       *user_data;
  /// Called for each uncompressed message after the HTTP response is buffered.
  /// The message is borrowed for this callback only.
  void (*on_message)(const void *data, size_t len, void *user_data);
  /// Called once. Status is the numeric grpc-status, or -1 on a transport error.
  void (*on_complete)(iwrc rc, int status, void *user_data);
};

/// Starts a unary or server-streaming call. Use iwn_fetch_cancel() to cancel.
/// The optional handle expires before the first response callback.
IW_EXPORT iwrc iwn_grpc_web_call(const struct iwn_grpc_web_spec *spec, struct iwn_fetch **out);

IW_EXTERN_C_END;
