#pragma once

#include "iwn_grpc.h"

static inline iwrc iwn_grpc_status_rc(int err) {
  if (!err) {
    return 0;
  }
  static const iwrc _codes[] = {
    GRPC_ERROR_CANCELLED,
    GRPC_ERROR,
    GRPC_ERROR_INVALID_ARGUMENT,
    GRPC_ERROR_DEADLINE_EXCEEDED,
    GRPC_ERROR_NOT_FOUND,
    GRPC_ERROR_ALREADY_EXISTS,
    GRPC_ERROR_PERMISSION_DENIED,
    GRPC_ERROR_RESOURCE_EXHAUSTED,
    GRPC_ERROR_FAILED_PRECONDITION,
    GRPC_ERROR_ABORTED,
    GRPC_ERROR_OUT_OF_RANGE,
    GRPC_ERROR_UNIMPLEMENTED,
    GRPC_ERROR_INTERNAL,
    GRPC_ERROR_UNAVAILABLE,
    GRPC_ERROR_DATA_LOSS,
    GRPC_ERROR_UNAUTHENTICATED,
  };
  if (err > 0 && err <= sizeof(_codes) / sizeof(_codes[0])) {
    return _codes[err - 1];
  } else {
    return GRPC_ERROR;
  }
}
