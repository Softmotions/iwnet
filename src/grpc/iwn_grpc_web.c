#include "iwn_grpc_web.h"
#include "iwn_fetch.h"
#include "iwn_grpc.h"
#include "iwn_grpc_internal.h"

#include <iowow/basedefs.h>
#include <iowow/iwlog.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

struct call {
  void    *user_data;
  void     (*on_message)(const void*, size_t, void*);
  void     (*on_complete)(iwrc, int, void*);
  uint32_t limit;
};

static int _status(const char *data, size_t len) {
  int status = -1;
  while (len) {
    const char *nl = memchr(data, '\n', len);
    size_t n = nl ? (size_t) (nl - data) : len;
    const char *end = data + n;
    if (n && end[-1] == '\r') {
      --end;
    }
    if (n >= 12 && !strncasecmp(data, "grpc-status:", 12)) {
      if (status != -1) {
        return -1;
      }
      const char *v = data + 12;
      while (v < end && (*v == ' ' || *v == '\t')) {
        ++v;
      }
      if (v == end || end - v > 2) {
        return -1;
      }
      status = 0;
      while (v < end) {
        if (*v < '0' || *v > '9') {
          return -1;
        }
        status = status * 10 + (*v++ - '0');
      }
    }
    if (!nl) {
      break;
    }
    data = nl + 1;
    len -= n + 1;
  }
  return status;
}

static iwrc _parse(struct call *call, const struct iwn_fetch_response *r, int *status) {
  if (r->cancelled) {
    return GRPC_ERROR_CANCELLED;
  }
  if (r->status != 200) {
    return r->status ? GRPC_ERROR_H2_UNEXPECTED_STATUS : GRPC_ERROR_UNAVAILABLE;
  }
  const char *type = r->headers;
  while (strncasecmp(type, "content-type:", 13)) {
    const char *nl = strchr(type, '\n');
    if (!nl) {
      return IW_ERROR_UNEXPECTED_RESPONSE;
    }
    type = nl + 1;
  }
  type += 13;
  type += strspn(type, " \t");
  if (strncasecmp(type, "application/grpc-web", 20)) {
    return IW_ERROR_UNEXPECTED_RESPONSE;
  }
  type += 20;
  if (!strncasecmp(type, "+proto", 6)) {
    type += 6;
  }
  if (*type && !strchr(";\r\n \t", *type)) {
    return IW_ERROR_UNSUPPORTED;
  }
  const uint8_t *p = r->body;
  size_t left = r->body_len;
  if (!left) {
    *status = _status(r->headers, strlen(r->headers));
  }
  while (left) {
    if (left < 5) {
      return IW_ERROR_UNEXPECTED_RESPONSE;
    }
    unsigned flags = p[0];
    uint32_t n = (uint32_t) p[1] << 24 | (uint32_t) p[2] << 16 | (uint32_t) p[3] << 8 | p[4];
    p += 5;
    left -= 5;
    if (n > left) {
      return IW_ERROR_UNEXPECTED_RESPONSE;
    }
    if (flags == 0x80U) {
      if (n != left) {
        return IW_ERROR_UNEXPECTED_RESPONSE;
      }
      *status = _status((const char*) p, n);
      break;
    }
    if (flags) {
      return IW_ERROR_UNSUPPORTED;
    }
    if (n > call->limit) {
      return GRPC_ERROR_MSG_TOO_LARGE;
    }
    if (call->on_message) {
      call->on_message(p, n, call->user_data);
    }
    p += n;
    left -= n;
  }
  return *status < 0 ? IW_ERROR_UNEXPECTED_RESPONSE : iwn_grpc_status_rc(*status);
}

static void _done(const struct iwn_fetch_response *r, void *data) {
  struct call *call = data;
  int status = -1;
  iwrc rc = _parse(call, r, &status);
  call->on_complete(rc, status, call->user_data);
  free(call);
}

iwrc iwn_grpc_web_call(const struct iwn_grpc_web_spec *spec, struct iwn_fetch **out) {
  if (out) {
    *out = 0;
  }
  if (  !spec || !spec->url || !spec->on_complete || (!spec->message && spec->message_len)
     || spec->message_len > SIZE_MAX - 5) {
    return IW_ERROR_INVALID_ARGS;
  }
  struct call *call = malloc(sizeof(*call));
  size_t n = spec->message_len;
  uint8_t *body = malloc(n + 5);
  if (!call || !body) {
    free(call);
    free(body);
    return IW_ERROR_ALLOC;
  }
  *call = (struct call) {
    .user_data = spec->user_data, .on_message = spec->on_message, .on_complete = spec->on_complete,
    .limit = spec->max_message_bytes ? spec->max_message_bytes : 1024 * 1024
  };
  body[0] = 0;
  body[1] = n >> 24;
  body[2] = n >> 16;
  body[3] = n >> 8;
  body[4] = n;
  if (n) {
    memcpy(body + 5, spec->message, n);
  }
  const char *headers[] = {
    "Content-Type", "application/grpc-web+proto", "Accept", "application/grpc-web+proto",
    "X-Grpc-Web", "1", spec->authorization ? "Authorization" : 0, spec->authorization, 0
  };
  iwrc rc = iwn_fetch_start(&(struct iwn_fetch_spec) {
    .url = spec->url, .method = "POST", .body = body, .body_len = n + 5, .headers = headers,
    .timeout_ms = spec->timeout_ms, .user_data = call, .on_complete = _done
  }, out);
  free(body);
  if (rc) {
    free(call);
  }
  return rc;
}
