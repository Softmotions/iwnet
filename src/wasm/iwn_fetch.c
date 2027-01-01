#include "iwn_fetch.h"

#include <emscripten/em_js.h>
#include <emscripten/fetch.h>
#include <iowow/basedefs.h>
#include <iowow/iwlog.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

struct iwn_fetch {
  emscripten_fetch_t *fetch;
  void  (*complete)(const struct iwn_fetch_response*, void*);
  void *user_data;
  bool  failed;
  char  data[];
};

static void _finish(struct iwn_fetch *req, bool cancelled) {
  emscripten_fetch_t *f = req->fetch;
  req->fetch = 0;
  f->userData = 0; // fetch_close can synchronously re-enter the error handler.
  struct iwn_fetch_response res = { .cancelled = cancelled, .headers = "" };
  char *headers = 0;
  if (!cancelled) {
    res.status = f->status;
    res.body = f->data;
    res.body_len = f->numBytes;
    size_t n = emscripten_fetch_get_response_headers_length(f);
    if (n && n < SIZE_MAX && (headers = malloc(n + 1))) {
      emscripten_fetch_get_response_headers(f, headers, n + 1);
      res.headers = headers;
    }
  }
  req->complete(&res, req->user_data);
  free(headers);
  emscripten_fetch_close(f);
  free(req);
}

static void _complete(emscripten_fetch_t *f) {
  struct iwn_fetch *req = f->userData;
  if (req) {
    if (req->fetch) {
      _finish(req, false);
    } else {
      req->failed = true; // XHR send failed before emscripten_fetch returned.
    }
  }
}

void iwn_fetch_cancel(struct iwn_fetch *req) {
  if (req && req->fetch) {
    _finish(req, true);
  }
}

// XHR.open throws synchronously for malformed URLs.
// uncrustify:off
EM_JS(int, _valid_http_url, (const char *url), {
  try {
    const base = typeof document == 'undefined' ? location.href : document.baseURI;
    const u = new URL(UTF8ToString(url), base);
    return u.protocol == 'https:' || u.protocol == 'http:';
  } catch (e) {
    return 0;
  }
});
// uncrustify:on

static bool _token(const char *s) {
  return *s && !s[strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~")];
}

iwrc iwn_fetch_start(const struct iwn_fetch_spec *spec, struct iwn_fetch **out) {
  if (out) {
    *out = 0;
  }
  if (  !spec || !spec->url || !*spec->url || !spec->on_complete || (!spec->body && spec->body_len)
     || spec->body_len > SIZE_MAX - sizeof(struct iwn_fetch) || !_valid_http_url(spec->url)) {
    return IW_ERROR_INVALID_ARGS;
  }
  emscripten_fetch_attr_t attr;
  emscripten_fetch_attr_init(&attr);
  const char *method = spec->method ? spec->method : "GET";
  if (  !_token(method) || strlen(method) >= sizeof(attr.requestMethod)
     || !strcasecmp(method, "TRACE") || !strcasecmp(method, "TRACK") || !strcasecmp(method, "CONNECT")) {
    return IW_ERROR_INVALID_ARGS;
  }
  for (const char* const *h = spec->headers; h && *h; h += 2) {
    if (!_token(*h) || !h[1] || strpbrk(h[1], "\r\n")) {
      return IW_ERROR_INVALID_ARGS;
    }
  }
  struct iwn_fetch *req = calloc(1, sizeof(*req) + spec->body_len);
  if (!req) {
    return IW_ERROR_ALLOC;
  }
  req->complete = spec->on_complete;
  req->user_data = spec->user_data;
  strcpy(attr.requestMethod, method);
  attr.attributes = EMSCRIPTEN_FETCH_LOAD_TO_MEMORY | EMSCRIPTEN_FETCH_REPLACE;
  attr.timeoutMSecs = spec->timeout_ms;
  attr.withCredentials = spec->with_credentials;
  attr.requestHeaders = spec->headers;
  if (spec->body_len) {
    memcpy(req->data, spec->body, spec->body_len);
    attr.requestData = req->data;
    attr.requestDataSize = spec->body_len;
  }
  attr.onsuccess = attr.onerror = _complete;
  attr.userData = req;
  req->fetch = emscripten_fetch(&attr, spec->url);
  if (!req->fetch || req->failed) {
    if (req->fetch) {
      req->fetch->userData = 0;
      emscripten_fetch_close(req->fetch);
    }
    free(req);
    return IW_ERROR_IO;
  }
  if (out) {
    *out = req;
  }
  return 0;
}
