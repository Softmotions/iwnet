// The HTTP tests compare echoed payloads byte for byte. For HTTP/2, reuse
// the source immediately after response_end() to exercise deferred writes.
#include "iwtests.h"
#include "iwn_pairs.h"
#include "iwn_poller.h"
#include "iwn_http_server.h"
#include "iwn_tests_tls.h"

#include <iowow/basedefs.h>
#include <iowow/iwlog.h>
#include <iowow/iwxstr.h>
#include <iowow/iwconv.h>

#include <stdint.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <limits.h>

static struct iwn_poller *poller;

enum {
  STATE_SERVER_DISPOSED  = 0x01U,
  STATE_CLOSED_ON_SIGNAL = 0x02U,
};

static uint32_t state;

static void _on_signal(int signo) {
  state |= STATE_CLOSED_ON_SIGNAL;
  if (poller) {
    iwn_poller_shutdown_request(poller);
  }
}

static void _server_on_dispose(const struct iwn_http_server *srv) {
  state |= STATE_SERVER_DISPOSED;
}

static bool _chunk_req_cb(struct iwn_http_req *req, bool *again) {
  struct iwxstr *xstr = req->user_data;
  IW_TEST_ASSERT_FATAL(xstr);
  struct iwn_val val = iwn_http_request_chunk_get(req);
  if (val.len > 0) {
    iwrc rc = iwxstr_cat(xstr, val.buf, val.len);
    IW_TEST_ASSERT_FATAL(rc == 0);
    iwn_http_request_chunk_next(req, _chunk_req_cb);
  } else {
    char *body = iwxstr_ptr(xstr);
    size_t body_len = iwxstr_size(xstr);
    bool h2 = iwn_http_request_is_http2(req);
    iwn_http_response_body_set(req, body, body_len, 0);
    iwrc rc = iwn_http_response_end(req);
    if (!rc && h2 && body_len) {
      body[0] ^= 1;
    }
    IW_TEST_ASSERT(rc == 0);
  }
  return true;
}

static bool _chunk_resp_cb(struct iwn_http_req *req, bool *again) {
  int chunk_count = (int) (intptr_t) req->user_data;
  ++chunk_count;
  req->user_data = (void*) (intptr_t) chunk_count;

  char *cdata = 0;
  switch (chunk_count) {
    case 1:
      cdata = "\ne6276e6e-573c-4edb-b840-ae00680a5578";
      break;
    case 2:
      cdata = "\n097a5dd6-8df3-4d43-b3f1-0a01ea1d9943";
      break;
  }
  if (cdata) {
    iwrc rc = iwn_http_response_chunk_write(req, cdata, -1, _chunk_resp_cb, again);
    IW_TEST_ASSERT(rc == 0);
  } else {
    iwrc rc = iwn_http_response_chunk_end(req);
    IW_TEST_ASSERT(rc == 0);
  }
  return true;
}

static void _on_chunk_req_destroy(struct iwn_http_req *req) {
  struct iwxstr *xstr = req->user_data;
  if (xstr) {
    iwxstr_destroy(xstr);
  }
}

static bool _request_handler(struct iwn_http_req *req) {
  iwrc rc = 0;

  if (iwn_http_request_target_is(req, "/empty", -1)) {
    ; // No body
  } else if (iwn_http_request_target_is(req, "/echo", -1)) {
    struct iwn_val val = iwn_http_request_body(req);
    RCC(rc, finish, iwn_http_response_header_set(req, "content-type", "text/plain", -1));
    iwn_http_response_body_set(req, val.buf, val.len, 0);
  } else if (iwn_http_request_target_is(req, "/header", -1)) {
    struct iwn_val val = iwn_http_request_header_get(req, "X-Foo", -1);
    iwn_http_response_body_set(req, val.buf, val.len, 0);
  } else if (iwn_http_request_target_is(req, "/large", -1)) {
    IW_TEST_ASSERT(iwn_http_request_is_streamed(req));
    struct iwxstr *xstr;
    RCA(xstr = iwxstr_create_empty(), finish);
    req->user_data = xstr;
    req->on_request_dispose = _on_chunk_req_destroy;
    iwn_http_request_chunk_next(req, _chunk_req_cb);
    goto finish;
  } else if (iwn_http_request_target_is(req, "/chunked", -1)) {
    RCC(rc, finish, iwn_http_response_header_set(req, "content-type", "text/plain", -1));
    RCC(rc, finish, iwn_http_response_chunk_write(req, "\n4cd009fb-dceb-4907-a6be-dd05c3f052b3",
                                                  -1, _chunk_resp_cb, 0));
    goto finish;
  } else {
    RCC(rc, finish, iwn_http_response_header_set(req, "content-type", "text/plain", -1));
    iwn_http_response_body_set(req, "4afb7857-6b21-4a25-ae47-0852ebc47014", -1, 0);
  }

  rc = iwn_http_response_end(req);

finish:
  if (rc) {
    iwlog_ecode_error3(rc);
  }
  return true;
}

int main(int argc, char *argv[]) {
  iwrc rc = 0;
  iwlog_init();

#ifndef _WIN32
  signal(SIGPIPE, SIG_IGN);
  signal(SIGHUP, SIG_IGN);
  signal(SIGALRM, SIG_IGN);
  signal(SIGUSR1, SIG_IGN);
  signal(SIGUSR2, SIG_IGN);
#endif
  if (signal(SIGTERM, _on_signal) == SIG_ERR) {
    return EXIT_FAILURE;
  }
  if (signal(SIGINT, _on_signal) == SIG_ERR) {
    return EXIT_FAILURE;
  }

  bool ssl = false;
  bool http2 = false;
  int port = 9292;
  int nthreads = 1;
  int oneshot = 1;

  for (int i = 0; i < argc; ++i) {
    if (strcmp(argv[i], "--ssl") == 0) {
      ssl = true;
    } else if (strcmp(argv[i], "--http2") == 0) {
      http2 = true;
    } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
      port = iwatoi(argv[i + 1]);
    } else if (strcmp(argv[i], "--poll-threads") == 0 && i + 1 < argc) {
      nthreads = iwatoi(argv[i + 1]);
    } else if (strcmp(argv[i], "--poll-oneshot-events") == 0 && i + 1 < argc) {
      oneshot = iwatoi(argv[i + 1]);
    }
  }

  RCC(rc, finish, iwn_poller_create(nthreads, oneshot, &poller));

  struct iwn_http_server_spec spec = {
    .listen = "localhost",
    .port = port,
    .poller = poller,
    .user_data = poller,
    .request_handler = _request_handler,
    .on_server_dispose = _server_on_dispose,
    .request_timeout_sec = -1,
    .request_timeout_keepalive_sec = -1,
    .http2 = http2,
  };

  if (ssl) {
    spec.ssl.tls_impl = iwn_test_tls_impl();
    spec.ssl.private_key = "./server-eckey.pem";
    spec.ssl.private_key_len = -1;
    spec.ssl.certs = "./server-ecdsacert.pem";
    spec.ssl.certs_len = -1;
  }

  RCC(rc, finish, iwn_http_server_create(&spec, 0));

  iwn_poller_poll(poller);

finish:
  iwn_poller_destroy(&poller);
  IW_TEST_ASSERT(rc == 0);
  IW_TEST_ASSERT(state & STATE_SERVER_DISPOSED);
  IW_TEST_ASSERT(state & STATE_CLOSED_ON_SIGNAL);
  return iw_test_failures() > 0 ? 1 : 0;
}
