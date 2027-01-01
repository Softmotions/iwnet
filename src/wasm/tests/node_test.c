// Run real loopback clients and servers on one Node event loop. Exchange a
// binary WebSocket message after a reconnect, then cancel a pending retry
// during shutdown. When enabled, exchange a unary gRPC message over HTTP/2.
// Node's native clients verify the HTTP/1.1 and optional HTTP/2 responses.
// Repeat with the test certificate to exercise both sides of BearSSL.
#include "iwtests.h"
#include "iwn_http_server.h"
#include "iwn_pairs.h"
#include "iwn_poller.h"
#include "iwn_scheduler.h"
#include "iwn_wf.h"
#include "iwn_ws_client.h"
#include "iwn_ws_server.h"
#ifdef IWN_TEST_GRPC
#include "iwn_grpc_client.h"
#include "iwn_grpc_server.h"
#endif

#include <emscripten/em_asm.h>
#include <emscripten/eventloop.h>
#include <emscripten/emscripten.h>
#include <emscripten/em_js.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static struct iwn_poller *poller;
static bool tls, echoed, disposed;
static bool cancel_retry;
static unsigned connections;
static const char payload[] = "a\0b";

static void _timeout(void *arg) {
  IW_TEST_FAIL("poller timeout");
  iwn_poller_shutdown_request(poller);
}

static void _shutdown(void *arg) {
  iwn_poller_shutdown_request(poller);
}

static void _post_task(void *arg) {
  IW_TEST_ASSERT_EQUAL(iwn_poller_task(poller, _shutdown, 0), 0);
}

static void _wake(void) {
  // A JS callback adds an earlier deadline while epoll_wait is suspended.
  double start = emscripten_get_now();
  emscripten_set_timeout(_post_task, 10, 0);
  iwn_poller_poll(poller);
  IW_TEST_ASSERT(emscripten_get_now() - start < 1000);
}

static bool use_h2;

static bool _request(struct iwn_http_req *req) {
  IW_TEST_ASSERT(iwn_http_request_is_http2(req) == use_h2);
  IW_TEST_ASSERT(iwn_http_request_target_is(req, "/echo", -1));
  struct iwn_val body = iwn_http_request_body(req);
  iwn_http_response_body_set(req, body.buf, body.len, 0);
  return !iwn_http_response_end(req);
}

static void _check_http(void *arg) {
  int result = EM_ASM_INT({ return globalThis.httpResult;
                          });
  if (result) {
    IW_TEST_ASSERT_EQUAL(result, 1);
    iwn_poller_shutdown_request(poller);
  } else {
    IW_TEST_ASSERT_EQUAL(iwn_schedule(&(struct iwn_scheduler_spec) {
      .poller = poller, .timeout_ms = 20, .task_fn = _check_http
    }), 0);
  }
}

static void _http(void) {
  struct iwn_http_server_spec spec = {
    .listen = "127.0.0.1", .port = 19383, .poller = poller, .http2 = use_h2, .request_handler = _request
  };
  if (tls) {
    spec.ssl.certs = "cert.pem";
    spec.ssl.private_key = "key.pem";
    spec.ssl.certs_len = spec.ssl.private_key_len = -1;
  }
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_http_server_create(&spec, 0), 0);
  EM_ASM({ globalThis.testHttp($0, $1);
         }, tls, use_h2);
  _check_http(0);
  iwn_poller_poll(poller);
}

static bool _echo(struct iwn_ws_sess *sess, const char *msg, size_t len, uint8_t opcode) {
  if (connections == 1) {
    if (cancel_retry) {
      IW_TEST_ASSERT_EQUAL(iwn_schedule(&(struct iwn_scheduler_spec) {
        .poller = poller, .task_fn = _shutdown, .timeout_ms = 250
      }), 0);
    }
    return false;
  }
  return opcode == WS_FRAME_BINARY && iwn_ws_server_write_binary(sess, msg, len);
}

static void _connected(const struct iwn_ws_client_ctx *ctx) {
  ++connections;
  IW_TEST_ASSERT(iwn_ws_client_write_binary(ctx->ws, payload, 3));
}

static void _received(const struct iwn_ws_client_ctx *ctx, const char *msg, size_t len, uint8_t opcode) {
  echoed = opcode == WS_FRAME_BINARY && len == 3 && !memcmp(msg, payload, 3);
  iwn_ws_client_close(ctx->ws);
}

static void _disposed(const struct iwn_ws_client_ctx *ctx) {
  disposed = iwn_ws_client_destroy(ctx->ws);
  iwn_poller_shutdown_request(poller);
}

static void _websocket(void) {
  connections = 0;
  struct iwn_wf_ctx *wf = 0;
  struct iwn_ws_client *ws = 0;
  struct iwn_wf_server_spec server = {
    .listen = "127.0.0.1", .port = cancel_retry ? 19382 : 19380, .poller = poller,
  };
  if (tls) {
    server.ssl.certs = "cert.pem";
    server.ssl.private_key = "key.pem";
    server.ssl.certs_len = server.ssl.private_key_len = -1;
  }
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_wf_create(0, &wf), 0);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_wf_route(iwn_ws_server_route_attach(&(struct iwn_wf_route) {
    .ctx = wf, .pattern = "/ws"
  }, &(struct iwn_ws_handler_spec) { .handler = _echo }), 0), 0);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_wf_server(&server, wf), 0);
  char url[64];
  snprintf(url, sizeof(url), "%s://127.0.0.1:%d/ws", tls ? "wss" : "ws", server.port);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_ws_client_open(&(struct iwn_ws_client_spec) {
    .url = url, .reconnect_attempts_num = 1, .reconnect_attempt_pause_sec = 1,
    .poller = poller, .flags = WS_CONNECT_ASYNC, .on_connected = _connected, .on_message = _received,
    .on_dispose = _disposed
  }, &ws), 0);
  iwn_poller_poll(poller);
  IW_TEST_ASSERT(disposed && echoed != cancel_retry);
  IW_TEST_ASSERT_EQUAL(connections, cancel_retry ? 1 : 2);
}

#ifdef IWN_TEST_GRPC

static void _server_message(struct iwn_grpc_server_msg *msg, bool *more) {
  IW_TEST_ASSERT_EQUAL(iwn_grpc_server_req_write_message(msg->req, &msg->msg, false), 0);
}

static void _end(struct iwn_grpc_server_req *req) {
  IW_TEST_ASSERT_EQUAL(iwn_grpc_server_req_end(req, 0, 0), 0);
}

static void _client_message(struct iwn_grpc_req_message *msg, bool *more) {
  echoed = msg->msg.len == 3 && !memcmp(msg->msg.buf, payload, 3);
}

static void _closed(const struct iwn_grpc_req_ctx *ctx) {
  IW_TEST_ASSERT_EQUAL(ctx->rc, 0);
  IW_TEST_ASSERT(iwn_grpc_client_close(ctx->client_ctx.client));
}

static void _destroyed(struct iwn_grpc_client_ctx *ctx) {
  disposed = true;
  iwn_poller_shutdown_request(poller);
}

static void _grpc(void) {
  struct iwn_grpc_server *server = 0;
  struct iwn_grpc_client *client = 0;
  const char *url = tls ? "grpc://127.0.0.1:19381" : "grpc+plaintext://127.0.0.1:19381";
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_grpc_server_open(&(struct iwn_grpc_server_spec) {
    .poller = poller, .url = url, .on_message = _server_message, .on_request_end = _end,
    .ssl = { .certs = "cert.pem", .certs_len = -1, .private_key = "key.pem", .private_key_len = -1 }
  }, &server), 0);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_grpc_client_open(&(struct iwn_grpc_client_spec) {
    .poller = poller, .url = url, .on_destroy = _destroyed
  }, &client), 0);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_grpc_client_request_open(&(struct iwn_grpc_req_spec) {
    .client = client, .path = "/test.Echo/Unary", .on_message = _client_message, .on_closed = _closed
  }, &(struct iwn_val) { .buf = (char*) payload, .len = 3 }, 0, 0), 0);
  iwn_poller_poll(poller);
  IW_TEST_ASSERT(echoed && disposed);
  iwn_grpc_server_close(server);
}

#endif

static void _run(void (*test)(void)) {
  echoed = disposed = false;
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_poller_create(1, 1, &poller), 0);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_schedule(&(struct iwn_scheduler_spec) {
    .poller = poller, .task_fn = _timeout, .timeout_ms = 5000
  }), 0);
  test();
  iwn_poller_destroy(&poller);
}

int main(int argc, char **argv) {
  tls = argc > 1 && !strcmp(argv[1], "--ssl");
  _run(_wake);
  _run(_http);
#ifdef IWN_HTTP2
  use_h2 = true;
  _run(_http);
#endif
  _run(_websocket);
  cancel_retry = true;
  _run(_websocket);
#ifdef IWN_TEST_GRPC
  _run(_grpc);
#endif
  printf("Node.js TCP (%s), %lu failures\n", tls ? "BearSSL" : "plaintext", iw_test_failures());
  return iw_test_failures() ? 1 : 0;
}
