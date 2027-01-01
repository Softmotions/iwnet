// Firefox loads the Wasm client from browser_test.py. Check binary Fetch data,
// cancellation, timer ownership, WebSocket reconnect and optional gRPC-Web.
#include "iwtests.h"
#include "iwn_fetch.h"
#include "iwn_scheduler.h"
#include "iwn_ws_client.h"
#include "iwn_codec.h"
#include "iwn_mimetypes.h"
#include "iwn_url.h"
#ifdef IWN_TEST_GRPC
#include "iwn_grpc.h"
#include "iwn_grpc_web.h"
#endif
#include <emscripten/em_asm.h>
#include <iowow/basedefs.h>
#include <iowow/iwlog.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static struct iwn_poller *poller;
static int connections, messages, cancelled;
static bool timer_done, http_done, ws_done;
#ifdef IWN_TEST_GRPC
static int grpc_done, replies;
#endif

static void _finish(void) {
  if (!timer_done || !http_done || !ws_done) {
    return;
  }
#ifdef IWN_TEST_GRPC
  if (grpc_done != 3) {
    return;
  }
  IW_TEST_ASSERT_EQUAL(replies, 2);
#endif
  iwn_poller_destroy(&poller);
  IW_TEST_ASSERT_EQUAL(cancelled, 2);
  EM_ASM({ reportResult($0);
         }, iw_test_failures());
}

static void _cancelled(void *arg) {
  ++cancelled;
}

static void _timer(void *arg) {
  timer_done = true;
  _finish();
}

static void _connected(const struct iwn_ws_client_ctx *ctx) {
  ++connections;
  IW_TEST_ASSERT(iwn_ws_client_write_text_fd(ctx->poller, iwn_ws_client_fd_get(ctx->ws), "hello!", 5));
}

static void _message(const struct iwn_ws_client_ctx *ctx, const char *msg, size_t len, uint8_t opcode) {
  if (++messages == 1) {
    IW_TEST_ASSERT_EQUAL(opcode, WS_FRAME_TEXT);
    IW_TEST_ASSERT(len == 5 && !memcmp(msg, "hello", 5));
    IW_TEST_ASSERT(iwn_ws_client_write_binary(ctx->ws, "a\0b", 3));
  } else {
    IW_TEST_ASSERT_EQUAL(opcode, WS_FRAME_BINARY);
    IW_TEST_ASSERT(len == 3 && !memcmp(msg, "a\0b", 3));
    iwn_ws_client_close(ctx->ws);
    IW_TEST_ASSERT(!iwn_ws_client_is_can_destroy(ctx->ws));
  }
}

static void _disposed(const struct iwn_ws_client_ctx *ctx) {
  IW_TEST_ASSERT_EQUAL(connections, 2);
  IW_TEST_ASSERT_EQUAL(messages, 2);
  IW_TEST_ASSERT(iwn_ws_client_destroy(ctx->ws));
  ws_done = true;
  _finish();
}

static void _http(const struct iwn_fetch_response *r, void *arg) {
  if (arg) {
    IW_TEST_ASSERT(r->cancelled && !r->status);
    ++cancelled;
  } else {
    IW_TEST_ASSERT(r->status == 200 && r->body_len == 3 && !memcmp(r->body, "a\0b", 3));
    http_done = true;
    _finish();
  }
}

#ifdef IWN_TEST_GRPC

static void _reply(const void *msg, size_t len, void *arg) {
  IW_TEST_ASSERT(len == 3 && !memcmp(msg, "a\0b", 3));
  ++replies;
}

static void _status(iwrc rc, int status, void *arg) {
  switch ((intptr_t) arg) {
    case 0:
      IW_TEST_ASSERT(!rc && !status);
      break;
    case 1:
      IW_TEST_ASSERT(rc == GRPC_ERROR_NOT_FOUND && status == 5);
      break;
    case 2:
      IW_TEST_ASSERT(rc == IW_ERROR_UNEXPECTED_RESPONSE && status == -1);
      break;
  }
  ++grpc_done;
  _finish();
}

#endif

int main(void) {
  char url[128];
  snprintf(url, sizeof(url), "ws://127.0.0.1:%d/ws", EM_ASM_INT({ return Number(location.port);
                                                                }));
  char sample[] = "https://localhost/a?b=1";
  struct iwn_url parsed;
  IW_TEST_ASSERT(!iwn_url_parse(&parsed, sample) && !strcmp(parsed.path, "a"));
  IW_TEST_ASSERT_STR_EQUAL(iwn_mimetype_find("wasm"), "application/wasm");
  char encoded[16];
  iwn_url_encode("a b", -1, encoded, sizeof(encoded));
  IW_TEST_ASSERT_STR_EQUAL(encoded, "a%20b");
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_poller_create(1, 1, &poller), 0);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_schedule(&(struct iwn_scheduler_spec) {
    .poller = poller, .timeout_ms = 10, .task_fn = _timer
  }), 0);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_schedule(&(struct iwn_scheduler_spec) {
    .poller = poller, .timeout_ms = 30000, .task_fn = _timer, .on_cancel = _cancelled
  }), 0);
  struct iwn_ws_client *ws;
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_ws_client_open(&(struct iwn_ws_client_spec) {
    .poller = poller, .url = url, .on_connected = _connected, .on_message = _message, .on_dispose = _disposed,
    .reconnect_attempts_num = 1, .reconnect_attempt_pause_sec = 1, .timeout_sec = 5
  }, &ws), 0);
  struct iwn_fetch *req;
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_fetch_start(&(struct iwn_fetch_spec) {
    .url = "/cancel", .on_complete = _http, .user_data = &req
  }, &req), 0);
  iwn_fetch_cancel(req);
  IW_TEST_ASSERT_EQUAL(iwn_fetch_start(&(struct iwn_fetch_spec) {
    .url = "http://[", .on_complete = _http
  }, &req), IW_ERROR_INVALID_ARGS);
  IW_TEST_ASSERT_PTR_NULL(req);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_fetch_start(&(struct iwn_fetch_spec) {
    .url = "/echo", .method = "POST", .body = "a\0b", .body_len = 3, .on_complete = _http
  }, 0), 0);
#ifdef IWN_TEST_GRPC
  const char *paths[] = { "/service/Stream", "/service/Missing", "/service/Invalid" };
  for (intptr_t i = 0; i < 3; ++i) {
    IW_TEST_ASSERT_EQUAL_FATAL(iwn_grpc_web_call(&(struct iwn_grpc_web_spec) {
      .url = paths[i], .message = "a\0b", .message_len = 3, .on_message = _reply,
      .on_complete = _status, .user_data = (void*) i
    }, 0), 0);
  }
#endif
  iwn_poller_poll(poller);
  return 0;
}
