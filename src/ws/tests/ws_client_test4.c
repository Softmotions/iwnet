// Disconnect twice and require the third connection to exchange a message.
// Bound the wait in case a stale hangup closes the reconnect timer.
#include "iwtests.h"
#include "iwn_proc.h"
#include "iwn_scheduler.h"
#include "iwn_ws_client.h"
#include "iwn_tests_tls.h"

#include <iowow/basedefs.h>
#include <iowow/iwlog.h>

#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

static struct iwn_poller *poller;
static struct iwn_ws_client *ws;
static pid_t ws_server_pid;

static int ccnt;

static bool ssl;

static void on_connected(const struct iwn_ws_client_ctx *ctx) {
  ++ccnt;
  IW_TEST_ASSERT_TRUE(iwn_ws_client_write_text(ctx->ws, "Init", IW_LLEN("Init")));
}

static void on_message(const struct iwn_ws_client_ctx *ctx, const char *buf, size_t buf_len, uint8_t frame) {
  fprintf(stderr, "on_message %.*s\n", (int) buf_len, buf);
  if (ccnt > 2) {
    fprintf(stderr, "closing client\n");
    iwn_ws_client_close(ctx->ws);
  } else {
    // Request disconnect
    IW_TEST_ASSERT_TRUE(iwn_ws_client_write_text(ctx->ws, "disconnect", IW_LLEN("disconnect")));
  }
}

static void on_dispose(const struct iwn_ws_client_ctx *ctx) {
#ifdef _WIN32
  IW_TEST_ASSERT_EQUAL(iwn_proc_stdin_close(ws_server_pid), 0);
#else
  fprintf(stderr, "Killing ws server: %lld\n", (long long) ws_server_pid);
  iwn_proc_kill(ws_server_pid, SIGINT);
#endif
}

static void _on_ws_server_output(const struct iwn_proc_ctx *ctx, const char *buf, size_t len) {
  fprintf(stderr, "ws server: %s\n", buf);
  if (!strstr(buf, "0542a108-ff0f-47ef-86e3-495fd898a8ee")) {
    return;
  }
  iwrc rc = iwn_ws_client_open(&(struct iwn_ws_client_spec) {
    .url = ssl ? "wss://localhost:9292/ws" : "ws://localhost:9292/ws",
    .poller = poller,
    .on_connected = on_connected,
    .on_message = on_message,
    .on_dispose = on_dispose,
    .tls_impl = iwn_test_tls_impl(),
    .reconnect_attempt_pause_sec = 1,
    .reconnect_attempts_num = 1
  }, &ws);
  IW_TEST_ASSERT_EQUAL(rc, 0);
  IW_TEST_ASSERT_PTR_NOT_NULL(ws);
  if (rc) {
    iwn_proc_kill(ws_server_pid, SIGINT);
  }
}

static void _on_ws_server_exit(const struct iwn_proc_ctx *ctx) {
#ifdef _WIN32
  IW_TEST_ASSERT(WIFEXITED(ctx->wstatus) && WEXITSTATUS(ctx->wstatus) == 0);
#endif
  fprintf(stderr, "On ws server exit\n");
  iwn_poller_shutdown_request(poller);
}

static void _reconnect_timeout(void *data) {
  IW_TEST_FAIL("WebSocket reconnect timed out");
  iwn_poller_shutdown_request(poller);
}

static void test_ws_client_reconnect(void) {
  iwrc rc = 0;

  for (int i = 0; i < iw_test_argc; ++i) {
    if (strcmp(iw_test_argv[i], "--ssl") == 0) {
      ssl = true;
    }
  }

  RCC(rc, finish, iwn_poller_create(1, 1, &poller));
  RCC(rc, finish, iwn_schedule(&(struct iwn_scheduler_spec) {
    .poller = poller,
    .timeout_ms = 10000,
    .task_fn = _reconnect_timeout
  }));
  RCC(rc, finish, iwn_proc_spawn(&(struct iwn_proc_spec) {
    .poller = poller,
#if defined(_WIN32)
    .path = "./ws_server1.exe",
    .write_stdin = true,
#else
    .path = "./ws_server1",
#endif
    .args = ssl ? (const char*[]) { "--ssl", 0 } : (const char*[]) { 0 },
    .on_stdout = _on_ws_server_output,
    .on_stderr = _on_ws_server_output,
    .on_exit = _on_ws_server_exit
  }, &ws_server_pid));

  iwn_poller_poll(poller);

  iwn_proc_dispose2(SIGTERM, 10000);
  iwn_poller_destroy(&poller);
  IW_TEST_ASSERT_TRUE(iwn_ws_client_destroy(ws));

finish:
  IW_TEST_ASSERT_EQUAL_FATAL(rc, 0);
  IW_TEST_ASSERT_EQUAL(ccnt, 3);
}

int main(int argc, char *argv[]) {
  static const struct iw_test_case cases[] = {
    IW_TEST_CASE(test_ws_client_reconnect),
  };
  iwlog_init();
  return iw_test_run(argc, argv, IW_TEST_SUITE("ws_client_reconnect", cases, 0, 0));
}
