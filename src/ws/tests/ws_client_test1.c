// Reject incomplete client arguments, then exchange four messages with an
// echo server and shut it down when the client is disposed.
#include "iwtests.h"
#include "iwn_proc.h"
#include "iwn_ws_client.h"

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
static int cnt;
static pid_t ws_server_pid;
static const char *listen = "localhost";

static void on_connected(const struct iwn_ws_client_ctx *ctx) {
  IW_TEST_ASSERT_TRUE(iwn_ws_client_write_text(ctx->ws, "Test", sizeof("Test") - 1));
}

static void on_message(const struct iwn_ws_client_ctx *ctx, const char *buf, size_t buf_len, uint8_t frame) {
  fprintf(stderr, "on_message %.*s\n", (int) buf_len, buf);
  if (cnt++ < 3) {
    IW_TEST_ASSERT_TRUE(iwn_ws_client_write_text(ctx->ws, "Test", sizeof("Test") - 1));
  } else {
    iwn_ws_client_close(ctx->ws);
  }
}

static void _on_ws_server_exit(const struct iwn_proc_ctx *ctx) {
#ifdef _WIN32
  IW_TEST_ASSERT(WIFEXITED(ctx->wstatus) && WEXITSTATUS(ctx->wstatus) == 0);
#endif
  fprintf(stderr, "On ws server exit\n");
  iwn_poller_shutdown_request(poller);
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

  const char *url = "ws://localhost:9292/ws";
  if (strstr(listen, "socket://") == listen) {
    url = listen;
  }

  iwrc rc = iwn_ws_client_open(&(struct iwn_ws_client_spec) {
    .url = url,
    .path_ext = "/ws",
    .poller = poller,
    .on_connected = on_connected,
    .on_message = on_message,
    .on_dispose = on_dispose,
  }, &ws);

  IW_TEST_ASSERT_EQUAL(rc, 0);
  IW_TEST_ASSERT_PTR_NOT_NULL(ws);
  if (rc) {
    iwn_proc_kill(ws_server_pid, SIGINT);
  }
}

static void test_ws_client(void) {
  iwrc rc = 0;

  for (int i = 0; i < iw_test_argc; ++i) {
    if (strcmp(iw_test_argv[i], "--listen") == 0 && i + 1 < iw_test_argc) {
      listen = iw_test_argv[++i];
    }
  }

  RCC(rc, finish, iwn_poller_create(1, 1, &poller));
  struct iwn_ws_client_spec invalid = {
    .url = "/ws",
    .poller = poller,
    .on_message = on_message,
  };
  IW_TEST_ASSERT_EQUAL(iwn_ws_client_open(&invalid, 0), IW_ERROR_INVALID_ARGS);
  IW_TEST_ASSERT_EQUAL(iwn_ws_client_open(&invalid, &ws), IW_ERROR_INVALID_VALUE);
  IW_TEST_ASSERT_PTR_NULL(ws);
  RCC(rc, finish, iwn_proc_spawn(&(struct iwn_proc_spec) {
    .poller = poller,
#if defined(_WIN32)
    .path = "./ws_server1.exe",
    .write_stdin = true,
#else
    .path = "./ws_server1",
#endif
    .args = (const char*[]) { "--listen", listen, 0 },
    .on_stdout = _on_ws_server_output,
    .on_stderr = _on_ws_server_output,
    .on_exit = _on_ws_server_exit,
#ifdef __linux__
    .parent_death_signal = SIGTERM,
#endif
  }, &ws_server_pid));

  iwn_poller_poll(poller);
  iwn_proc_dispose2(SIGTERM, 0);
  iwn_poller_destroy(&poller);
  IW_TEST_ASSERT_TRUE(iwn_ws_client_destroy(ws));

finish:
  IW_TEST_ASSERT_EQUAL_FATAL(rc, 0);
  IW_TEST_ASSERT_EQUAL(cnt, 4);
}

int main(int argc, char *argv[]) {
  static const struct iw_test_case cases[] = {
    IW_TEST_CASE(test_ws_client),
  };
  iwlog_init();
  return iw_test_run(argc, argv, IW_TEST_SUITE("ws_client", cases, 0, 0));
}
