#include "iwtests.h"
#include "iwn_poller.h"
#include "iwn_wf.h"
#include "iwn_ws_server.h"
#include "iwn_tests_tls.h"

#include <iowow/basedefs.h>
#include <iowow/iwlog.h>
#include <iowow/iwconv.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>

enum {
  S_SESSION_INIT    = 0x01U,
  S_SESSION_DISPOSE = 0x02U,
};

static uint32_t state;
static struct iwn_poller *poller;
static struct iwn_wf_ctx *ctx;

static void _on_signal(int signo) {
  if (poller) {
    iwn_poller_shutdown_request(poller);
  }
}

static int _handle_root(struct iwn_wf_req *req, void *user_data) {
  return 0;
}

static bool _on_ws_echo(struct iwn_ws_sess *sess, const char *msg, size_t msg_len, uint8_t frame) {
  if (strcmp(msg, "disconnect") == 0) {
    return false;
  }

  IW_TEST_ASSERT_FATAL(sess && msg && msg_len);
  IW_TEST_ASSERT(sess->spec->user_data == ctx);
  fprintf(stderr, "message: %s\n", msg);
  char buf[64 + msg_len];
  int len = snprintf(buf, sizeof(buf), "echo: %s", msg);
  return iwn_ws_server_write(sess, buf, len);
}

static bool _on_ws_session_init(struct iwn_ws_sess *sess) {
  fprintf(stderr, "New client\n");
  state |= S_SESSION_INIT;
  IW_TEST_ASSERT_FATAL(sess);
  IW_TEST_ASSERT(sess->spec->user_data == ctx);
  return true;
}

static void _on_ws_session_dispose(struct iwn_ws_sess *sess) {
  state |= S_SESSION_DISPOSE;
  IW_TEST_ASSERT_FATAL(sess);
  IW_TEST_ASSERT(sess->spec->user_data == ctx);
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
  int port = 9292;
  int nthreads = 1;
  int oneshot = 1;
  const char *listen = "localhost";

  for (int i = 0; i < argc; ++i) {
    if (strcmp(argv[i], "--ssl") == 0) {
      ssl = true;
    } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
      port = iwatoi(argv[i + 1]);
    } else if (strcmp(argv[i], "--poll-threads") == 0 && i + 1 < argc) {
      nthreads = iwatoi(argv[i + 1]);
    } else if (strcmp(argv[i], "--poll-oneshot-events") == 0 && i + 1 < argc) {
      oneshot = iwatoi(argv[i + 1]);
    } else if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
      listen = argv[i + 1];
    }
  }

  // Create WF context
  RCC(rc, finish, iwn_wf_create(&(struct iwn_wf_route) {
    .handler = _handle_root
  }, &ctx));

  RCC(rc, finish, iwn_wf_route(iwn_ws_server_route_attach(&(struct iwn_wf_route) {
    .ctx = ctx,
    .pattern = "/ws"
  }, &(struct iwn_ws_handler_spec) {
    .handler = _on_ws_echo,
    .user_data = ctx,
    .on_session_init = _on_ws_session_init,
    .on_session_dispose = _on_ws_session_dispose,
  }), 0));

  // Start the server

  RCC(rc, finish, iwn_poller_create(nthreads, oneshot, &poller));

  struct iwn_wf_server_spec spec = {
    .listen = listen,
    .port = port,
    .poller = poller,
    .request_timeout_sec = -1,
    .request_timeout_keepalive_sec = -1,
  };

  if (ssl) {
    spec.ssl.tls_impl = iwn_test_tls_impl();
    spec.ssl.private_key = "./key.pem";
    spec.ssl.private_key_len = -1;
    spec.ssl.certs = "./cert.pem";
    spec.ssl.certs_len = -1;
  }

  RCC(rc, finish, iwn_wf_server(&spec, ctx));

#ifdef _WIN32
  RCC(rc, finish, iwn_poller_poll_in_thread(poller, "ws_server", 0));
#endif
  fprintf(stderr, "0542a108-ff0f-47ef-86e3-495fd898a8ee\n");
#ifdef _WIN32
  // Let the parent shut down the listener cleanly by closing its pipe.
  fgetc(stdin);
  iwn_poller_shutdown_request(poller);
  RCC(rc, finish, iwn_poller_join(poller));
#else
  iwn_poller_poll(poller);
#endif

finish:
  iwn_poller_destroy(&poller);
  IW_TEST_ASSERT(rc == 0);
  IW_TEST_ASSERT(state & S_SESSION_INIT);
  IW_TEST_ASSERT(state & S_SESSION_DISPOSE);
  return iw_test_failures() > 0 ? EXIT_FAILURE : EXIT_SUCCESS;
}
