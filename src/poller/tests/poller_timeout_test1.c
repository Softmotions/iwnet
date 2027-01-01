// Check the inactivity deadline and verify that a Windows timer keeps the
// same signed, pointer-sized identity in the poller and its callback.
#include "iwtests.h"
#include "iwn_utils.h"
#include "iwn_poller.h"

#include <iowow/iwlog.h>
#include <iowow/iwp.h>

#include <unistd.h>
#include <errno.h>
#if defined(_WIN32)
#include "iwn_socket.h"
#endif

static iwn_fd_t fds[2] = { -1, -1 };
static struct iwn_poller *poller;

#ifdef _WIN32

static int64_t _timer_ready(const struct iwn_poller_task *task, uint32_t events) {
  *(iwn_fd_t*) task->user_data = task->fd;
  return -1;
}

static void test_timer_identity(void) {
  iwn_fd_t id = -1, seen = -1;
  struct iwn_poller *p;
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_poller_create(1, 1, &p), 0);
  iwrc rc = iwn_poller_add2(&(struct iwn_poller_task) {
    .poller = p,
    .events = IWN_POLLTIMEOUT,
    .on_ready = _timer_ready,
    .user_data = &seen,
    .timeout = 5,
  }, &id);
  IW_TEST_ASSERT_EQUAL_FATAL(rc, 0);
  IW_TEST_ASSERT(id < -1);
  iwn_poller_poll(p);
  iwn_poller_destroy(&p);
  IW_TEST_ASSERT_EQUAL(seen, id);
}

#endif

static void test_poll_timeout(void) {
  iwrc rc = 0;
  int64_t ts1 = 0, ts2 = 0;

  RCC(rc, finish, iwlog_init());
  RCC(rc, finish, iwn_poller_create(1, 1, &poller));

#if defined(_WIN32)
  RCN(finish, fds[0] = iwn_socket_new(AF_INET, SOCK_STREAM, IPPROTO_TCP));
#else
  RCN(finish, pipe(fds));
#endif
  RCC(rc, finish, iwn_poller_add(&(struct iwn_poller_task) {
    .poller = poller,
    .fd = fds[0],
    .events = IWN_POLLIN,
    .timeout = 2,
  }));

  RCC(rc, finish, iwn_ts(&ts1));
  iwn_poller_poll(poller);
  RCC(rc, finish, iwn_ts(&ts2));

  IW_TEST_ASSERT(ts2 - ts1 < 2100);
  IW_TEST_ASSERT(ts2 - ts1 >= 2000);

finish:
  IW_TEST_ASSERT_EQUAL_FATAL(rc, 0);
}

static void suite_cleanup(void) {
  if (fds[1] > -1) {
#if defined(_WIN32)
    iwn_socket_close(fds[1]);
#else
    close(fds[1]);
#endif
  }
  iwn_poller_destroy(&poller);
}

int main(int argc, char *argv[]) {
  static const struct iw_test_case cases[] = {
    IW_TEST_CASE(test_poll_timeout),
#ifdef _WIN32
    IW_TEST_CASE(test_timer_identity),
#endif
  };
  return iw_test_run(argc, argv, IW_TEST_SUITE("poller_timeout", cases, 0, suite_cleanup));
}
