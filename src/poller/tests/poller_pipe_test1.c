// Exercise edge-triggered pipe readiness and pass a byte through both ends
// of the direct adapter. POSIX pipes require read/write instead of recv/send.
// Reuse a descriptor inside a dispose callback to check cleanup ownership.
#include "iwtests.h"
#include "iwn_poller_adapter.h"
#include "iwn_poller.h"
#include "iwn_direct_poller_adapter.h"

#include <iowow/basedefs.h>
#include <iowow/iwlog.h>

#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <fcntl.h>

static int fds[2] = { -1, -1 };
static struct iwn_poller *poller;

static iwrc _make_non_blocking(int fd) {
  int rci, flags;
  while ((flags = fcntl(fd, F_GETFL, 0)) == -1 && errno == EINTR) ;
  if (flags == -1) {
    return iwrc_set_errno(IW_ERROR_ERRNO, errno);
  }
  while ((rci = fcntl(fd, F_SETFL, flags | O_NONBLOCK)) == -1 && errno == EINTR) ;
  if (rci == -1) {
    return iwrc_set_errno(IW_ERROR_ERRNO, errno);
  }
  return 0;
}

static int64_t _on_ready_write(const struct iwn_poller_task *t, uint32_t events) {
  write(t->fd, "test", sizeof("test"));
  return 0;
}

static int64_t _on_ready_read(const struct iwn_poller_task *t, uint32_t events) {
  char buf[sizeof("test")];
  int rci = read(t->fd, buf, sizeof(buf));
  IW_TEST_ASSERT_EQUAL(rci, (int) sizeof(buf));
  IW_TEST_ASSERT_EQUAL(strncmp(buf, "test", sizeof(buf)), 0);
  rci = read(t->fd, buf, sizeof(buf));
  IW_TEST_ASSERT_EQUAL(rci, -1);
  IW_TEST_ASSERT_EQUAL(errno, EAGAIN);
  iwn_poller_shutdown_request(poller);
  return 0;
}

static void test_pipe_et(void) {
  iwrc rc = 0;

  IW_TEST_ASSERT_EQUAL_FATAL(pipe(fds), 0);
  RCC(rc, finish, _make_non_blocking(fds[0]));
  RCC(rc, finish, _make_non_blocking(fds[1]));
  RCC(rc, finish, iwn_poller_create(2, 1, &poller));

  RCC(rc, finish, iwn_poller_add(&(struct iwn_poller_task) {
    .fd = fds[1],     // write
    .on_ready = _on_ready_write,
    .events_mod = IWN_POLLET,
    .poller = poller
  }));

  RCC(rc, finish, iwn_poller_add(&(struct iwn_poller_task) {
    .fd = fds[0],     // read
    .on_ready = _on_ready_read,
    .events = IWN_POLLIN,
    .events_mod = IWN_POLLET,
    .poller = poller
  }));

  RCC(rc, finish, iwn_poller_arm_events(poller, fds[1], IWN_POLLOUT));

  iwn_poller_poll(poller);

finish:
  IW_TEST_ASSERT_EQUAL_FATAL(rc, 0);
}

static int64_t _adapter_write(struct iwn_poller_adapter *pa, void *data, uint32_t events) {
  const uint8_t c = 'A';
  IW_TEST_ASSERT_EQUAL(pa->write(pa, &c, 1), 1);
  return IWN_POLLET;
}

static int64_t _adapter_read(struct iwn_poller_adapter *pa, void *data, uint32_t events) {
  uint8_t c = 0;
  IW_TEST_ASSERT_EQUAL(pa->read(pa, &c, 1), 1);
  *(bool*) data = c == 'A';
  iwn_poller_shutdown_request(pa->poller);
  return -1;
}

static void _adapter_dispose(struct iwn_poller_adapter *pa, void *data) {
}

static void test_pipe_adapter(void) {
  struct iwn_poller *p;
  int ends[2];
  bool received = false;
  IW_TEST_ASSERT_EQUAL_FATAL(pipe(ends), 0);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_poller_create(1, 1, &p), 0);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_direct_poller_adapter(p, ends[0], _adapter_read, _adapter_dispose,
                                                       &received, IWN_POLLIN, IWN_POLLET, 2), 0);
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_direct_poller_adapter(p, ends[1], _adapter_write, _adapter_dispose,
                                                       0, IWN_POLLOUT, IWN_POLLET, 2), 0);
  iwn_poller_poll(p);
  iwn_poller_destroy(&p);
  IW_TEST_ASSERT(received);
}

static void _reuse_peer_fd(const struct iwn_poller_task *task) {
  int *pair = task->user_data;
  int other = task->fd == pair[0] ? pair[1] : pair[0];
  if (pair[2] == -1) {
    pair[2] = other;
    iwn_poller_remove(task->poller, other);
    IW_TEST_ASSERT_EQUAL(dup2(task->fd, other), other);
  }
}

static void test_dispose_reused_fd(void) {
  struct iwn_poller *p = 0;
  int pair[3] = { -1, -1, -1 };
  IW_TEST_ASSERT_EQUAL_FATAL(iwn_poller_create(1, 1, &p), 0);
  IW_TEST_ASSERT_EQUAL_FATAL(pipe(pair), 0);
  for (int i = 0; i < 2; ++i) {
    IW_TEST_ASSERT_EQUAL_FATAL(iwn_poller_add(&(struct iwn_poller_task) {
      .poller = p, .fd = pair[i], .events = i ? IWN_POLLOUT : IWN_POLLIN,
      .on_dispose = _reuse_peer_fd, .user_data = pair,
    }), 0);
  }
  iwn_poller_destroy(&p);
  IW_TEST_ASSERT_EQUAL(close(pair[2]), 0);
}

static void suite_cleanup(void) {
  iwn_poller_destroy(&poller);
  if (fds[0] > -1) {
    close(fds[0]);
  }
  if (fds[1] > -1) {
    close(fds[1]);
  }
}

int main(int argc, char *argv[]) {
  static const struct iw_test_case cases[] = {
    IW_TEST_CASE(test_pipe_et),
    IW_TEST_CASE(test_pipe_adapter),
    IW_TEST_CASE(test_dispose_reused_fd),
  };
  iwlog_init();
  return iw_test_run(argc, argv, IW_TEST_SUITE("poller_pipe", cases, 0, suite_cleanup));
}
