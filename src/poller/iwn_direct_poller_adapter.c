#include "iwn_direct_poller_adapter.h"
#include "iwn_poller.h"
#include "iwn_poller_adapter.h"
#include "iwn_socket.h"

#include <iowow/basedefs.h>
#include <iowow/iwlog.h>

#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include <stdlib.h>
#include <errno.h>

struct pa {
  struct iwn_poller_adapter     b;
  iwn_on_poller_adapter_event   on_event;
  iwn_on_poller_adapter_dispose on_dispose;
};

static bool _has_pending_write_bytes(struct iwn_poller_adapter *a) {
  return false;
}

static iwrc _arm(struct iwn_poller_adapter *a, uint32_t events) {
  return iwn_poller_arm_events(a->poller, a->fd, events);
}

static ssize_t _pa_read(struct iwn_poller_adapter *a, uint8_t *buf, size_t len) {
#ifdef _WIN32
  return iwn_socket_recv(a->fd, buf, len, 0);
#else
  return read(a->fd, buf, len);
#endif
}

static ssize_t _pa_write(struct iwn_poller_adapter *a, const uint8_t *buf, size_t len) {
#ifdef _WIN32
  return iwn_socket_send(a->fd, buf, len, IWN_MSG_NOSIGNAL);
#else
#ifdef MSG_NOSIGNAL
  ssize_t n = send(a->fd, buf, len, MSG_NOSIGNAL);
  if (n != -1 || errno != ENOTSOCK) {
    return n;
  }
#endif
  return write(a->fd, buf, len);
#endif
}

static const char* _get_protocol_name(struct iwn_poller_adapter *a) {
  return 0;
}

IW_INLINE void _destroy(struct pa *a) {
  free(a);
}

static int64_t _on_ready(const struct iwn_poller_task *t, uint32_t events) {
  struct pa *a = t->user_data;
  return a->on_event((void*) a, a->b.user_data, events);
}

static void _on_dispose(const struct iwn_poller_task *t) {
  struct pa *a = t->user_data;
  a->on_dispose((void*) a, a->b.user_data);
  _destroy(a);
}

iwrc iwn_direct_poller_adapter(
  struct iwn_poller            *p,
  iwn_fd_t                      fd,
  iwn_on_poller_adapter_event   on_event,
  iwn_on_poller_adapter_dispose on_dispose,
  void                         *user_data,
  uint32_t                      events,
  uint32_t                      events_mod,
  long                          timeout_sec) {
  iwrc rc = 0;
  struct pa *a = calloc(1, sizeof(*a));
  if (!a) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
#if defined(SO_NOSIGPIPE)
  {
    // Apple platforms have no MSG_NOSIGNAL: suppress SIGPIPE on the socket.
    int one = 1;
    iwn_socket_setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
  }
#endif
  a->b.fd = fd;
  a->b.user_data = user_data;
  a->b.poller = p;
  a->b.read = _pa_read;
  a->b.write = _pa_write;
  a->b.arm = _arm;
  a->b.get_protocol_name = _get_protocol_name;
  a->b.has_pending_write_bytes = _has_pending_write_bytes;
  a->on_event = on_event;
  a->on_dispose = on_dispose;

  rc = iwn_poller_add(&(struct iwn_poller_task) {
    .fd = fd,
    .user_data = a,
    .on_ready = _on_ready,
    .on_dispose = _on_dispose,
    .timeout = timeout_sec,
    .poller = p,
    .events = events,
    .events_mod = events_mod
  });

  if (rc) {
    _destroy(a);
  }
  return rc;
}
