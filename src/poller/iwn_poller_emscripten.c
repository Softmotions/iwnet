// Single-threaded reactor. Browser timers run directly on the JS event loop.
// Node waits for socket readiness or the next deadline through Asyncify.
#include "iwn_poller.h"
#include "iwn_scheduler.h"

#include <iowow/basedefs.h>
#include <iowow/iwarr.h>
#include <iowow/iwhmap.h>
#include <iowow/iwlog.h>
#include <stdbool.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/types.h>
#ifdef IWN_EMSCRIPTEN_NODE
#include <emscripten/emscripten.h>
#include <emscripten/em_js.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <unistd.h>
#else
#include <emscripten/eventloop.h>
#endif

struct slot {
  struct iwn_poller_task task;
  int  refs;
  bool removed;
#ifdef IWN_EMSCRIPTEN_NODE
  struct slot *prev, *next;
  double       deadline;
  uint32_t     armed;
  bool running;
#else
  int timer;
#endif
};

struct iwn_poller {
  struct iwhmap *slots;
  struct iwulist hooks;
  int      sequence;
  unsigned depth; // Active callbacks may request destruction.
  bool     stop, destroying;
#ifdef IWN_EMSCRIPTEN_NODE
  int      ep, wake[2];
  uint32_t flags;
  struct slot *first;
  bool polling, waiting;
#else
  int handle;
#endif
};

static struct slot* _lookup(struct iwn_poller *p, int fd) {
  return p ? iwhmap_get_u32(p->slots, (uint32_t) fd) : 0;
}

static void _leave(struct iwn_poller *p) {
  if (--p->depth || !p->destroying || iwhmap_count(p->slots)) {
    return;
  }
  for (size_t i = 0; i < iwulist_length(&p->hooks); ++i) {
    iwn_poller_destroy_hook hook = *(iwn_poller_destroy_hook*) iwulist_get(&p->hooks, i);
    hook(p);
  }
  iwulist_destroy_keep(&p->hooks);
  iwhmap_destroy(p->slots);
#ifdef IWN_EMSCRIPTEN_NODE
  close(p->wake[0]);
  close(p->wake[1]);
  close(p->ep);
#endif
  free(p);
}

#ifdef IWN_EMSCRIPTEN_NODE

static void _cancel(struct slot *s) {
  if (!s->deadline) {
    return;
  }
  if (s->prev) {
    s->prev->next = s->next;
  } else {
    s->task.poller->first = s->next;
  }
  if (s->next) {
    s->next->prev = s->prev;
  }
  s->deadline = 0;
}

static void _reset(struct slot *s) {
  _cancel(s);
  if (s->task.timeout <= 0 || s->removed) {
    return;
  }
  s->deadline = emscripten_get_now() + s->task.timeout * ((s->task.events & IWN_POLLTIMEOUT) ? 1.0 : 1000.0);
  struct slot **pos = &s->task.poller->first;
  s->prev = 0;
  while (*pos && (*pos)->deadline <= s->deadline) {
    s->prev = *pos;
    pos = &s->prev->next;
  }
  s->next = *pos;
  if (s->next) {
    s->next->prev = s;
  }
  *pos = s;
  if (!s->prev) {
    iwn_poller_poke(s->task.poller);
  }
}

#else
static void _expired(void *arg);

static void _cancel(struct slot *s) {
  if (s->timer) {
    emscripten_clear_timeout(s->timer);
    s->timer = 0;
  }
}

static void _reset(struct slot *s) {
  _cancel(s);
  if (s->task.timeout > 0 && !s->removed) {
    double ms = s->task.timeout * ((s->task.events & IWN_POLLTIMEOUT) ? 1.0 : 1000.0);
    s->timer = emscripten_set_timeout(_expired, ms, s);
  }
}

#endif

static void _unref(struct slot *s) {
  if (--s->refs) {
    return;
  }
  struct iwn_poller_task *t = &s->task;
  struct iwn_poller *p = t->poller;
  ++p->depth;
  iwhmap_remove_u32(p->slots, (uint32_t) t->fd);
  if (!iwhmap_count(p->slots)) {
    iwn_poller_poke(p);
  }
  if (t->on_dispose) {
    t->on_dispose(t);
  }
#ifdef IWN_EMSCRIPTEN_NODE
  if (t->fd >= 0) {
    close(t->fd);
  }
#endif
  free(s);
  _leave(p);
}

void iwn_poller_remove(struct iwn_poller *p, iwn_fd_t fd) {
  struct slot *s = _lookup(p, fd);
  if (s && !s->removed) {
    s->removed = true;
    _cancel(s);
#ifdef IWN_EMSCRIPTEN_NODE
    if (fd >= 0) {
      epoll_ctl(p->ep, EPOLL_CTL_DEL, fd, 0);
    }
#endif
    _unref(s);
  }
}

static void _expired(void *arg) {
  struct slot *s = arg;
#ifndef IWN_EMSCRIPTEN_NODE
  s->timer = 0;
#endif
  ++s->refs;
  if ((s->task.events & IWN_POLLTIMEOUT) && s->task.on_ready) {
    s->task.on_ready(&s->task, IWN_POLLIN);
  }
  iwn_poller_remove(s->task.poller, s->task.fd);
  _unref(s);
}

iwrc iwn_poller_create_by_spec(const struct iwn_poller_spec *spec, struct iwn_poller **out) {
  if (!spec || !out) {
    return IW_ERROR_INVALID_ARGS;
  }
  *out = 0;
  struct iwn_poller *p = calloc(1, sizeof(*p));
  if (!p || !(p->slots = iwhmap_create_u32(0))) {
    free(p);
    return IW_ERROR_ALLOC;
  }
  p->hooks.usize = sizeof(iwn_poller_destroy_hook);
  p->sequence = -1;
#ifdef IWN_EMSCRIPTEN_NODE
  p->flags = spec->flags;
  p->ep = epoll_create1(EPOLL_CLOEXEC);
  p->wake[0] = -1;
  struct epoll_event ev = { .events = EPOLLIN, .data.fd = -1 };
  if (p->ep < 0 || pipe2(p->wake, O_NONBLOCK | O_CLOEXEC) || epoll_ctl(p->ep, EPOLL_CTL_ADD, p->wake[0], &ev)) {
    iwrc rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
    if (p->wake[0] >= 0) {
      close(p->wake[0]);
      close(p->wake[1]);
    }
    if (p->ep >= 0) {
      close(p->ep);
    }
    iwhmap_destroy(p->slots);
    free(p);
    return rc;
  }
#endif
  *out = p;
  return 0;
}

iwrc iwn_poller_create(int threads, int events, struct iwn_poller **out) {
  return iwn_poller_create_by_spec(&(struct iwn_poller_spec) { 0 }, out);
}

iwrc iwn_poller_add2(const struct iwn_poller_task *task, iwn_fd_t *out) {
  if (!task || !task->poller) {
    return IW_ERROR_INVALID_ARGS;
  }
  struct iwn_poller *p = task->poller;
  if (p->stop) {
    return IW_ERROR_INVALID_STATE;
  }
  int fd = task->fd;
  if (task->events & IWN_POLLTIMEOUT) {
    if (task->timeout < 1) {
      return IW_ERROR_INVALID_ARGS;
    }
    do {
      if (p->sequence == INT_MIN) {
        p->sequence = -1;
      }
      fd = --p->sequence;
    } while (_lookup(p, fd));
#ifndef IWN_EMSCRIPTEN_NODE
  } else if (fd == -1 && out && !task->events) {
    do {
      p->handle = p->handle == INT_MAX ? 1 : p->handle + 1;
      fd = p->handle;
    } while (_lookup(p, fd));
#endif
  } else if (fd < 0 || _lookup(p, fd)) {
    return IW_ERROR_INVALID_ARGS;
  }
#ifndef IWN_EMSCRIPTEN_NODE
  if (!(task->events & IWN_POLLTIMEOUT) && task->events) {
    return IW_ERROR_NOT_IMPLEMENTED;
  }
#endif
  struct slot *s = calloc(1, sizeof(*s));
  if (!s) {
    return IW_ERROR_ALLOC;
  }
  s->task = *task;
  s->task.fd = fd;
  s->refs = 1;
  iwrc rc = iwhmap_put_u32(p->slots, (uint32_t) fd, s);
#ifdef IWN_EMSCRIPTEN_NODE
  if (!rc && fd >= 0) {
    struct epoll_event ev = { .events = task->events | task->events_mod, .data.fd = fd };
    if (epoll_ctl(p->ep, EPOLL_CTL_ADD, fd, &ev)) {
      rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
      iwhmap_remove_u32(p->slots, (uint32_t) fd);
    }
  }
#endif
  if (rc) {
    free(s);
    return rc;
  }
  _reset(s);
  if (out) {
    *out = fd;
  }
  return 0;
}

iwrc iwn_poller_add(const struct iwn_poller_task *task) {
  return iwn_poller_add2(task, 0);
}

bool iwn_poller_fd_is_managed(struct iwn_poller *p, iwn_fd_t fd) {
  struct slot *s = _lookup(p, fd);
  return s && !s->removed;
}

bool iwn_poller_fd_ref(struct iwn_poller *p, iwn_fd_t fd, int refs) {
  struct slot *s = _lookup(p, fd);
  if (!s || (s->removed && refs >= 0) || refs > INT_MAX - s->refs || refs < -s->refs) {
    return false;
  }
  if (refs == -s->refs) {
    s->refs = 1;
    if (s->removed) {
      _unref(s);
    } else {
      iwn_poller_remove(p, fd);
    }
  } else {
    s->refs += refs;
  }
  return true;
}

bool iwn_poller_probe(struct iwn_poller *p, iwn_fd_t fd, iwn_poller_probe_fn fn, void *arg) {
  struct slot *s = _lookup(p, fd);
  if (!s || s->removed || !fn) {
    return false;
  }
  ++s->refs;
  fn(p, s->task.user_data, arg);
  _unref(s);
  return true;
}

void iwn_poller_set_timeout(struct iwn_poller *p, iwn_fd_t fd, long seconds) {
  struct slot *s = _lookup(p, fd);
  if (s && fd >= 0 && !s->removed) {
    s->task.timeout = seconds;
    _reset(s);
  }
}

iwrc iwn_poller_arm_events(struct iwn_poller *p, iwn_fd_t fd, uint32_t events) {
#ifdef IWN_EMSCRIPTEN_NODE
  struct slot *s = _lookup(p, fd);
  if (!s || s->removed || fd < 0) {
    return IW_ERROR_INVALID_STATE;
  }
  if (s->running) {
    s->armed |= events;
    return 0;
  }
  struct epoll_event ev = { .events = events | s->task.events_mod, .data.fd = fd };
  return epoll_ctl(p->ep, EPOLL_CTL_MOD, fd, &ev) ? iwrc_set_errno(IW_ERROR_IO_ERRNO, errno) : 0;
#else
  return IW_ERROR_NOT_IMPLEMENTED;
#endif
}

uint32_t iwn_poller_armed_events(struct iwn_poller *p, iwn_fd_t fd) {
#ifdef IWN_EMSCRIPTEN_NODE
  struct slot *s = _lookup(p, fd);
  return s ? s->armed : 0;
#else
  return 0;
#endif
}

static void _shutdown(struct iwn_poller *p) {
  if (p->stop) {
    return;
  }
  p->stop = true;
  iwn_poller_poke(p);
  // Disposal callbacks may remove other slots.
  struct iwhmap_iter iter;
  iwhmap_iter_init(p->slots, &iter);
  while (iwhmap_iter_next(&iter)) {
    const struct slot *s = iter.val;
    if (!s->removed) {
      iwn_poller_remove(p, s->task.fd);
      iwhmap_iter_init(p->slots, &iter);
    }
  }
}

void iwn_poller_shutdown_request(struct iwn_poller *p) {
  if (p && !p->stop) {
    ++p->depth;
    _shutdown(p);
    _leave(p);
  }
}

void iwn_poller_destroy(struct iwn_poller **pp) {
  if (pp && *pp) {
    struct iwn_poller *p = *pp;
    *pp = 0;
    if (!p->destroying) {
      ++p->depth;
      p->destroying = true;
      _shutdown(p);
      _leave(p);
    }
  }
}

void iwn_poller_poll(struct iwn_poller *p) {
#ifdef IWN_EMSCRIPTEN_NODE
  if (!p || p->polling || p->destroying) {
    return;
  }
  ++p->depth;
  p->polling = true;
  while (!p->stop && (iwhmap_count(p->slots) || (p->flags & IWN_POLLER_POLL_NO_FDS))) {
    int timeout = -1;
    if (p->first) {
      double left = p->first->deadline - emscripten_get_now();
      if (left <= 0) {
        struct slot *s = p->first;
        p->first = s->next;
        if (p->first) {
          p->first->prev = 0;
        }
        s->deadline = 0;
        _expired(s);
        continue;
      }
      timeout = left >= INT_MAX ? INT_MAX : (int) left + 1;
    }
    // Consume a single event so callbacks can safely recycle other descriptors.
    struct epoll_event ev;
    p->waiting = true;
    int n = epoll_wait(p->ep, &ev, 1, timeout);
    p->waiting = false;
    if (n < 0 && errno != EINTR) {
      iwlog_ecode_error3(iwrc_set_errno(IW_ERROR_IO_ERRNO, errno));
      _shutdown(p);
      break;
    }
    if (n < 1) {
      continue;
    }
    if (ev.data.fd == -1) {
      char byte;
      if (read(p->wake[0], &byte, 1) != 1) {
        _shutdown(p);
      }
      continue;
    }
    struct slot *s = _lookup(p, ev.data.fd);
    if (!s || s->removed) {
      continue;
    }
    ++s->refs;
    s->running = true;
    uint32_t events = ev.events & (IWN_POLLIN | IWN_POLLOUT);
    int64_t next = events && s->task.on_ready ? s->task.on_ready(&s->task, events) : 0;
    s->running = false;
    if (!s->removed) {
      uint32_t arm = (next ? (uint32_t) next : s->task.events) | s->armed;
      s->armed = 0;
      if (  next < 0 || (ev.events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP))
         || iwn_poller_arm_events(p, ev.data.fd, arm)) {
        iwn_poller_remove(p, ev.data.fd);
      } else {
        _reset(s);
      }
    }
    _unref(s);
  }
  p->polling = false;
  _leave(p);
#endif
}

iwrc iwn_poller_task(struct iwn_poller *p, void (*fn)(void*), void *arg) {
  if (!fn) {
    return IW_ERROR_INVALID_ARGS;
  }
  return iwn_schedule(&(struct iwn_scheduler_spec) {
    .poller = p, .timeout_ms = 1, .on_dispose = fn, .user_data = arg
  });
}

bool iwn_poller_alive(struct iwn_poller *p) {
  return p && !p->stop;
}

void iwn_poller_flags_set(struct iwn_poller *p, uint32_t flags) {
#ifdef IWN_EMSCRIPTEN_NODE
  p->flags = flags;
#endif
}

iwrc iwn_poller_add_destroy_hook(struct iwn_poller *p, iwn_poller_destroy_hook hook) {
  return p && hook && !p->destroying ? iwulist_push(&p->hooks, &hook) : IW_ERROR_INVALID_ARGS;
}

void iwn_poller_poke(struct iwn_poller *p) {
#ifdef IWN_EMSCRIPTEN_NODE
  // JS callbacks can change the next deadline during an Asyncify wait.
  if (p && p->waiting && write(p->wake[1], "w", 1) == 1) {
    p->waiting = false;
  }
#endif
}

iwrc iwn_poller_poll_in_thread(struct iwn_poller *p, const char *name, pthread_t *thread) {
  return IW_ERROR_NOT_IMPLEMENTED;
}

iwrc iwn_poller_join(struct iwn_poller *p) {
  return 0;
}
