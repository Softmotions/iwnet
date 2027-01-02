#include "iwn_poller.h"

#if defined(_WIN32)
#include "iwn_socket.h"
#endif

#include <iowow/basedefs.h>
#include <iowow/iwlog.h>
#include <iowow/iwp.h>
#include <iowow/iwtp.h>
#include <iowow/iwhmap.h>
#include <iowow/iwth.h>
#include <iowow/iwarr.h>

#include <stdint.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <errno.h>
#include <stdatomic.h>
#include <time.h>
#include <limits.h>
#include <string.h>

#if defined(IWN_WIN32)
// winsock2.h is included by iwn_socket.h
#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#endif

#if defined(IWN_KQUEUE)
#include <sys/event.h>
#ifndef NOTE_MSECONDS
#define NOTE_MSECONDS 0
#endif
#elif defined(IWN_EPOLL)
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <sys/eventfd.h>
#endif

enum {
  SLOT_REMOVE_PENDING = 0x01U,
  SLOT_REMOVED        = 0x02U,
  SLOT_PROCESSING     = 0x04U,
  SLOT_UNSUBSCRIBED   = 0x08U,
};

enum {
  REF_SET_LOCKED = 0x01U,
  REF_LOCKED     = 0x02U,
};

struct iwn_poller {
  int fd;
#ifdef IWN_EPOLL
  int event_fd;        ///< fd to signal internal changes on poller.
  int timer_fd;        ///< fd to set up timeouts
#endif

#if defined(IWN_KQUEUE) || defined(IWN_WIN32)
  int identity_seq;
#endif
#if defined(IWN_WIN32)
  uint64_t registration_seq;
  iwn_fd_t wakeup_r;           ///< Internal wakeup socket (read side)
  iwn_fd_t wakeup_w;           ///< Internal wakeup socket (write side)
#endif

  int fds_count;              ///< Numbver of active file descriptors
  int max_poll_events;        ///< Max wait epoll_wait fd events at once

  atomic_long timeout_next; ///< Next timeout check

  struct iwtp   *tp;
  struct iwhmap *slots;
  char *thread_name;

  struct iwulist destroy_hooks; // void (*hook)(struct iwn_poller*)

  pthread_mutex_t    mtx;
  pthread_barrier_t  _barrier_poll; ///< Poll-in-thread barrier
  pthread_barrier_t *barrier_poll;
  pthread_t poll_thread;          ///< Thread created by iwn_poller_poll_in_thread()
  bool      poll_thread_valid;    ///< `poll_thread` is joinable
  uint32_t  flags;                ///< Poller mode flags. See iwn_poller_flags_set()

  atomic_bool stop;
};

struct poller_slot {
  iwn_fd_t fd;                                                   ///< File descriptor beeng polled
  void    *user_data;                                            ///< Arbitrary user data associated with poller_task
  int64_t  (*on_ready)(const struct iwn_poller_task*, uint32_t); ///< On fd event ready
  void     (*on_dispose)(const struct iwn_poller_task*);         ///< On destroy handler
  uint32_t events;                                               ///< Default epoll monitoring events
  uint32_t events_mod;
  long     timeout;                                      ///< Optional slot timeout
  struct iwn_poller *poller;                             ///< Poller

  int      refs;
  uint32_t events_processing;
  uint32_t events_update;
  uint32_t events_armed;
  uint32_t flags;
  atomic_long timeout_limit;           ///< Limit in seconds for use with time function.

  struct poller_slot *next;
  bool destroy_cas;
  bool abort;
#if defined(IWN_WIN32)
  uint64_t registration;
  uint32_t win_mon_events;     ///< Socket events currently monitored by the poll loop
  int64_t  win_deadline_ms;    ///< Monotonic deadline (ms) or INT64_MAX if none
#endif
};

#if defined(IWN_WIN32)

IW_INLINE int64_t _time_ms(void) {
  return (int64_t) GetTickCount64();
}

IW_INLINE int64_t _win_deadline(long seconds) {
  return seconds > 0 ? _time_ms() + (int64_t) seconds * 1000 + 10 : INT64_MAX;
}

#else

IW_INLINE time_t _time_sec() {
  struct timespec t;
#if defined(__linux__)
  clock_gettime(CLOCK_MONOTONIC_COARSE, &t);
#elif defined(__APPLE__)
  clock_gettime(CLOCK_MONOTONIC, &t);
#else
  clock_gettime(CLOCK_MONOTONIC_FAST, &t);
#endif
  return t.tv_sec;
}

#endif

#if defined(IWN_WIN32)
static inline struct iwhmap* _slots_map_create(void) {
  return iwhmap_create_u64(0);
}

static inline iwrc _slots_map_put(struct iwhmap *m, iwn_fd_t fd, void *val) {
  return iwhmap_put_u64(m, (uint64_t) (uintptr_t) fd, val);
}

static inline void* _slots_map_get(struct iwhmap *m, iwn_fd_t fd) {
  return iwhmap_get_u64(m, (uint64_t) (uintptr_t) fd);
}

static inline bool _slots_map_remove(struct iwhmap *m, iwn_fd_t fd) {
  return iwhmap_remove_u64(m, (uint64_t) (uintptr_t) fd);
}

#else
static inline struct iwhmap* _slots_map_create(void) {
  return iwhmap_create_u32(0);
}

static inline iwrc _slots_map_put(struct iwhmap *m, iwn_fd_t fd, void *val) {
  return iwhmap_put_u32(m, (uint32_t) fd, val);
}

static inline void* _slots_map_get(struct iwhmap *m, iwn_fd_t fd) {
  return iwhmap_get_u32(m, (uint32_t) fd);
}

static inline bool _slots_map_remove(struct iwhmap *m, iwn_fd_t fd) {
  return iwhmap_remove_u32(m, (uint32_t) fd);
}

#endif

static void _slot_destroy(struct poller_slot *s) {
  if (__sync_bool_compare_and_swap(&s->destroy_cas, false, true)) {  // Avoid recursion
    if (s->on_dispose) {
      s->on_dispose((void*) s);
    }
    if (s->fd > -1) {
#if defined(IWN_WIN32)
      if (!(s->events & IWN_POLLTIMEOUT)) {
        iwn_socket_shutdown(s->fd, SHUT_RDWR);
        iwn_socket_close(s->fd);
      }
#else
      shutdown(s->fd, SHUT_RDWR);
      close(s->fd);
#endif
    }
    free(s);
  }
}

#ifdef IWN_KQUEUE

IW_INLINE unsigned short _events_to_kflags(uint32_t events) {
  unsigned short action = EV_ENABLE;
  if (events & IWN_POLLET) {
    action |= EV_CLEAR;
  }
  if (events & IWN_POLLONESHOT) {
    action |= EV_ONESHOT;
  }
  return action;
}

IW_INLINE void _rw_fd_unsubscribe(struct poller_slot *s) {
  if (!(s->flags & SLOT_UNSUBSCRIBED)) {
    s->flags |= SLOT_UNSUBSCRIBED;
    struct kevent ev[] = {
      { s->fd, EVFILT_READ, EV_DELETE },
      { s->fd, EVFILT_WRITE, EV_DELETE },
    };
    kevent(s->poller->fd, ev, sizeof(ev) / sizeof(ev[0]), 0, 0, 0);
  }
}

IW_INLINE void _service_fds_unsubcribe(struct iwn_poller *p) {
  if (p->fd > -1) {
    struct kevent ev = {
      p->fd, EVFILT_TIMER, EV_DELETE
    };
    kevent(p->fd, &ev, 1, 0, 0, 0);
  }
}

#elif defined(IWN_EPOLL)

IW_INLINE void _rw_fd_unsubscribe(struct poller_slot *s) {
  if (!(s->flags & SLOT_UNSUBSCRIBED)) {
    s->flags |= SLOT_UNSUBSCRIBED;
    epoll_ctl(s->poller->fd, EPOLL_CTL_DEL, s->fd, 0);
  }
}

#elif defined(IWN_WIN32)

IW_INLINE void _rw_fd_unsubscribe(struct poller_slot *s) {
  if (!(s->flags & SLOT_UNSUBSCRIBED)) {
    s->flags |= SLOT_UNSUBSCRIBED;
  }
}

#endif

static bool _slot_unref(struct poller_slot *s, uint8_t flags) {
  struct iwn_poller *p = s->poller;
  if (!(flags & REF_LOCKED)) {
    pthread_mutex_lock(&p->mtx);
  }
  if (s->flags & SLOT_REMOVED) {
    pthread_mutex_unlock(&p->mtx);
    return false;
  }
  --s->refs;
  bool destroy = s->refs == 0;
  if (destroy) {
    s->flags |= SLOT_REMOVED;
    _rw_fd_unsubscribe(s);
    if (_slots_map_remove(p->slots, s->fd)) {
      --p->fds_count;
#if defined(IWN_EPOLL)
      if (p->fds_count < 3 && !(p->flags & IWN_POLLER_POLL_NO_FDS)) {
#elif defined(IWN_KQUEUE) || defined(IWN_WIN32)
      if (p->fds_count < 1 && !(p->flags & IWN_POLLER_POLL_NO_FDS)) {
#endif
        iwn_poller_shutdown_request(p);
      }
    }
  }
  if (!(flags & (REF_SET_LOCKED | REF_LOCKED))) {
    pthread_mutex_unlock(&p->mtx);
  }
  if (destroy && !(flags & (REF_SET_LOCKED | REF_LOCKED))) {
    _slot_destroy(s);
  }
  return destroy;
}

/// The slot map takes the initial reference on successful registration.
static iwrc _slot_register(struct poller_slot *s) {
  struct iwn_poller *p = s->poller;
  s->refs = 1;
  pthread_mutex_lock(&p->mtx);
  if (_slots_map_get(p->slots, s->fd)) {
    pthread_mutex_unlock(&p->mtx);
    iwlog_error("FD: %lld is managed already, poller: %lld", (long long) s->fd, (long long) p->fd);
    return IW_ERROR_INVALID_STATE;
  }
  iwrc rc = _slots_map_put(p->slots, s->fd, s);
  if (!rc) {
    ++p->fds_count;
#if defined(IWN_WIN32)
    s->registration = ++p->registration_seq;
#endif
  }
  pthread_mutex_unlock(&p->mtx);
  return rc;
}

static struct poller_slot* _slot_ref_id(struct iwn_poller *p, iwn_fd_t fd, uint8_t flags) {
  struct poller_slot *s;
  if (!(flags & REF_LOCKED)) {
    pthread_mutex_lock(&p->mtx);
  }
  s = _slots_map_get(p->slots, fd);
  if (s) {
    if (s->flags & (SLOT_REMOVED | SLOT_REMOVE_PENDING)) {
      s = 0;
    } else {
      ++s->refs;
    }
  }
  if (!(flags & (REF_SET_LOCKED | REF_LOCKED))) {
    pthread_mutex_unlock(&p->mtx);
  }
  return s;
}

IW_INLINE struct poller_slot* _slot_peek_leave_locked(struct iwn_poller *p, iwn_fd_t fd) {
  pthread_mutex_lock(&p->mtx);
  return _slots_map_get(p->slots, fd);
}

static void _slot_remove_unref(struct iwn_poller *p, iwn_fd_t fd) {
  struct poller_slot *s = _slot_peek_leave_locked(p, fd);
  if (!s) {
    pthread_mutex_unlock(&p->mtx);
    return;
  }
  // Release the caller's reference even if removal was requested meanwhile.
  bool pending = s->flags & SLOT_REMOVE_PENDING;
  s->flags |= SLOT_REMOVE_PENDING;
  bool destroy = _slot_unref(s, REF_LOCKED);
  if (!pending && !destroy) {
    destroy = _slot_unref(s, REF_LOCKED);
  }
  pthread_mutex_unlock(&p->mtx);
  if (destroy) {
    _slot_destroy(s);
  }
  return;
}

void iwn_poller_remove(struct iwn_poller *p, iwn_fd_t fd) {
  if (!p) {
    return;
  }
  struct poller_slot *s = _slot_peek_leave_locked(p, fd);
  if (!s) {
    pthread_mutex_unlock(&p->mtx);
    if (fd > -1) {
#if defined(IWN_WIN32)
      iwn_socket_close(fd);
#else
      close(fd);
#endif
    }
    return;
  }
  if (s->flags & SLOT_REMOVE_PENDING) {
    pthread_mutex_unlock(&p->mtx);
    return;
  }
  s->flags |= SLOT_REMOVE_PENDING;
  _rw_fd_unsubscribe(s);
  bool destroy = _slot_unref(s, REF_LOCKED);
  pthread_mutex_unlock(&p->mtx);
  if (destroy) {
    _slot_destroy(s);
  }
}

static void _poller_cleanup(struct iwn_poller *p) {
  iwn_fd_t *fds;
  int i;
  iwn_fd_t buf[1024];
  struct iwhmap_iter iter;

  pthread_mutex_lock(&p->mtx);
  uint32_t sz = iwhmap_count(p->slots);
  if (sz <= sizeof(buf) / sizeof(buf[0])) {
    fds = buf;
  } else {
    fds = calloc(sz, sizeof(*fds));
    if (!fds) {
      pthread_mutex_unlock(&p->mtx);
      return;
    }
  }
  iwhmap_iter_init(p->slots, &iter);
  for (i = 0; iwhmap_iter_next(&iter); ++i) {
    fds[i] = ((struct poller_slot*) iter.val)->fd;
  }
  pthread_mutex_unlock(&p->mtx);

  while (--i >= 0) {
    // A worker may have removed the slot since the snapshot.
    if (_slot_ref_id(p, fds[i], 0)) {
      _slot_remove_unref(p, fds[i]);
    }
  }

  if (fds != buf) {
    free(fds);
  }
}

static void _destroy(struct iwn_poller *p) {
  if (p) {
    iwn_poller_shutdown_request(p);
    if (p->poll_thread_valid && !pthread_equal(p->poll_thread, pthread_self())) {
      // The poll thread must be stopped first: it schedules event tasks into
      // the thread pool and could enqueue a task into an already shut down
      // pool (leaking the task and the connection it references). It also runs
      // its own cleanup iteration, so the slot map must not be freed while it
      // is still alive.
      pthread_join(p->poll_thread, 0);
      p->poll_thread_valid = false;
    }
    // The start barrier is destroyed only after the poll thread is joined:
    // destroying it while a waiter is still returning is undefined and was a
    // data race in `iwn_poller_poll_in_thread()`.
    if (p->barrier_poll) {
      pthread_barrier_destroy(p->barrier_poll);
      p->barrier_poll = 0;
    }
    iwtp_shutdown(&p->tp, true);
    _poller_cleanup(p);

#if defined(IWN_EPOLL)
    if (p->fd > -1) {
      close(p->fd);
    }
    if (p->timer_fd > -1) {
      close(p->timer_fd);
    }
    if (p->event_fd > -1) {
      close(p->event_fd);
    }
#elif defined(IWN_KQUEUE)
    _service_fds_unsubcribe(p);
#elif defined(IWN_WIN32)
    if (p->wakeup_r > -1) {
      iwn_socket_close(p->wakeup_r);
    }
    if (p->wakeup_w > -1) {
      iwn_socket_close(p->wakeup_w);
    }
#endif

    for (int i = 0, l = iwulist_length(&p->destroy_hooks); i < l; ++i) {
      iwn_poller_destroy_hook h = *(iwn_poller_destroy_hook*) iwulist_get(&p->destroy_hooks, i);
      h(p);
    }

    iwulist_destroy_keep(&p->destroy_hooks);
    iwhmap_destroy(p->slots);
    pthread_mutex_destroy(&p->mtx);
    free(p);
  }
}

#if !defined(IWN_WIN32)

static void _timer_arm_locked(struct iwn_poller *p, time_t limit, time_t now) {
  // A zero interval would disarm timerfd.
  time_t delay = limit > now ? limit - now : 1;
  p->timeout_next = now + delay;
#if defined(IWN_EPOLL)
  {
    struct itimerspec next = { { 0, 0 }, { delay, 0 } };
    timerfd_settime(p->timer_fd, 0, &next, 0);
  }
#elif defined(IWN_KQUEUE)
  {
    struct kevent ev = {
      .ident = p->fd,
      .filter = EVFILT_TIMER,
      .flags = EV_ADD | EV_ENABLE | EV_CLEAR | EV_ONESHOT,
      .fflags = NOTE_SECONDS,
      .data = delay,
    };
    if (kevent(p->fd, &ev, 1, 0, 0, 0) == -1) {
      iwrc rc = iwrc_set_errno(IW_ERROR_ERRNO, errno);
      iwlog_ecode_error3(rc);
    }
  }
#endif
}

static void _timer_ready(struct iwn_poller *p) {
  struct iwhmap_iter iter;
  struct poller_slot *h = 0;
  pthread_mutex_lock(&p->mtx);
  time_t now = _time_sec();
  time_t next = now + 24L * 60 * 60;
  iwhmap_iter_init(p->slots, &iter);
  while (iwhmap_iter_next(&iter)) {
    struct poller_slot *s = (struct poller_slot*) iter.val;
    if (!(s->flags & (SLOT_REMOVED | SLOT_REMOVE_PENDING | SLOT_PROCESSING))) {
      if (s->timeout_limit <= now) {
        ++s->refs;
        s->timeout_limit = INT_MAX;
        s->next = h;
        h = s;
      } else if (s->timeout_limit < next) {
        next = s->timeout_limit;
      }
    }
  }
  _timer_arm_locked(p, next, now);
  pthread_mutex_unlock(&p->mtx);

  while (h) {
    struct poller_slot *n = h->next;
    _slot_remove_unref(p, h->fd);
    h = n;
  }
}

static int64_t _timer_ready_fd(const struct iwn_poller_task *t, uint32_t events) {
  uint64_t buf;
  while (read(t->fd, &buf, sizeof(buf)) != -1) ;
  _timer_ready(t->poller);
  return 0;
}

IW_INLINE void _timer_check(struct iwn_poller *p, time_t time_limit) {
  long timeout_next = p->timeout_next;
  if (time_limit < timeout_next || timeout_next == 0) {
    // A worker can rearm its slot in the same second as the previous check.
    pthread_mutex_lock(&p->mtx);
    if (!p->timeout_next || time_limit < p->timeout_next) {
      _timer_arm_locked(p, time_limit, _time_sec());
    }
    pthread_mutex_unlock(&p->mtx);
  }
}

#endif // IWN_WIN32

#if defined(IWN_KQUEUE)

iwrc iwn_poller_arm_events(struct iwn_poller *p, iwn_fd_t fd, uint32_t events) {
  int rci = 0;
  struct poller_slot *s = _slot_peek_leave_locked(p, fd);
  if (s && !s->abort) {
    if (s->flags & SLOT_PROCESSING) {
      s->events_armed |= events;
    } else {
      events |= s->events_mod;
      unsigned short ka = _events_to_kflags(events);
      struct kevent ev[2];
      if (events & IWN_POLLIN) {
        ev[rci++] = (struct kevent) {
          fd, EVFILT_READ, EV_ADD | ka
        };
      }
      if (events & IWN_POLLOUT) {
        ev[rci++] = (struct kevent) {
          fd, EVFILT_WRITE, EV_ADD | ka | EV_DISPATCH
        };
      }
      if (rci > 0) {
        rci = kevent(p->fd, ev, rci, 0, 0, 0);
      }
    }
  }
  pthread_mutex_unlock(&p->mtx);
  if (rci == -1) {
    return iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
  }
  return 0;
}

#elif defined(IWN_EPOLL)

iwrc iwn_poller_arm_events(struct iwn_poller *p, iwn_fd_t fd, uint32_t events) {
  int rci = 0;
  struct epoll_event ev = { 0 };
  ev.events = events;
  ev.data.fd = fd;
  struct poller_slot *s = _slot_peek_leave_locked(p, fd);
  if (s && !s->abort) {
    if (s->flags & SLOT_PROCESSING) {
      s->events_armed |= ev.events;
    } else {
      ev.events |= s->events_mod;
      rci = epoll_ctl(p->fd, EPOLL_CTL_MOD, fd, &ev);
    }
  }
  pthread_mutex_unlock(&p->mtx);
  if (rci == -1) {
    return iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
  }
  return 0;
}

#elif defined(IWN_WIN32)

iwrc iwn_poller_arm_events(struct iwn_poller *p, iwn_fd_t fd, uint32_t events) {
  struct poller_slot *s = _slot_peek_leave_locked(p, fd);
  if (s && !s->abort) {
    if (s->flags & SLOT_PROCESSING) {
      s->events_armed |= events;
    } else {
      s->win_mon_events = (events | s->events_mod) & (IWN_POLLIN | IWN_POLLOUT);
      iwn_poller_poke(p);
    }
  }
  pthread_mutex_unlock(&p->mtx);
  return 0;
}

#endif

#if defined(IWN_KQUEUE) || defined(IWN_WIN32)

static int _next_kevent_identity(struct poller_slot *s) {
  int ret;
  pthread_mutex_lock(&s->poller->mtx);
  if (s->poller->identity_seq == INT_MIN || s->poller->identity_seq >= 0) {
    s->poller->identity_seq = -1;
  }
  ret = --s->poller->identity_seq;
  pthread_mutex_unlock(&s->poller->mtx);
  return ret;
}

#endif

static iwrc _poller_timeout_create_fd(struct poller_slot *s) {
  s->timeout_limit = INT_MAX;
  if (s->timeout < 1) {
    return IW_ERROR_INVALID_ARGS;
  }
  #if defined(IWN_KQUEUE)
  s->fd = _next_kevent_identity(s);
  #elif defined(IWN_EPOLL)
  s->fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
  if (s->fd < 0) {
    return iwrc_set_errno(IW_ERROR_ERRNO, errno);
  }
  #elif defined(IWN_WIN32)
  s->fd = _next_kevent_identity(s);
  s->win_deadline_ms = _time_ms() + s->timeout;
  s->win_mon_events = 0;
  #endif
  return 0;
}

#if !defined(IWN_WIN32)

static iwrc _poller_timeout_add(struct poller_slot *s) {
#if defined(IWN_KQUEUE)
  struct kevent ev = {
    (unsigned) s->fd, EVFILT_TIMER, EV_ADD | EV_ONESHOT, NOTE_MSECONDS, (int64_t) s->timeout
  };
  if (kevent(s->poller->fd, &ev, 1, 0, 0, 0) == -1) {
    return iwrc_set_errno(IW_ERROR_ERRNO, errno);
  }
#elif defined(IWN_EPOLL)
  struct epoll_event ev = { 0 };
  ev.events = EPOLLIN | EPOLLET | EPOLLONESHOT;
  ev.data.fd = s->fd;

  if (epoll_ctl(s->poller->fd, EPOLL_CTL_ADD, s->fd, &ev) == -1) {
    return iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
  }
  if (timerfd_settime(s->fd, 0, &(struct itimerspec) {
    .it_value = {
      .tv_sec = s->timeout / 1000,
      .tv_nsec = (int64_t) (s->timeout % 1000) * 1000000
    }
  }, 0) < 0) {
    return iwrc_set_errno(IW_ERROR_ERRNO, errno);
  }
#endif
  return 0;
}

#endif

iwrc iwn_poller_add2(const struct iwn_poller_task *task, iwn_fd_t *out_fd) {
  if (!task || !task->poller || (!(task->events & IWN_POLLTIMEOUT) && task->fd < 0)) {
    return IW_ERROR_INVALID_ARGS;
  }
  iwrc rc;
  struct iwn_poller *p = task->poller;
  struct poller_slot *s = calloc(1, sizeof(*s));
  if (!s) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  memcpy(s, task, sizeof(*task));

  if (task->events & IWN_POLLTIMEOUT) {
    s->fd = -1;
    rc = _poller_timeout_create_fd(s);
    if (rc) {
      free(s);
      return rc;
    }
  }

#if defined(IWN_WIN32)
  // WSAPoll can dispatch the task as soon as the slot is published.
  if (!(s->events & IWN_POLLTIMEOUT)) {
    s->win_mon_events = (s->events | s->events_mod) & (IWN_POLLIN | IWN_POLLOUT);
    s->win_deadline_ms = _win_deadline(s->timeout);
  }
#else
  if (!(s->events & IWN_POLLTIMEOUT)) {
    s->timeout_limit = s->timeout > 0 ? _time_sec() + s->timeout : INT_MAX;
  }
  long limit = s->timeout_limit;
#endif
  iwn_fd_t fd = s->fd;
  rc = _slot_register(s);
  if (rc) {
#if defined(IWN_EPOLL)
    if (task->events & IWN_POLLTIMEOUT) {
      close(fd);
    }
#endif
    free(s);
    return rc;
  }

#if defined(IWN_WIN32)
  iwn_poller_poke(p);
#else
  if (IW_UNLIKELY(task->events & IWN_POLLTIMEOUT)) {
    rc = _poller_timeout_add(s);
  } else {
#if defined(IWN_KQUEUE)

    int i = 0;
    struct kevent ev[2];
    uint32_t events = s->events | s->events_mod;
    unsigned short ka = _events_to_kflags(events);

    if (events & IWN_POLLIN) {
      ev[i++] = (struct kevent) {
        s->fd, EVFILT_READ, EV_ADD | ka
      };
    }
    if (events & IWN_POLLOUT) {
      ev[i++] = (struct kevent) {
        s->fd, EVFILT_WRITE, EV_ADD | ka | EV_DISPATCH
      };
    }
    if (i > 0 && kevent(p->fd, ev, i, 0, 0, 0) == -1) {
      rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
      goto finish;
    }

#elif defined(IWN_EPOLL)

    struct epoll_event ev = { 0 };
    ev.events = s->events | s->events_mod;
    ev.data.fd = s->fd;

    if (epoll_ctl(p->fd, EPOLL_CTL_ADD, s->fd, &ev) == -1) {
      rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
      goto finish;
    }

#endif

    if (limit != INT_MAX) {
      _timer_check(p, limit);
    }
  }

finish:
  if (rc) {
    s->on_dispose = 0;
    iwn_poller_remove(p, fd);
    return rc;
  }
#endif
  if (out_fd) {
    *out_fd = fd;
  }
  return 0;
}

iwrc iwn_poller_add(const struct iwn_poller_task *task) {
  return iwn_poller_add2(task, 0);
}

bool iwn_poller_fd_is_managed(struct iwn_poller *p, iwn_fd_t fd) {
  bool ret;
  pthread_mutex_lock(&p->mtx);
  ret = _slots_map_get(p->slots, fd) != 0;
  pthread_mutex_unlock(&p->mtx);
  return ret;
}

bool iwn_poller_fd_ref(struct iwn_poller *p, iwn_fd_t fd, int refs) {
  bool ret = false, destroy = false;
  pthread_mutex_lock(&p->mtx);
  struct poller_slot *s = _slots_map_get(p->slots, fd);
  if (s) {
    ret = true;
    s->refs += refs;
    destroy = s->refs == 0;
    if (destroy) {
      s->flags |= SLOT_REMOVED;
      _rw_fd_unsubscribe(s);
      if (_slots_map_remove(p->slots, s->fd)) {
        --p->fds_count;
#if defined(IWN_EPOLL)
        if (p->fds_count < 3) {
#elif defined(IWN_KQUEUE) || defined(IWN_WIN32)
        if (p->fds_count < 1) {
#endif
          iwn_poller_shutdown_request(p);
        }
      }
    }
  }
  pthread_mutex_unlock(&p->mtx);
  if (destroy) {
    _slot_destroy(s);
  }
  return ret;
}

void iwn_poller_set_timeout(struct iwn_poller *p, iwn_fd_t fd, long timeout_sec) {
  struct poller_slot *s = _slot_peek_leave_locked(p, fd);
  if (!s || s->timeout == timeout_sec || (s->events & IWN_POLLTIMEOUT)) {
    pthread_mutex_unlock(&p->mtx);
    return;
  }
  s->timeout = timeout_sec > 0 ? timeout_sec : 0;
  // The worker sets the new deadline when it rearms this slot.
  if (s->flags & SLOT_PROCESSING) {
    pthread_mutex_unlock(&p->mtx);
    return;
  }
#if defined(IWN_WIN32)
  s->win_deadline_ms = _win_deadline(s->timeout);
  iwn_poller_poke(p);
#else
  time_t limit = s->timeout ? _time_sec() + s->timeout : INT_MAX;
  s->timeout_limit = limit;
#endif
  pthread_mutex_unlock(&p->mtx);
#if !defined(IWN_WIN32)
  if (timeout_sec > 0) {
    _timer_check(p, limit);
  }
#endif
}

void iwn_poller_poke(struct iwn_poller *p) {
#if defined(IWN_KQUEUE)
  {
    struct kevent ev[] = {
      { p->fd, EVFILT_USER, EV_ADD | EV_ONESHOT },
#if defined(NOTE_TRIGGER)
      { p->fd, EVFILT_USER, 0, NOTE_TRIGGER }
#elif defined(EV_TRIGGER)
      { p->fd, EVFILT_USER, EV_TRIGGER, 0 }
#else
#error "Either NOTE_TRIGGER or EV_TRIGGER is required."
#endif
    };
    if (kevent(p->fd, ev, sizeof(ev) / sizeof(ev[0]), 0, 0, 0) == -1) {
      iwlog_ecode_error3(iwrc_set_errno(IW_ERROR_ERRNO, errno));
    }
  }
#elif defined(IWN_EPOLL)
  if (p->event_fd > 0) {
    int64_t data = 1;
    if (write(p->event_fd, &data, sizeof(data)) == -1) {
      iwlog_ecode_error3(iwrc_set_errno(IW_ERROR_IO_ERRNO, errno));
    }
  }
#elif defined(IWN_WIN32)
  if (p && p->wakeup_w > -1) {
    char c = 1;
    (void) iwn_socket_send(p->wakeup_w, &c, 1, 0);
  }
#endif
}

void iwn_poller_shutdown_request(struct iwn_poller *p) {
  if (p && !atomic_exchange_explicit(&p->stop, true, memory_order_acq_rel)) {
    iwn_poller_poke(p);
  }
}

void iwn_poller_destroy(struct iwn_poller **pp) {
  if (pp && *pp) {
    _destroy(*pp);
    *pp = 0;
  }
}

#if defined(IWN_EPOLL)

static void _on_eventfd_dispose(const struct iwn_poller_task *t) {
  t->poller->event_fd = -1;
}

static iwrc _eventfd_ensure(struct iwn_poller *p) {
  iwrc rc = 0;
  if (p->event_fd > -1) {
    return 0;
  }
  int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  RCN(finish, fd);
  p->event_fd = fd;

   #if EFD_CLOEXEC == 0
#endif
  RCN(finish, fcntl(p->event_fd, F_SETFD, FD_CLOEXEC));
  RCC(rc, finish, iwn_poller_add(&(struct iwn_poller_task) {
    .poller = p,
    .fd = p->event_fd,
    .on_dispose = _on_eventfd_dispose,
    .events = IWN_POLLIN
  }));

finish:
  return rc;
}

static void _on_timerfd_dispose(const struct iwn_poller_task *t) {
  t->poller->timer_fd = -1;
}

static iwrc _timerfd_ensure(struct iwn_poller *p) {
  iwrc rc = 0;
  if (p->timer_fd > -1) {
    return 0;
  }
  int fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
  RCN(finish, fd);
  p->timer_fd = fd;

  RCC(rc, finish, iwn_poller_add(&(struct iwn_poller_task) {
    .poller = p,
    .fd = p->timer_fd,
    .on_ready = _timer_ready_fd,
    .on_dispose = _on_timerfd_dispose,
    .events = IWN_POLLIN,
    .events_mod = IWN_POLLET
  }));

finish:
  return rc;
}

#endif

#if defined(IWN_WIN32)

static iwrc _win_wakeup_create(struct iwn_poller *p) {
  iwrc rc = 0;
  iwn_fd_t listener = -1, client = -1, server = -1;
  struct sockaddr_in addr = { 0 };
  iwn_socklen_t alen = sizeof(addr);

  iwn_socket_global_init();
  listener = iwn_socket_new(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (listener < 0) {
    rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
    goto finish;
  }
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (iwn_socket_bind(listener, (struct sockaddr*) &addr, sizeof(addr)) != 0) {
    rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
    goto finish;
  }
  if (iwn_socket_getsockname(listener, (struct sockaddr*) &addr, &alen) != 0) {
    rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
    goto finish;
  }
  if (iwn_socket_listen(listener, 1) != 0) {
    rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
    goto finish;
  }
  client = iwn_socket_new(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (client < 0) {
    rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
    goto finish;
  }
  if (iwn_socket_connect(client, (struct sockaddr*) &addr, alen) != 0) {
    rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
    goto finish;
  }
  server = iwn_socket_accept(listener, 0, 0);
  if (server < 0) {
    rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
    goto finish;
  }
  if (iwn_socket_set_nonblock(client, true) != 0 || iwn_socket_set_nonblock(server, true) != 0) {
    rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
    goto finish;
  }
  p->wakeup_r = server;
  p->wakeup_w = client;
  server = client = -1;

finish:
  if (listener > -1) {
    iwn_socket_close(listener);
  }
  if (client > -1) {
    iwn_socket_close(client);
  }
  if (server > -1) {
    iwn_socket_close(server);
  }
  return rc;
}

#endif

static iwrc _create(const struct iwn_poller_spec *spec_, struct iwn_poller **out_poller) {
  if (!out_poller || !spec_) {
    return IW_ERROR_INVALID_ARGS;
  }
  struct iwn_poller_spec spec = *spec_;
  *out_poller = 0;

  if (spec.num_threads < 1) {
    spec.num_threads = 2;
  }
  if (spec.one_shot_events < 1) {
    spec.one_shot_events = 1;
  }
  if (spec.one_shot_events > 128) {
    spec.one_shot_events = 128;
  }

  iwrc rc = 0;
  struct iwn_poller *p = calloc(1, sizeof(*p));
  if (!p) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  p->fd = -1;
  atomic_init(&p->stop, true);
  p->flags = spec.flags & (IWN_POLLER_POLL_NO_FDS);
#ifdef IWN_EPOLL
  p->timer_fd = -1;
  p->event_fd = -1;
#endif
#if defined(IWN_WIN32)
  p->wakeup_r = -1;
  p->wakeup_w = -1;
#endif
  p->max_poll_events = spec.one_shot_events;
  p->destroy_hooks.usize = sizeof(iwn_poller_destroy_hook);

  RCN(finish, pthread_mutex_init(&p->mtx, 0));
  RCB(finish, p->slots = _slots_map_create());
  RCC(rc, finish, iwtp_start_by_spec(&(struct iwtp_spec) {
    .num_threads = spec.num_threads,
    .overflow_threads_factor = spec.overflow_threads_factor,
    .queue_limit = spec.queue_limit,
    .thread_name_prefix = "poller-tp-",
    .warn_on_overflow_thread_spawn = spec.warn_on_overflow_thread_spawn,
  }, &p->tp));

#if defined(IWN_KQUEUE)
  RCN(finish, p->fd = kqueue());
#elif defined(IWN_EPOLL)
  RCN(finish, p->fd = epoll_create1(EPOLL_CLOEXEC));
  RCC(rc, finish, _eventfd_ensure(p));
  RCC(rc, finish, _timerfd_ensure(p));
#elif defined(IWN_WIN32)
  RCC(rc, finish, _win_wakeup_create(p));
#endif

finish:
  if (rc) {
    _destroy(p);
  } else {
    *out_poller = p;
  }
  return rc;
}

iwrc iwn_poller_create_by_spec(const struct iwn_poller_spec *spec, struct iwn_poller **out_poller) {
  return _create(spec, out_poller);
}

iwrc iwn_poller_create(int num_threads, int one_shot_events, struct iwn_poller **out_poller) {
  return _create(&(struct iwn_poller_spec) {
    .num_threads = num_threads,
    .one_shot_events = one_shot_events,
  }, out_poller);
}

static void _worker_fn(void *arg) {
  int64_t n;
  int rci = 0;
  bool abort = false;
  struct poller_slot *s = arg;
  struct iwn_poller *p = s->poller;
  uint32_t events = s->events_processing;
  iwn_fd_t fd = s->fd;

start:

  if (s->on_ready) {
    n = s->on_ready((void*) s, events);
  } else {
    n = 0;
  }
  if (s->events & IWN_POLLTIMEOUT) {
    n = -1;
  }
  if (n < 0) {
    _slot_remove_unref(p, fd);
    return;
  } else if (n > 0) {
    events = (uint32_t) n;
  } else {
    events = s->events;
  }

  pthread_mutex_lock(&p->mtx);
  abort = s->abort;
  if (s->events_update) {
    events = s->events_update;
    s->events_update = 0;
    pthread_mutex_unlock(&p->mtx);
    goto start;
  }

  s->flags &= ~SLOT_PROCESSING;
  events = events | s->events_mod | s->events_armed;
  s->events_armed = 0;

  if (!abort) {
#if defined(IWN_KQUEUE)
    {
      unsigned short ka = _events_to_kflags(events);
      struct kevent ev[2];
      if (events & IWN_POLLIN) {
        ev[rci++] = (struct kevent) {
          fd, EVFILT_READ, EV_ADD | ka
        };
      }
      if (events & IWN_POLLOUT) {
        ev[rci++] = (struct kevent) {
          fd, EVFILT_WRITE, EV_ADD | ka | EV_DISPATCH
        };
      }
      if (rci > 0) {
        rci = kevent(p->fd, ev, rci, 0, 0, 0);
      }
    }
#elif defined(IWN_EPOLL)
    struct epoll_event ev = { 0 };
    ev.data.fd = fd;
    ev.events = events;
    rci = epoll_ctl(p->fd, EPOLL_CTL_MOD, ev.data.fd, &ev);
#endif
  }

  if (abort || rci < 0) {
    pthread_mutex_unlock(&p->mtx);
    _slot_remove_unref(p, fd);
    return;
  }
  bool destroy = _slot_unref(s, REF_LOCKED);
#if defined(IWN_WIN32)
  if (!destroy) {
    s->win_mon_events = events & (IWN_POLLIN | IWN_POLLOUT);
    s->win_deadline_ms = _win_deadline(s->timeout);
  }
#else
  long limit = 0;
  if (!destroy && s->timeout > 0) {
    limit = _time_sec() + s->timeout;
    s->timeout_limit = limit;
  }
#endif
  pthread_mutex_unlock(&p->mtx);
  if (destroy) {
    _slot_destroy(s);
#if defined(IWN_WIN32)
  } else {
    iwn_poller_poke(p);
#else
  } else if (limit) {
    _timer_check(p, limit);
#endif
  }
}

iwrc iwn_poller_add_destroy_hook(struct iwn_poller *poller, iwn_poller_destroy_hook hook) {
  if (!hook || !poller) {
    return IW_ERROR_INVALID_ARGS;
  }
  return iwulist_push(&poller->destroy_hooks, &hook);
}

bool iwn_poller_alive(struct iwn_poller *p) {
  return p && !atomic_load_explicit(&p->stop, memory_order_acquire);
}

uint32_t iwn_poller_armed_events(struct iwn_poller *p, iwn_fd_t fd) {
  uint32_t ret = 0;
  if (!p) {
    return 0;
  }
  pthread_mutex_lock(&p->mtx);
  struct poller_slot *s = _slots_map_get(p->slots, fd);
  if (s && (s->flags & SLOT_PROCESSING)) {
    ret = s->events_armed;
  }
  pthread_mutex_unlock(&p->mtx);
  return ret;
}

iwrc iwn_poller_task(struct iwn_poller *p, void (*task)(void*), void *arg) {
  return iwtp_schedule(p->tp, task, arg);
}

bool iwn_poller_probe(struct iwn_poller *p, iwn_fd_t fd, iwn_poller_probe_fn probe, void *fn_user_data) {
  struct poller_slot *s = _slot_ref_id(p, fd, 0);
  if (s) {
    probe(p, s->user_data, fn_user_data);
    _slot_unref(s, 0);
    return true;
  } else {
    return false;
  }
}

static void* _poll_worker(void *d) {
  struct iwn_poller *p = d;
  iwn_poller_poll(p);
  return 0;
}

iwrc iwn_poller_poll_in_thread(struct iwn_poller *p, const char *thr_name, pthread_t *out_thr) {
  iwrc rc = 0;
  if (thr_name) {
    p->thread_name = strdup(thr_name);
  }
  p->poll_thread_valid = false;
  RCN(finish, pthread_barrier_init(&p->_barrier_poll, 0, 2));
  p->barrier_poll = &p->_barrier_poll;
  RCN(finish, pthread_create(&p->poll_thread, 0, _poll_worker, p));
  p->poll_thread_valid = true;
  pthread_barrier_wait(p->barrier_poll);
  if (out_thr) {
    *out_thr = p->poll_thread;
  }
  return rc;

finish:
  // No poll thread is running (creation failed): the barrier has no waiters.
  if (p->barrier_poll) {
    pthread_barrier_destroy(p->barrier_poll);
    p->barrier_poll = 0;
  }
  return rc;
}

iwrc iwn_poller_join(struct iwn_poller *p) {
  if (!p) {
    return IW_ERROR_INVALID_ARGS;
  }
  if (!p->poll_thread_valid) {
    return 0;
  }
  if (pthread_equal(p->poll_thread, pthread_self())) {
    return IW_ERROR_INVALID_STATE;
  }
  int rci = pthread_join(p->poll_thread, 0);
  if (rci) {
    return iwrc_set_errno(IW_ERROR_THREADING_ERRNO, rci);
  }
  // The thread is joined here, `_destroy()` must not join it again.
  p->poll_thread_valid = false;
  return 0;
}

void iwn_poller_flags_set(struct iwn_poller *p, uint32_t flags) {
  p->flags = flags;
}

#if defined(IWN_WIN32)

static void _win_dispatch_ready(
  struct iwn_poller *p,
  iwn_fd_t           fd,
  uint64_t           seq,
  uint32_t           events,
  bool               abort,
  int64_t            expired_at) {
  pthread_mutex_lock(&p->mtx);
  struct poller_slot *s = _slots_map_get(p->slots, fd);
  // A socket handle can be reused while WSAPoll is waiting.
  if (  !s || s->registration > seq || (s->flags & (SLOT_REMOVED | SLOT_REMOVE_PENDING | SLOT_PROCESSING))
     || (expired_at && s->win_deadline_ms > expired_at)) {
    pthread_mutex_unlock(&p->mtx);
    return;
  }
  if (expired_at) {
    events = (s->events & IWN_POLLTIMEOUT) ? IWN_POLLIN : 0;
  } else {
    events &= s->win_mon_events;
    if (!events && !abort) {
      pthread_mutex_unlock(&p->mtx);
      return;
    }
  }
  ++s->refs;
  if (events) {
    s->abort = abort;
    s->flags |= SLOT_PROCESSING;
    s->events_processing = events;
    s->win_deadline_ms = INT64_MAX;
  }
  pthread_mutex_unlock(&p->mtx);

  if (!events || iwtp_schedule(p->tp, _worker_fn, s)) {
    _slot_remove_unref(p, fd);
  }
}

static void _win_poll(struct iwn_poller *p) {
  int cap = 0;
  struct pollfd *pfds = 0;

  if (p->thread_name) {
    iwp_set_current_thread_name(p->thread_name);
    free(p->thread_name);
    p->thread_name = 0;
  }
  pthread_mutex_lock(&p->mtx);
  atomic_store_explicit(&p->stop, !p->fds_count && !(p->flags & IWN_POLLER_POLL_NO_FDS), memory_order_release);
  pthread_mutex_unlock(&p->mtx);
  if (p->barrier_poll) {
    pthread_barrier_wait(p->barrier_poll);
  }

  while (!atomic_load_explicit(&p->stop, memory_order_acquire)) {
    int cnt = 0;

    pthread_mutex_lock(&p->mtx);
    int need = (int) iwhmap_count(p->slots) + 1;
    if (need > cap) {
      int ncap = cap > 0 ? cap : 16;
      while (ncap < need) {
        ncap *= 2;
      }
      struct pollfd *npfds = realloc(pfds, (size_t) ncap * sizeof(*pfds));
      if (!npfds) {
        pthread_mutex_unlock(&p->mtx);
        iwlog_ecode_error3(iwrc_set_errno(IW_ERROR_ALLOC, errno));
        break;
      }
      pfds = npfds;
      cap = ncap;
    }

    pfds[cnt].fd = (SOCKET) (intptr_t) p->wakeup_r;
    pfds[cnt].events = POLLRDNORM;
    pfds[cnt].revents = 0;
    uint64_t seq = p->registration_seq;
    cnt++;

    int64_t now;
    int64_t next_deadline = INT64_MAX;
    struct iwhmap_iter iter;
    iwhmap_iter_init(p->slots, &iter);
    while (iwhmap_iter_next(&iter)) {
      struct poller_slot *s = (struct poller_slot*) iter.val;
      if (s->flags & (SLOT_REMOVED | SLOT_REMOVE_PENDING | SLOT_PROCESSING)) {
        continue;
      }
      if (s->win_mon_events) {
        SHORT ev = 0;
        if (s->win_mon_events & IWN_POLLIN) {
          ev |= POLLRDNORM;
        }
        if (s->win_mon_events & IWN_POLLOUT) {
          ev |= POLLWRNORM;
        }
        pfds[cnt++] = (struct pollfd) {
          .fd = (SOCKET) s->fd, .events = ev
        };
      }
      if (s->win_deadline_ms < next_deadline) {
        next_deadline = s->win_deadline_ms;
      }
    }
    pthread_mutex_unlock(&p->mtx);

    int timeout_ms = -1;
    if (next_deadline != INT64_MAX) {
      now = _time_ms();
      if (next_deadline <= now) {
        timeout_ms = 0;
      } else {
        int64_t d = next_deadline - now;
        timeout_ms = d > (int64_t) INT_MAX ? INT_MAX : (int) d;
      }
    }

    int rci = WSAPoll(pfds, (ULONG) cnt, timeout_ms);
    if (rci == SOCKET_ERROR) {
      int e = WSAGetLastError();
      if (e == WSAEINTR) {
        continue;
      }
      if (e == WSAENOTSOCK || e == WSAEINVAL) {
        // A socket was closed or changed concurrently; rebuild the poll set
        Sleep(1);
        continue;
      }
      errno = iwn_wsa_errno(e);
      iwlog_ecode_error3(iwrc_set_errno(IW_ERROR_IO_ERRNO, errno));
      Sleep(1);
      continue;
    }

    if (rci > 0) {
      for (int i = 0; i < cnt; ++i) {
        SHORT rev = pfds[i].revents;
        if (!rev) {
          continue;
        }
        if (i == 0) {
          char buf[256];
          while (iwn_socket_recv(p->wakeup_r, buf, sizeof(buf), 0) > 0) ;
          continue;
        }
        uint32_t events = 0;
        bool abort = false;
        if (rev & (POLLRDNORM | POLLIN | POLLRDBAND)) {
          events |= IWN_POLLIN;
        }
        if (rev & (POLLWRNORM | POLLOUT | POLLWRBAND)) {
          events |= IWN_POLLOUT;
        }
        if (rev & (POLLERR | POLLHUP | POLLNVAL)) {
          abort = true;
        }
        _win_dispatch_ready(p, (iwn_fd_t) pfds[i].fd, seq, events, abort, 0);
      }
    }

    // Process expired deadlines (IWN_POLLTIMEOUT tasks and inactivity timeouts)
    if (next_deadline == INT64_MAX || (now = _time_ms()) < next_deadline) {
      continue;
    }
    int exp_cnt = 0;
    pthread_mutex_lock(&p->mtx);
    iwhmap_iter_init(p->slots, &iter);
    while (iwhmap_iter_next(&iter)) {
      struct poller_slot *s = (struct poller_slot*) iter.val;
      if (s->flags & (SLOT_REMOVED | SLOT_REMOVE_PENDING | SLOT_PROCESSING)) {
        continue;
      }
      if (s->win_deadline_ms == INT64_MAX || s->win_deadline_ms > now) {
        continue;
      }
      if (exp_cnt < cap) {
        pfds[exp_cnt++].fd = (SOCKET) s->fd;
      }
    }
    pthread_mutex_unlock(&p->mtx);

    for (int i = 0; i < exp_cnt; ++i) {
      _win_dispatch_ready(p, (iwn_fd_t) pfds[i].fd, seq, 0, false, now);
    }
  }

  free(pfds);
  _poller_cleanup(p);
}

#endif

void iwn_poller_poll(struct iwn_poller *p) {
#if defined(IWN_WIN32)
  _win_poll(p);
#else
  atomic_store_explicit(&p->stop, false, memory_order_release);
  if (p->thread_name) {
    iwp_set_current_thread_name(p->thread_name);
    free(p->thread_name);
    p->thread_name = 0;
  }

  int max_events = p->max_poll_events;

#if defined(IWN_KQUEUE)
  atomic_store_explicit(&p->stop, p->fds_count < 1, memory_order_release);
  struct kevent event[max_events];
#elif defined(IWN_EPOLL)
  _eventfd_ensure(p);
  _timerfd_ensure(p);
  atomic_store_explicit(&p->stop, p->fds_count < 3, memory_order_release);
  struct epoll_event event[max_events];
#endif

  if (p->flags & IWN_POLLER_POLL_NO_FDS) {
    atomic_store_explicit(&p->stop, false, memory_order_release);
  }

  if (p->barrier_poll) {
    pthread_barrier_wait(p->barrier_poll);
  }

  while (!atomic_load_explicit(&p->stop, memory_order_acquire)) {
#if defined(IWN_KQUEUE)
    int nfds = kevent(p->fd, 0, 0, event, max_events, 0);
#elif defined(IWN_EPOLL)
    int nfds = epoll_wait(p->fd, event, max_events, -1);
#endif
    if (nfds < 0) {
      if (errno != EINTR) {
        iwlog_ecode_error3(iwrc_set_errno(IW_ERROR_ERRNO, errno));
        break;
      } else {
        continue;
      }
    }
    for (int i = 0; i < nfds; ++i) {
      int fd;
      uint32_t events = 0;
      bool abort = false;

#if defined(IWN_KQUEUE)
      if (event[i].ident == (uintptr_t) -1) {
        continue;
      }
      fd = (int) event[i].ident;
      if (fd == p->fd) { // Own, not fd related event
        if (event[i].filter == EVFILT_TIMER) {
          _timer_ready(p);
        }
        continue;
      }
      switch (event[i].filter) {
        case EVFILT_READ:
        case EVFILT_TIMER:
          events |= IWN_POLLIN;
          break;
        case EVFILT_WRITE:
          events |= IWN_POLLOUT;
          break;
      }
      if (event[i].flags & (EV_EOF | EV_ERROR)) {
        abort = true;
      }

#elif defined(IWN_EPOLL)
      fd = event[i].data.fd;
      events = event[i].events;
      if (events & (EPOLLRDHUP | EPOLLHUP | EPOLLERR)) {
        events &= ~(EPOLLRDHUP | EPOLLHUP | EPOLLERR);
        abort = true;
      }
#endif

      struct poller_slot *s = _slot_ref_id(p, fd, REF_SET_LOCKED);
      if (IW_UNLIKELY(!s)) {
        // A stale hangup must not close a descriptor already being disposed.
        pthread_mutex_unlock(&p->mtx);
        continue;
      } else if (IW_UNLIKELY(!events)) {
        if (abort || s->abort) {
          s->abort = true;
          pthread_mutex_unlock(&p->mtx);
          _slot_remove_unref(p, fd);
          continue;
        }
        bool destroy = _slot_unref(s, REF_LOCKED);
        pthread_mutex_unlock(&p->mtx);
        if (destroy) {
          _slot_destroy(s);
        }
        continue;
      } else if (s->flags & SLOT_PROCESSING) {
        if (abort) {
          s->abort = true;
        }
        s->events_update |= events;
        bool destroy = _slot_unref(s, REF_LOCKED);
        pthread_mutex_unlock(&p->mtx);
        if (destroy) {
          _slot_destroy(s);
        }
        continue;
      } else {
        if (abort) {
          s->abort = true;
        }
        s->flags |= SLOT_PROCESSING;
        s->events_update = 0;
        s->events_processing = events;
        s->timeout_limit = INT_MAX;
      }
      pthread_mutex_unlock(&p->mtx);

      if (iwtp_schedule(p->tp, _worker_fn, s)) {
        _slot_remove_unref(p, fd);
      }
    }
  }
  // Close all polled descriptors
  _poller_cleanup(p);
#endif
}
