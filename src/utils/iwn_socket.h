#pragma once

/// Cross-platform socket helpers.
/// POSIX BSD sockets are used on Unix-like systems, Winsock2 on Windows.

#include "iwn_poller.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h> // IWYU pragma: export
#include <ws2tcpip.h>
#include <windows.h> // IWYU pragma: export
#include <mstcpip.h>
#include <limits.h>

#ifndef SHUT_RD
#define SHUT_RD   SD_RECEIVE
#define SHUT_WR   SD_SEND
#define SHUT_RDWR SD_BOTH
#endif

#ifndef IWN_MSG_NOSIGNAL
#define IWN_MSG_NOSIGNAL 0
#endif

typedef int iwn_socklen_t;

static inline int iwn_wsa_errno(int e) {
  switch (e) {
    case 0:
      return 0;
    case WSAEWOULDBLOCK:
      return EAGAIN;
    case WSAEINPROGRESS:
      return EINPROGRESS;
    case WSAEINTR:
      return EINTR;
    case WSAEINVAL:
      return EINVAL;
    case WSAENOTSOCK:
    case WSAEBADF:
      return EBADF;
    case WSAECONNRESET:
      return ECONNRESET;
    case WSAECONNABORTED:
      return ECONNABORTED;
    case WSAECONNREFUSED:
      return ECONNREFUSED;
    case WSAETIMEDOUT:
      return ETIMEDOUT;
    case WSAEHOSTUNREACH:
      return EHOSTUNREACH;
    case WSAENETUNREACH:
      return ENETUNREACH;
    case WSAENOBUFS:
      return ENOBUFS;
    case WSAEMSGSIZE:
      return EMSGSIZE;
    case WSAEADDRINUSE:
      return EADDRINUSE;
    case WSAEADDRNOTAVAIL:
      return EADDRNOTAVAIL;
    case WSAEACCES:
      return EACCES;
    case WSAESHUTDOWN:
      return EPIPE;
    case WSAENOTCONN:
      return ENOTCONN;
    default:
      return EIO;
  }
}

IW_EXTERN_C_START;

/// Initializes the Winsock2 runtime once per process.
IW_EXPORT void iwn_socket_global_init(void);

IW_EXTERN_C_END;

static inline int iwn_socket_set_last_errno(void) {
  errno = iwn_wsa_errno(WSAGetLastError());
  return -1;
}

static inline iwn_fd_t iwn_socket_new(int domain, int type, int protocol) {
  iwn_socket_global_init();
  SOCKET s = socket(domain, type, protocol);
  if (s == INVALID_SOCKET) {
    iwn_socket_set_last_errno();
    return (iwn_fd_t) -1;
  }
  SetHandleInformation((HANDLE) s, HANDLE_FLAG_INHERIT, 0);
  return (iwn_fd_t) (intptr_t) s;
}

static inline int iwn_socket_close(iwn_fd_t fd) {
  if (fd == (iwn_fd_t) -1) {
    return 0;
  }
  if (closesocket((SOCKET) (intptr_t) fd) == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return 0;
}

static inline int iwn_socket_shutdown(iwn_fd_t fd, int how) {
  int sd = SD_BOTH;
  if (how == SHUT_RD) {
    sd = SD_RECEIVE;
  } else if (how == SHUT_WR) {
    sd = SD_SEND;
  }
  if (shutdown((SOCKET) (intptr_t) fd, sd) == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return 0;
}

static inline int iwn_socket_bind(iwn_fd_t fd, const struct sockaddr *addr, iwn_socklen_t addrlen) {
  if (bind((SOCKET) (intptr_t) fd, addr, addrlen) == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return 0;
}

static inline int iwn_socket_listen(iwn_fd_t fd, int backlog) {
  if (listen((SOCKET) (intptr_t) fd, backlog) == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return 0;
}

static inline iwn_fd_t iwn_socket_accept(iwn_fd_t fd, struct sockaddr *addr, iwn_socklen_t *addrlen) {
  SOCKET s = accept((SOCKET) (intptr_t) fd, addr, addrlen);
  if (s == INVALID_SOCKET) {
    iwn_socket_set_last_errno();
    return (iwn_fd_t) -1;
  }
  return (iwn_fd_t) (intptr_t) s;
}

static inline int iwn_socket_connect(iwn_fd_t fd, const struct sockaddr *addr, iwn_socklen_t addrlen) {
  if (connect((SOCKET) (intptr_t) fd, addr, addrlen) == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return 0;
}

static inline int iwn_socket_getsockname(iwn_fd_t fd, struct sockaddr *addr, iwn_socklen_t *addrlen) {
  if (getsockname((SOCKET) (intptr_t) fd, addr, addrlen) == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return 0;
}

static inline int iwn_socket_getpeername(iwn_fd_t fd, struct sockaddr *addr, iwn_socklen_t *addrlen) {
  if (getpeername((SOCKET) (intptr_t) fd, addr, addrlen) == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return 0;
}

static inline int iwn_socket_setsockopt(iwn_fd_t fd, int level, int optname, const void *optval, iwn_socklen_t optlen) {
  if (setsockopt((SOCKET) (intptr_t) fd, level, optname, (const char*) optval, optlen) == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return 0;
}

static inline int iwn_socket_getsockopt(iwn_fd_t fd, int level, int optname, void *optval, iwn_socklen_t *optlen) {
  if (getsockopt((SOCKET) (intptr_t) fd, level, optname, (char*) optval, optlen) == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return 0;
}

static inline ssize_t iwn_socket_recv(iwn_fd_t fd, void *buf, size_t len, int flags) {
  if (len > (size_t) INT_MAX) {
    len = (size_t) INT_MAX;
  }
  int rci = recv((SOCKET) (intptr_t) fd, (char*) buf, (int) len, flags);
  if (rci == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return rci;
}

static inline ssize_t iwn_socket_send(iwn_fd_t fd, const void *buf, size_t len, int flags) {
  if (len > (size_t) INT_MAX) {
    len = (size_t) INT_MAX;
  }
  int rci = send((SOCKET) (intptr_t) fd, (const char*) buf, (int) len, flags);
  if (rci == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return rci;
}

static inline int iwn_socket_set_nonblock(iwn_fd_t fd, bool on) {
  u_long mode = on ? 1 : 0;
  if (ioctlsocket((SOCKET) (intptr_t) fd, FIONBIO, &mode) == SOCKET_ERROR) {
    return iwn_socket_set_last_errno();
  }
  return 0;
}

static inline int iwn_socket_set_cloexec(iwn_fd_t fd) {
  (void) fd;
  return 0;
}

#else // POSIX

#include <sys/types.h>
#include <sys/socket.h> // IWYU pragma: export
#include <netinet/in.h> // IWYU pragma: export
#include <arpa/inet.h>  // IWYU pragma: export
#include <netdb.h>      // IWYU pragma: export
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>

#ifndef IWN_MSG_NOSIGNAL
#ifdef MSG_NOSIGNAL
#define IWN_MSG_NOSIGNAL MSG_NOSIGNAL
#else
#define IWN_MSG_NOSIGNAL 0
#endif
#endif

typedef socklen_t iwn_socklen_t;

static inline void iwn_socket_global_init(void) {
}

static inline iwn_fd_t iwn_socket_new(int domain, int type, int protocol) {
  return (iwn_fd_t) socket(domain, type, protocol);
}

static inline int iwn_socket_close(iwn_fd_t fd) {
  if (fd == (iwn_fd_t) -1) {
    return 0;
  }
  return close(fd);
}

static inline int iwn_socket_shutdown(iwn_fd_t fd, int how) {
  return shutdown(fd, how);
}

static inline int iwn_socket_bind(iwn_fd_t fd, const struct sockaddr *addr, iwn_socklen_t addrlen) {
  return bind(fd, addr, addrlen);
}

static inline int iwn_socket_listen(iwn_fd_t fd, int backlog) {
  return listen(fd, backlog);
}

static inline iwn_fd_t iwn_socket_accept(iwn_fd_t fd, struct sockaddr *addr, iwn_socklen_t *addrlen) {
  return (iwn_fd_t) accept(fd, addr, addrlen);
}

static inline int iwn_socket_connect(iwn_fd_t fd, const struct sockaddr *addr, iwn_socklen_t addrlen) {
  return connect(fd, addr, addrlen);
}

static inline int iwn_socket_getsockname(iwn_fd_t fd, struct sockaddr *addr, iwn_socklen_t *addrlen) {
  return getsockname(fd, addr, addrlen);
}

static inline int iwn_socket_getpeername(iwn_fd_t fd, struct sockaddr *addr, iwn_socklen_t *addrlen) {
  return getpeername(fd, addr, addrlen);
}

static inline int iwn_socket_setsockopt(iwn_fd_t fd, int level, int optname, const void *optval, iwn_socklen_t optlen) {
  return setsockopt(fd, level, optname, optval, optlen);
}

static inline int iwn_socket_getsockopt(iwn_fd_t fd, int level, int optname, void *optval, iwn_socklen_t *optlen) {
  return getsockopt(fd, level, optname, optval, optlen);
}

static inline ssize_t iwn_socket_recv(iwn_fd_t fd, void *buf, size_t len, int flags) {
  return recv(fd, buf, len, flags);
}

static inline ssize_t iwn_socket_send(iwn_fd_t fd, const void *buf, size_t len, int flags) {
  return send(fd, buf, len, flags);
}

static inline int iwn_socket_set_nonblock(iwn_fd_t fd, bool on) {
  int flags;
  while ((flags = fcntl(fd, F_GETFL, 0)) == -1 && errno == EINTR) ;
  if (flags == -1) {
    return -1;
  }
  flags = on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
  int rc;
  while ((rc = fcntl(fd, F_SETFL, flags)) == -1 && errno == EINTR) ;
  return rc;
}

static inline int iwn_socket_set_cloexec(iwn_fd_t fd) {
  int flags;
  while ((flags = fcntl(fd, F_GETFD, 0)) == -1 && errno == EINTR) ;
  if (flags == -1) {
    return -1;
  }
  int rc;
  while ((rc = fcntl(fd, F_SETFD, flags | FD_CLOEXEC)) == -1 && errno == EINTR) ;
  return rc;
}

#endif

/// Read from a nonblocking poller socket, including while holding its state lock.
static inline ssize_t iwn_socket_recv_nonblock(iwn_fd_t fd, void *buf, size_t len) {
#if !defined(_WIN32) && defined(MSG_DONTWAIT)
  // Clang's checker does not inspect MSG_DONTWAIT.
  return recv(fd, buf, len, MSG_DONTWAIT); // NOLINT(clang-analyzer-unix.BlockInCriticalSection)
#else
  return iwn_socket_recv(fd, buf, len, 0);
#endif
}

/// Keep resolver order on Unix. On Windows try IPv4 first, then the remaining addresses.
static inline struct addrinfo* iwn_socket_addr_next(struct addrinfo *first, struct addrinfo *prev) {
  struct addrinfo *p = prev ? prev->ai_next : first;
#ifdef _WIN32
  if (!prev || prev->ai_family == AF_INET) {
    for ( ; p; p = p->ai_next) {
      if (p->ai_family == AF_INET) {
        return p;
      }
    }
    p = first;
  }
  while (p && p->ai_family == AF_INET) {
    p = p->ai_next;
  }
#endif
  return p;
}
