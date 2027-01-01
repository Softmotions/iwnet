#include "iwn_net.h"
#include "iwn_poller.h"
#include "iwnet.h"
#include "iwn_socket.h"

#include <iowow/basedefs.h>
#include <iowow/iwlog.h>

#include <stdint.h>
#include <stdio.h>

iwrc iwn_port_is_bound(const char *listen, int port_, uint32_t flags, bool *out) {
  if (port_ < 1 || !listen || !out) {
    return IW_ERROR_INVALID_ARGS;
  }
  *out = true;
  iwn_socket_global_init();

  struct addrinfo hints = {
    .ai_flags = AI_PASSIVE
  };

  if (!(flags & (IWN_IPV6 | IWN_IPV4))) {
    flags |= IWN_IPV4;
  }
  if (!(flags & (IWN_UDP | IWN_TCP))) {
    flags |= IWN_TCP;
  }

again:
  if (flags & IWN_UDP) {
    flags &= ~IWN_UDP;
    hints.ai_socktype = SOCK_DGRAM;
  } else if (flags & IWN_TCP) {
    flags &= ~IWN_TCP;
    hints.ai_socktype = SOCK_STREAM;
  }
  if (flags & IWN_IPV6) {
    flags &= ~IWN_IPV6;
    hints.ai_family = AF_INET6;
  } else if (flags & IWN_IPV4) {
    flags &= ~IWN_IPV4;
    hints.ai_family = AF_INET;
  }

  bool success = false;
  struct addrinfo *result, *rp;
  char port[32];
  snprintf(port, sizeof(port), "%d", port_);

  int rci = getaddrinfo(listen, port, &hints, &result);
  if (rci) {
    iwlog_error("Error getting local address and port: %s", gai_strerror(rci));
    return IW_ERROR_FAIL;
  }
  for (rp = result; rp && !success; rp = rp->ai_next) {
    iwn_fd_t fd = iwn_socket_new(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (fd > -1) {
#ifndef _WIN32
      const int optval = 1;
      iwn_socket_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));
#endif
      if (iwn_socket_bind(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
        success = true;
      }
      iwn_socket_close(fd);
    }
  }
  freeaddrinfo(result);

  if (success && (flags & (IWN_TCP | IWN_UDP | IWN_IPV4 | IWN_IPV6))) {
    goto again;
  }

  *out = !success;
  return 0;
}
