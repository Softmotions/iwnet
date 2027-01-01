#include "iwn_socket.h"

#if defined(_WIN32)

#include <pthread.h>

static pthread_once_t _iwn_wsa_once = PTHREAD_ONCE_INIT;

static void _iwn_wsa_init(void) {
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
}

void iwn_socket_global_init(void) {
  pthread_once(&_iwn_wsa_once, _iwn_wsa_init);
}

#endif
