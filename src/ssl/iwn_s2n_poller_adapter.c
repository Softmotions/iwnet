#include "iwnet.h"
#include "iwn_poller.h"
#include "iwn_poller_adapter.h"
#include "iwn_tls.h"
#include "iwn_tls_poller_adapter.h"
#include "iwn_s2n_poller_adapter.h"
#include "iwn_tls_config.h"
#include "iwn_socket.h"

#include <stdint.h>
#include <sys/types.h>
#include <s2n.h>

#include <iowow/basedefs.h>
#include <iowow/iwlog.h>
#include <iowow/iwpool.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct pa {
  struct iwn_poller_adapter     b;
  iwn_on_poller_adapter_event   on_event;
  iwn_on_poller_adapter_dispose on_dispose;
  struct iwpool *pool;
  /// TLS settings owned by the adapter, `0` when a shared config is borrowed.
  struct iwn_s2n_server_config *owned_server_config;
  struct iwn_s2n_client_config *owned_client_config;
  struct s2n_connection *conn;
  pthread_mutex_t mtx;
  bool negotiated;
  bool closed;
  bool closing;       ///< Graceful TLS close_notify shutdown in progress.
  bool custom_send;   ///< POSIX send callback replaced for shutdown (MSG_NOSIGNAL).
  bool need_read;     ///< Deliver `IWN_POLLIN` right after the handshake.
  bool write_pending; ///< s2n has buffered TLS records which are not flushed yet.
};

static pthread_once_t _s2n_init_once = PTHREAD_ONCE_INIT;
static iwrc _s2n_init_rc;

static void _s2n_init_fn(void) {
  if (s2n_init() != S2N_SUCCESS) {
    _s2n_init_rc = IW_ERROR_FAIL;
    iwlog_error("s2n | Library initialization failed: [%s] %s",
                s2n_strerror_name(s2n_errno), s2n_strerror(s2n_errno, "EN"));
    s2n_errno = S2N_ERR_T_OK;
  }
}

IW_INLINE iwrc _init(void) {
  pthread_once(&_s2n_init_once, _s2n_init_fn);
  return _s2n_init_rc;
}

static void _error(const char *op) {
  iwlog_error("s2n | %s failed: [%s] %s",
              op, s2n_strerror_name(s2n_errno), s2n_strerror(s2n_errno, "EN"));
  s2n_errno = S2N_ERR_T_OK;
}

IW_INLINE bool _is_blocked(void) {
  bool ret = s2n_error_get_type(s2n_errno) == S2N_ERR_T_BLOCKED;
  if (ret) {
    s2n_errno = S2N_ERR_T_OK;
  }
  return ret;
}

#ifdef _WIN32

static int _socket_recv_cb(void *ctx, uint8_t *buf, uint32_t len) {
  struct pa *a = ctx;
  ssize_t ret = iwn_socket_recv(a->b.fd, buf, len, 0);
  return ret < 0 ? -1 : (int) ret;
}

#endif

static int _socket_send_cb(void *ctx, const uint8_t *buf, uint32_t len) {
  struct pa *a = ctx;
  ssize_t ret = iwn_socket_send(a->b.fd, buf, len, IWN_MSG_NOSIGNAL);
  return ret < 0 ? -1 : (int) ret;
}

/// Attaches the socket to an s2n connection. Windows builds of s2n-tls do not
/// provide built-in socket I/O, so the socket is bound through custom callbacks.
static int _connection_set_fd(struct pa *a, iwn_fd_t fd) {
#ifdef _WIN32
  if (  s2n_connection_set_recv_cb(a->conn, _socket_recv_cb) != S2N_SUCCESS
     || s2n_connection_set_send_cb(a->conn, _socket_send_cb) != S2N_SUCCESS
     || s2n_connection_set_recv_ctx(a->conn, a) != S2N_SUCCESS
     || s2n_connection_set_send_ctx(a->conn, a) != S2N_SUCCESS) {
    return S2N_FAILURE;
  }
  a->custom_send = true;
  (void) fd;
  return S2N_SUCCESS;
#else
  return s2n_connection_set_fd(a->conn, (int) fd);
#endif
}

#ifndef _WIN32

/// s2n's built-in socket sender uses write() which can raise SIGPIPE when the
/// peer has already closed. Switch to the MSG_NOSIGNAL sender before shutdown.
static bool _prepare_shutdown_send(struct pa *a) {
  if (a->custom_send) {
    return true;
  }
  if (  s2n_connection_set_send_cb(a->conn, _socket_send_cb) != S2N_SUCCESS
     || s2n_connection_set_send_ctx(a->conn, a) != S2N_SUCCESS) {
    s2n_errno = S2N_ERR_T_OK;
    return false;
  }
  a->custom_send = true;
  return true;
}

#endif

static char* _read_file(struct iwpool *pool, const char *path) {
  char *ret = 0;
#ifdef _WIN32
  int fd = open(path, O_RDONLY | O_BINARY);
#else
  int fd = open(path, O_RDONLY);
#endif
  if (fd < 0) {
    return 0;
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size < 0) {
    close(fd);
    return 0;
  }
  size_t size = (size_t) st.st_size;
  ret = iwpool_alloc(size + 1, pool);
  if (!ret) {
    close(fd);
    return 0;
  }
  size_t off = 0;
  while (off < size) {
    ssize_t len = read(fd, ret + off, size - off);
    if (len < 0) {
      if (errno == EINTR) {
        continue;
      }
      close(fd);
      return 0;
    } else if (len == 0) {
      break;
    }
    off += len;
  }
  close(fd);
  ret[off] = '\0';
  return ret;
}

static char* _load_pem(struct iwpool *pool, const char *data, ssize_t len, bool in_buffer) {
  if (len < 0) {
    len = strlen(data);
  }
  if (in_buffer) {
    return iwpool_strndup2(pool, data, len);
  }
  return _read_file(pool, data);
}

IW_INLINE void _destroy(struct pa *a) {
  if (a->conn) {
    s2n_connection_free(a->conn);
  }
  // The connection must be freed before the TLS settings it references.
  iwn_s2n_server_config_free(a->owned_server_config);
  iwn_s2n_client_config_free(a->owned_client_config);
  pthread_mutex_destroy(&a->mtx);
  if (a->pool) {
    iwpool_destroy(a->pool);
  }
}

static int64_t _shutdown_step(struct pa *a);

static void _on_dispose(const struct iwn_poller_task *t) {
  struct pa *a = t->user_data;
  pthread_mutex_lock(&a->mtx);
  if (!a->closed) {
    (void) _shutdown_step(a);
    a->closed = true;
  }
  pthread_mutex_unlock(&a->mtx);
  if (a->on_dispose) {
    a->on_dispose((void*) a, a->b.user_data);
  }
  _destroy(a);
}

static ssize_t _adapter_read(struct iwn_poller_adapter *pa, uint8_t *data, size_t len) {
  struct pa *a = (void*) pa;
  if (!a->negotiated || a->closed) {
    errno = EAGAIN;
    return -1;
  }
  s2n_blocked_status blocked = S2N_NOT_BLOCKED;
  ssize_t ret = s2n_recv(a->conn, data, len, &blocked);
  if (ret < 0) {
    if (_is_blocked()) {
      errno = EAGAIN;
    } else if (s2n_error_get_type(s2n_errno) == S2N_ERR_T_CLOSED) {
      // s2n_recv returns 0 for close_notify. A bare transport EOF is an error.
      s2n_errno = S2N_ERR_T_OK;
      errno = ECONNRESET;
    } else {
      _error("read");
      errno = EIO;
    }
    return -1;
  }
  return ret;
}

static ssize_t _adapter_write(struct iwn_poller_adapter *pa, const uint8_t *data, size_t len) {
  struct pa *a = (void*) pa;
  if (a->closing || a->closed) {
    errno = EPIPE;
    return -1;
  }
  if (!a->negotiated) {
    errno = EAGAIN;
    return -1;
  }
  s2n_blocked_status blocked = S2N_NOT_BLOCKED;
  ssize_t ret = s2n_send(a->conn, data, len, &blocked);
  if (ret < 0) {
    if (_is_blocked()) {
      a->write_pending = blocked == S2N_BLOCKED_ON_WRITE;
      errno = EAGAIN;
    } else if (s2n_error_get_type(s2n_errno) == S2N_ERR_T_CLOSED) {
      s2n_errno = S2N_ERR_T_OK;
      errno = EPIPE;
    } else {
      _error("write");
      errno = EIO;
    }
    return -1;
  }
  // A partial write means TLS records are still buffered by s2n
  a->write_pending = (size_t) ret < len;
  return ret;
}

static bool _has_pending_write_bytes(struct iwn_poller_adapter *pa) {
  struct pa *a = (void*) pa;
  pthread_mutex_lock(&a->mtx);
  bool ret = a->negotiated && !a->closed && a->write_pending;
  pthread_mutex_unlock(&a->mtx);
  return ret;
}

static iwrc _arm(struct iwn_poller_adapter *a, uint32_t events) {
  // When called from the adapter event callback the poller merges the request into
  // the events armed after the callback returns, so it is never lost.
  return iwn_poller_arm_events(a->poller, a->fd, events);
}

static const char* _get_protocol_name(struct iwn_poller_adapter *pa) {
  struct pa *a = (void*) pa;
  if (!a->negotiated) {
    return 0;
  }
  return s2n_get_application_protocol(a->conn);
}

/// Flushes the pending s2n output including close_notify.
/// Returns poll events needed to continue or -1 when the connection can be closed.
static int64_t _shutdown_step(struct pa *a) {
  if (!a->conn || !a->negotiated) {
    a->closed = true;
    return -1;
  }
#ifndef _WIN32
  if (!_prepare_shutdown_send(a)) {
    a->closed = true;
    return -1;
  }
#endif
  s2n_blocked_status blocked = S2N_NOT_BLOCKED;
  if (s2n_shutdown_send(a->conn, &blocked) == S2N_SUCCESS) {
    s2n_errno = S2N_ERR_T_OK;
    a->closed = true;
    return -1;
  }
  if (_is_blocked()) {
    return blocked == S2N_BLOCKED_ON_WRITE ? IWN_POLLOUT : IWN_POLLIN;
  }
  s2n_errno = S2N_ERR_T_OK;
  a->closed = true;
  return -1;
}

static int64_t _begin_shutdown(struct pa *a) {
  a->closing = true;
  a->write_pending = false;
  int64_t events = _shutdown_step(a);
  if (events > 0) {
    iwn_poller_set_timeout(a->b.poller, a->b.fd, IWN_TLS_SHUTDOWN_TIMEOUT_SEC);
  }
  return events;
}

/// Returns poll events needed to make progress when TLS layer waits for I/O,
/// or `-1` on error.
static int64_t _next_poll(struct pa *a) {
  if (a->closed) {
    return -1;
  }
  int64_t ret = IWN_POLLIN;
  if (a->write_pending) {
    ret |= IWN_POLLOUT;
  }
  return ret;
}

static int64_t _on_ready(const struct iwn_poller_task *t, uint32_t flags) {
  struct pa *a = t->user_data;
  int64_t nflags = -1;
  bool locked = false;

  pthread_mutex_lock(&a->mtx), locked = true;

  if (a->closed) {
    goto finish;
  }
  if (a->closing) {
    nflags = _shutdown_step(a);
    goto finish;
  }

  if (!a->negotiated) {
    s2n_blocked_status blocked = S2N_NOT_BLOCKED;
    if (s2n_negotiate(a->conn, &blocked) != S2N_SUCCESS) {
      if (_is_blocked()) {
        nflags = blocked == S2N_BLOCKED_ON_WRITE ? IWN_POLLOUT : IWN_POLLIN;
      } else if (s2n_error_get_type(s2n_errno) == S2N_ERR_T_CLOSED) {
        s2n_errno = S2N_ERR_T_OK;
        a->closed = true;
      } else {
        _error("handshake");
        a->closed = true;
      }
      goto finish;
    }
    a->negotiated = true;
    a->need_read = true;
  }

  // Events requested by the consumer are returned to the poller
  int64_t requested = 0;

  bool write_delivered = false;
  if (flags & IWN_POLLOUT) {
    int64_t n = a->on_event((void*) a, a->b.user_data, IWN_POLLOUT);
    if (n == -1) {
      nflags = _begin_shutdown(a);
      goto finish;
    }
    requested |= n;
    write_delivered = true;
  }

  bool deliver_read = (flags & IWN_POLLIN) || a->need_read;
  a->need_read = false;
  uint32_t peeked = s2n_peek(a->conn);
  while (deliver_read && !a->closed) {
    int64_t n = a->on_event((void*) a, a->b.user_data, IWN_POLLIN);
    if (n == -1) {
      nflags = _begin_shutdown(a);
      goto finish;
    }
    requested |= n;
    // Data may be left decrypted by s2n in its internal record buffer
    uint32_t now = s2n_peek(a->conn);
    if (now == 0 || now >= peeked) {
      break;
    }
    peeked = now;
  }

  // s2n buffers outgoing records internally, so unlike the socket level there is
  // no backpressure which could signal the consumer to retry a delayed write.
  // Give it a write opportunity on every ready event.
  if (!write_delivered && !a->closed) {
    int64_t n = a->on_event((void*) a, a->b.user_data, IWN_POLLOUT);
    if (n == -1) {
      nflags = _begin_shutdown(a);
      goto finish;
    }
    requested |= n;
  }

  nflags = _next_poll(a);
  if (requested > 0 && nflags > 0) {
    nflags |= requested;
  }

finish:
  if (locked) {
    pthread_mutex_unlock(&a->mtx);
  }
  return nflags;
}

static iwrc _adapter_init(struct pa *a) {
  a->b.read = _adapter_read;
  a->b.write = _adapter_write;
  a->b.arm = _arm;
  a->b.get_protocol_name = _get_protocol_name;
  a->b.has_pending_write_bytes = _has_pending_write_bytes;

  pthread_mutexattr_t attr;
  pthread_mutexattr_init(&attr);
  pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
  pthread_mutex_init(&a->mtx, &attr);
  pthread_mutexattr_destroy(&attr);
  return 0;
}

static iwrc _alpn_set(struct s2n_config *config, struct iwpool *pool, const char *alpn_protocol_names) {
  if (!alpn_protocol_names) {
    return 0;
  }
  const char **pnames = iwpool_split_string(pool, alpn_protocol_names, ",", true);
  if (!pnames) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  int num = 0;
  for (const char **pn = pnames; *pn; ++pn) {
    ++num;
  }
  if (num > 0 && s2n_config_set_protocol_preferences(config, pnames, num) != S2N_SUCCESS) {
    _error("ALPN setup");
    return IWN_TLS_ERROR_HANDSHAKE;
  }
  return 0;
}

struct iwn_s2n_server_config {
  struct s2n_config *config;
  struct s2n_cert_chain_and_key *cak;
  struct iwpool *pool;
};

iwrc iwn_s2n_server_config_new(
  const struct iwn_tls_server_config_spec *spec,
  struct iwn_s2n_server_config           **out_config) {
  iwrc rc = 0;
  if (!spec || !out_config || !spec->certs || !spec->private_key) {
    return IW_ERROR_INVALID_ARGS;
  }
  *out_config = 0;
  RCRET(_init());

  struct iwpool *pool = iwpool_create_empty();
  if (!pool) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  struct iwn_s2n_server_config *config = iwpool_calloc(sizeof(*config), pool);
  if (!config) {
    iwpool_destroy(pool);
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  config->pool = pool;

  char *certs = _load_pem(pool, spec->certs, spec->certs_len, spec->certs_in_buffer);
  if (!certs) {
    iwlog_ecode_error2(IWN_TLS_ERROR_CERT_DATA, "Unable to load server certificates");
    rc = IWN_TLS_ERROR_CERT_DATA;
    goto finish;
  }
  char *private_key = _load_pem(pool, spec->private_key, spec->private_key_len, spec->private_key_in_buffer);
  if (!private_key) {
    iwlog_ecode_error2(IWN_TLS_ERROR_PRIVKEY_DATA, "Unable to load server private key");
    rc = IWN_TLS_ERROR_PRIVKEY_DATA;
    goto finish;
  }

  // The server does not verify client certificates, so the system trust store is
  // neither needed nor loaded.
  config->config = s2n_config_new_minimal();
  if (!config->config) {
    _error("config allocation");
    rc = IW_ERROR_ALLOC;
    goto finish;
  }
  config->cak = s2n_cert_chain_and_key_new();
  if (!config->cak) {
    _error("certificate allocation");
    rc = IW_ERROR_ALLOC;
    goto finish;
  }
  if (s2n_cert_chain_and_key_load_pem(config->cak, certs, private_key) != S2N_SUCCESS) {
    _error("certificate loading");
    rc = IWN_TLS_ERROR_CERT_DATA;
    goto finish;
  }
  if (s2n_config_add_cert_chain_and_key_to_store(config->config, config->cak) != S2N_SUCCESS) {
    _error("certificate store setup");
    rc = IWN_TLS_ERROR_CERT_DATA;
    goto finish;
  }
  RCC(rc, finish, _alpn_set(config->config, pool, spec->alpn_protocol_names));

finish:
  if (rc) {
    iwn_s2n_server_config_free(config);
  } else {
    *out_config = config;
  }
  return rc;
}

void iwn_s2n_server_config_free(struct iwn_s2n_server_config *config) {
  if (!config) {
    return;
  }
  if (config->config) {
    s2n_config_free(config->config);
  }
  if (config->cak) {
    s2n_cert_chain_and_key_free(config->cak);
  }
  iwpool_destroy(config->pool);
}

static iwrc _server_adapter_create(const struct iwn_tls_server_poller_adapter_spec *spec, struct pa **out) {
  iwrc rc;
  *out = 0;
  if (!spec->poller) {
    iwlog_ecode_error2(IW_ERROR_INVALID_ARGS, "No poller specified");
    return IW_ERROR_INVALID_ARGS;
  }
  if (!spec->on_event) {
    iwlog_ecode_error2(IW_ERROR_INVALID_ARGS, "No on_event specified");
    return IW_ERROR_INVALID_ARGS;
  }
  RCRET(_init());

  struct iwpool *pool = iwpool_create_empty();
  if (!pool) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  struct pa *a = iwpool_calloc(sizeof(*a), pool);
  if (!a) {
    iwpool_destroy(pool);
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  a->pool = pool;
#if defined(SO_NOSIGPIPE)
  {
    int one = 1;
    iwn_socket_setsockopt(spec->fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (iwn_socklen_t) sizeof(one));
  }
#endif
  a->b.fd = spec->fd;
  a->b.poller = spec->poller;
  a->b.user_data = spec->user_data;
  a->on_event = spec->on_event;
  a->on_dispose = spec->on_dispose;

  rc = _adapter_init(a);
  if (rc) {
    _destroy(a);
    return rc;
  }
  *out = a;
  return 0;
}

/// Starts the TLS handshake on a server adapter using `config`, which is not owned
/// by the adapter.
static iwrc _server_adapter_start(
  struct pa                                       *a,
  const struct iwn_tls_server_poller_adapter_spec *spec,
  struct s2n_config                               *config) {
  iwrc rc;

  a->conn = s2n_connection_new(S2N_SERVER);
  if (!a->conn) {
    _error("connection allocation");
    return IW_ERROR_ALLOC;
  }
  // Never block the poller thread on error blinding delays
  if (  s2n_connection_set_blinding(a->conn, S2N_SELF_SERVICE_BLINDING) != S2N_SUCCESS
     || s2n_connection_set_config(a->conn, config) != S2N_SUCCESS
     || _connection_set_fd(a, spec->fd) != S2N_SUCCESS) {
    _error("connection setup");
    return IWN_TLS_ERROR_HANDSHAKE;
  }

  rc = iwn_poller_add(&(struct iwn_poller_task) {
    .fd = spec->fd,
    .poller = spec->poller,
    .user_data = a,
    .on_ready = _on_ready,
    .on_dispose = _on_dispose,
    .timeout = spec->timeout_sec,
    .events = spec->events,
    .events_mod = spec->events_mod,
  });
  return rc;
}

iwrc iwn_s2n_server_poller_adapter_borrow(
  const struct iwn_tls_server_poller_adapter_spec *spec,
  const struct iwn_s2n_server_config              *config) {
  iwrc rc = 0;
  struct pa *a = 0;

  if (!spec || !config) {
    return IW_ERROR_INVALID_ARGS;
  }
  RCC(rc, finish, _server_adapter_create(spec, &a));
  RCB(finish, a);
  RCC(rc, finish, _server_adapter_start(a, spec, config->config));

finish:
  if (rc && a) {
    _destroy(a);
  }
  return rc;
}

iwrc iwn_s2n_server_poller_adapter(const struct iwn_tls_server_poller_adapter_spec *spec) {
  iwrc rc = 0;
  struct pa *a = 0;
  struct iwn_s2n_server_config *config = 0;

  if (!spec) {
    return IW_ERROR_INVALID_ARGS;
  }
  if (!spec->certs || !spec->private_key) {
    iwlog_ecode_error2(IW_ERROR_INVALID_ARGS, "No certs or private_key specified");
    return IW_ERROR_INVALID_ARGS;
  }
  RCC(rc, finish, iwn_s2n_server_config_new(&(struct iwn_tls_server_config_spec) {
    .tls_impl = IWN_TLS_IMPL_S2N,
    .alpn_protocol_names = spec->alpn_protocol_names,
    .certs = spec->certs,
    .certs_in_buffer = spec->certs_in_buffer,
    .certs_len = spec->certs_len,
    .private_key = spec->private_key,
    .private_key_in_buffer = spec->private_key_in_buffer,
    .private_key_len = spec->private_key_len,
  }, &config));
  RCB(finish, config);

  RCC(rc, finish, _server_adapter_create(spec, &a));
  RCB(finish, a);
  a->owned_server_config = config;
  config = 0;
  RCC(rc, finish, _server_adapter_start(a, spec, a->owned_server_config->config));

finish:
  if (rc) {
    if (a) {
      _destroy(a);
    } else {
      iwn_s2n_server_config_free(config);
    }
  }
  return rc;
}

static uint8_t _verify_host_ignore(const char *host_name, size_t host_name_len, void *data) {
  return 1;
}

struct iwn_s2n_client_config {
  struct s2n_config *config;
  struct iwpool     *pool;
};

iwrc iwn_s2n_client_config_new(
  const struct iwn_tls_client_config_spec *spec,
  struct iwn_s2n_client_config           **out_config) {
  iwrc rc = 0;
  if (!spec || !out_config) {
    return IW_ERROR_INVALID_ARGS;
  }
  *out_config = 0;
  RCRET(_init());

  struct iwpool *pool = iwpool_create_empty();
  if (!pool) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  struct iwn_s2n_client_config *config = iwpool_calloc(sizeof(*config), pool);
  if (!config) {
    iwpool_destroy(pool);
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  config->pool = pool;

  // The client verifies the peer certificates, so the system trust store is loaded
  // and the CA certificates of the spec are added to it.
  config->config = s2n_config_new();
  if (!config->config) {
    _error("config allocation");
    rc = IW_ERROR_ALLOC;
    goto finish;
  }

  if (!spec->verify_peer) {
    if (s2n_config_disable_x509_verification(config->config) != S2N_SUCCESS) {
      _error("X.509 verification setup");
      rc = IWN_TLS_ERROR_HANDSHAKE;
      goto finish;
    }
  } else {
    const char *cacerts = spec->cacerts_data;
    size_t cacerts_len = spec->cacerts_data_len;
    if (!cacerts || !cacerts_len) {
      cacerts = iwn_cacerts;
      cacerts_len = iwn_cacerts_len;
    }
    RCB(finish, cacerts = iwpool_strndup2(pool, cacerts, cacerts_len));
    if (s2n_config_add_pem_to_trust_store(config->config, cacerts) != S2N_SUCCESS) {
      _error("CA certificates loading");
      rc = IWN_TLS_ERROR_CERT_DATA;
      goto finish;
    }
    if (  !spec->verify_host
       && s2n_config_set_verify_host_callback(config->config, _verify_host_ignore, 0) != S2N_SUCCESS) {
      _error("host verification setup");
      rc = IWN_TLS_ERROR_HANDSHAKE;
      goto finish;
    }
  }
  RCC(rc, finish, _alpn_set(config->config, pool, spec->alpn_protocol_names));

finish:
  if (rc) {
    iwn_s2n_client_config_free(config);
  } else {
    *out_config = config;
  }
  return rc;
}

void iwn_s2n_client_config_free(struct iwn_s2n_client_config *config) {
  if (!config) {
    return;
  }
  if (config->config) {
    s2n_config_free(config->config);
  }
  iwpool_destroy(config->pool);
}

static iwrc _client_adapter_create(const struct iwn_tls_client_poller_adapter_spec *spec, struct pa **out) {
  iwrc rc;
  *out = 0;
  if (!spec->poller) {
    iwlog_ecode_error2(IW_ERROR_INVALID_ARGS, "No poller specified");
    return IW_ERROR_INVALID_ARGS;
  }
  if (!spec->on_event) {
    iwlog_ecode_error2(IW_ERROR_INVALID_ARGS, "No on_event specified");
    return IW_ERROR_INVALID_ARGS;
  }
  RCRET(_init());

  struct iwpool *pool = iwpool_create_empty();
  if (!pool) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  struct pa *a = iwpool_calloc(sizeof(*a), pool);
  if (!a) {
    iwpool_destroy(pool);
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  a->pool = pool;
#if defined(SO_NOSIGPIPE)
  {
    int one = 1;
    iwn_socket_setsockopt(spec->fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (iwn_socklen_t) sizeof(one));
  }
#endif
  a->b.fd = spec->fd;
  a->b.poller = spec->poller;
  a->b.user_data = spec->user_data;
  a->on_event = spec->on_event;
  a->on_dispose = spec->on_dispose;

  rc = _adapter_init(a);
  if (rc) {
    _destroy(a);
    return rc;
  }
  *out = a;
  return 0;
}

/// Starts the TLS handshake on a client adapter using `config`, which is not owned
/// by the adapter.
static iwrc _client_adapter_start(
  struct pa                                       *a,
  const struct iwn_tls_client_poller_adapter_spec *spec,
  struct s2n_config                               *config) {
  iwrc rc;

  a->conn = s2n_connection_new(S2N_CLIENT);
  if (!a->conn) {
    _error("connection allocation");
    return IW_ERROR_ALLOC;
  }
  if (  s2n_connection_set_blinding(a->conn, S2N_SELF_SERVICE_BLINDING) != S2N_SUCCESS
     || s2n_connection_set_config(a->conn, config) != S2N_SUCCESS
     || _connection_set_fd(a, spec->fd) != S2N_SUCCESS) {
    _error("connection setup");
    return IWN_TLS_ERROR_HANDSHAKE;
  }
  if (spec->host && s2n_set_server_name(a->conn, spec->host) != S2N_SUCCESS) {
    _error("server name setup");
    return IWN_TLS_ERROR_HANDSHAKE;
  }

  rc = iwn_poller_add(&(struct iwn_poller_task) {
    .fd = spec->fd,
    .poller = spec->poller,
    .user_data = a,
    .on_ready = _on_ready,
    .on_dispose = _on_dispose,
    .timeout = spec->timeout_sec,
    .events = spec->events,
    .events_mod = spec->events_mod,
  });
  return rc;
}

iwrc iwn_s2n_client_poller_adapter_borrow(
  const struct iwn_tls_client_poller_adapter_spec *spec,
  const struct iwn_s2n_client_config              *config) {
  iwrc rc = 0;
  struct pa *a = 0;

  if (!spec || !config) {
    return IW_ERROR_INVALID_ARGS;
  }
  RCC(rc, finish, _client_adapter_create(spec, &a));
  RCB(finish, a);
  RCC(rc, finish, _client_adapter_start(a, spec, config->config));

finish:
  if (rc && a) {
    _destroy(a);
  }
  return rc;
}

iwrc iwn_s2n_client_poller_adapter(const struct iwn_tls_client_poller_adapter_spec *spec) {
  iwrc rc = 0;
  struct pa *a = 0;
  struct iwn_s2n_client_config *config = 0;

  if (!spec) {
    return IW_ERROR_INVALID_ARGS;
  }
  RCC(rc, finish, iwn_s2n_client_config_new(&(struct iwn_tls_client_config_spec) {
    .tls_impl = IWN_TLS_IMPL_S2N,
    .alpn_protocol_names = spec->alpn_protocol_names,
    .cacerts_data = spec->cacerts_data,
    .cacerts_data_len = spec->cacerts_data_len,
    .verify_peer = spec->verify_peer,
    .verify_host = spec->verify_host,
  }, &config));
  RCB(finish, config);

  RCC(rc, finish, _client_adapter_create(spec, &a));
  RCB(finish, a);
  a->owned_client_config = config;
  config = 0;
  RCC(rc, finish, _client_adapter_start(a, spec, a->owned_client_config->config));

finish:
  if (rc) {
    if (a) {
      _destroy(a);
    } else {
      iwn_s2n_client_config_free(config);
    }
  }
  return rc;
}
