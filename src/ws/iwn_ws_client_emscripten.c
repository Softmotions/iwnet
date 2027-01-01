#include "iwn_ws_client.h"

#include <emscripten/websocket.h>
#include <emscripten/em_js.h>
#include <emscripten/eventloop.h>
#include <iowow/basedefs.h>
#include <iowow/iwjbn.h>
#include <iowow/iwjson.h>
#include <iowow/iwlog.h>
#include <iowow/iwxstr.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct iwn_ws_client {
  struct iwn_ws_client_spec spec;
  struct iwn_ws_client_ctx  ctx;
  int     fd;  // Stable poller handle across reconnects.
  int     socket;
  int     timer;
  uint8_t attempts;
  bool    connected;
  bool    closing;
  bool    disposed;
};

static iwrc _connect(struct iwn_ws_client *ws);
static void _retry(void *arg);

static void _disconnect(struct iwn_ws_client *ws) {
  ws->connected = false;
  if (ws->timer) {
    emscripten_clear_timeout(ws->timer);
    ws->timer = 0;
  }
  if (ws->socket > 0) {
    emscripten_websocket_close(ws->socket, 1000, 0);
    // Deleting also detaches all four JS event handlers.
    emscripten_websocket_delete(ws->socket);
    ws->socket = 0;
  }
}

static void _dispose(const struct iwn_poller_task *task) {
  struct iwn_ws_client *ws = task->user_data;
  _disconnect(ws);
  ws->disposed = true;
  ws->fd = -1;
  if (ws->spec.on_dispose) {
    ws->spec.on_dispose(&ws->ctx);
  }
}

static void _lost(struct iwn_ws_client *ws) {
  _disconnect(ws);
  if (!ws->closing && ws->attempts < ws->spec.reconnect_attempts_num && iwn_poller_alive(ws->ctx.poller)) {
    ++ws->attempts;
    ws->timer = emscripten_set_timeout(_retry, 1000 * ws->spec.reconnect_attempt_pause_sec, ws);
  } else {
    iwn_ws_client_close(ws);
  }
}

static void _retry(void *arg) {
  struct iwn_ws_client *ws = arg;
  ws->timer = 0;
  if (_connect(ws)) {
    _lost(ws);
  }
}

static void _timeout(void *arg) {
  struct iwn_ws_client *ws = arg;
  ws->timer = 0;
  _lost(ws);
}

static void _touch(struct iwn_ws_client *ws) {
  if (ws->spec.timeout_sec > 0) {
    if (ws->timer) {
      emscripten_clear_timeout(ws->timer);
    }
    ws->timer = emscripten_set_timeout(_timeout, 1000.0 * ws->spec.timeout_sec, ws);
  }
}

static bool _opened(int type, const EmscriptenWebSocketOpenEvent *ev, void *arg) {
  struct iwn_ws_client *ws = arg;
  ws->connected = true;
  ws->attempts = 0;
  _touch(ws);
  if (ws->spec.on_connected && iwn_poller_fd_ref(ws->ctx.poller, ws->fd, 1)) {
    ws->spec.on_connected(&ws->ctx);
    iwn_poller_fd_ref(ws->ctx.poller, ws->fd, -1);
  }
  return true;
}

static bool _message(int type, const EmscriptenWebSocketMessageEvent *ev, void *arg) {
  struct iwn_ws_client *ws = arg;
  if (!ws->closing && iwn_poller_fd_ref(ws->ctx.poller, ws->fd, 1)) {
    _touch(ws);
    // The Emscripten text event includes the terminating NUL.
    size_t len = ev->numBytes - (ev->isText && ev->numBytes);
    ws->spec.on_message(&ws->ctx, (const char*) ev->data, len, ev->isText ? WS_FRAME_TEXT : WS_FRAME_BINARY);
    iwn_poller_fd_ref(ws->ctx.poller, ws->fd, -1);
  }
  return true;
}

static bool _closed(int type, const EmscriptenWebSocketCloseEvent *ev, void *arg) {
  struct iwn_ws_client *ws = arg;
  if (ev->wasClean) {
    ws->closing = true;
  }
  _lost(ws);
  return true;
}

static iwrc _connect(struct iwn_ws_client *ws) {
  EmscriptenWebSocketCreateAttributes opts = { .url = ws->spec.url };
  int id = ws->socket = emscripten_websocket_new(&opts);
  if (  id <= 0 || emscripten_websocket_set_onopen_callback(id, ws, _opened)
     || emscripten_websocket_set_onmessage_callback(id, ws, _message)
     || emscripten_websocket_set_onclose_callback(id, ws, _closed)) {
    _disconnect(ws);
    return WS_ERROR_PEER_CONNECT;
  }
  _touch(ws);
  return 0;
}

// uncrustify:off
EM_JS(int, _valid_ws_url, (const char *url), {
  try {
    const u = new URL(UTF8ToString(url));
    return (u.protocol == "ws:" || u.protocol == "wss:") && !u.href.includes("#") && !u.username && !u.password;
  } catch (e) {
    return 0;
  }
});
// uncrustify:on

iwrc iwn_ws_client_open(const struct iwn_ws_client_spec *spec, struct iwn_ws_client **out) {
  if (!out) {
    return IW_ERROR_INVALID_ARGS;
  }
  *out = 0;
  if (!spec || !spec->url || !spec->poller || !spec->on_message) {
    return IW_ERROR_INVALID_ARGS;
  }
  if (spec->on_handshake || (spec->flags & WS_HANDLE_PING_PONG) || !emscripten_websocket_is_supported()) {
    return IW_ERROR_UNSUPPORTED;
  }
  if (!_valid_ws_url(spec->url)) {
    return WS_ERROR_INVALID_URL;
  }
  struct iwn_ws_client *ws = calloc(1, sizeof(*ws));
  if (!ws) {
    return IW_ERROR_ALLOC;
  }
  ws->spec = *spec;
  ws->spec.url = strdup(spec->url);
  if (!ws->spec.reconnect_attempt_pause_sec) {
    ws->spec.reconnect_attempt_pause_sec = 5;
  }
  ws->ctx = (struct iwn_ws_client_ctx) {
    .poller = spec->poller, .ws = ws, .user_data = spec->user_data
  };
  iwrc rc = ws->spec.url ? _connect(ws) : IW_ERROR_ALLOC;
  if (!rc) {
    rc = iwn_poller_add2(&(struct iwn_poller_task) {
      .fd = -1, .poller = spec->poller, .user_data = ws, .on_dispose = _dispose
    }, &ws->fd);
  }
  if (rc) {
    _disconnect(ws);
    free((void*) ws->spec.url);
    free(ws);
  } else {
    *out = ws;
  }
  return rc;
}

void iwn_ws_client_close(struct iwn_ws_client *ws) {
  if (ws && !ws->disposed) {
    ws->closing = true;
    iwn_poller_remove(ws->ctx.poller, ws->fd);
  }
}

bool iwn_ws_client_send_close(struct iwn_ws_client *ws) {
  if (!ws || !ws->connected || ws->closing || emscripten_websocket_close(ws->socket, 1000, 0)) {
    return false;
  }
  ws->closing = true;
  return true;
}

bool iwn_ws_client_is_can_destroy(struct iwn_ws_client *ws) {
  return ws && ws->disposed;
}

bool iwn_ws_client_destroy(struct iwn_ws_client *ws) {
  if (!iwn_ws_client_is_can_destroy(ws)) {
    return false;
  }
  free((void*) ws->spec.url);
  free(ws);
  return true;
}

iwn_fd_t iwn_ws_client_fd_get(struct iwn_ws_client *ws) {
  return ws ? ws->fd : -1;
}

bool iwn_ws_client_write_text(struct iwn_ws_client *ws, const void *buf, size_t len) {
  if (!ws || !ws->connected || ws->closing || !buf || len == SIZE_MAX || memchr(buf, 0, len)) {
    return false;
  }
  char *text = strndup(buf, len);
  if (!text) {
    return false;
  }
  bool ok = !emscripten_websocket_send_utf8_text(ws->socket, text);
  free(text);
  if (ok) {
    _touch(ws);
  }
  return ok;
}

bool iwn_ws_client_write_binary(struct iwn_ws_client *ws, const void *buf, size_t len) {
  if (!ws || !ws->connected || ws->closing || !buf || emscripten_websocket_send_binary(ws->socket, (void*) buf, len)) {
    return false;
  }
  _touch(ws);
  return true;
}

bool iwn_ws_client_write_json(struct iwn_ws_client *ws, struct jbl_node *json) {
  struct iwxstr *x = iwxstr_create_empty();
  bool ok = x && !jbn_as_json(json, jbl_xstr_json_printer, x, 0)
            && iwn_ws_client_write_text(ws, iwxstr_ptr(x), iwxstr_size(x));
  iwxstr_destroy(x);
  return ok;
}

static void _lookup(struct iwn_poller *p, void *data, void *arg) {
  *(struct iwn_ws_client**) arg = data;
}

static struct iwn_ws_client* _by_fd(struct iwn_poller *p, int fd) {
  struct iwn_ws_client *ws = 0;
  if (fd > 0) {
    iwn_poller_probe(p, fd, _lookup, &ws);
  }
  return ws;
}

void iwn_ws_client_close_by_fd(struct iwn_poller *p, iwn_fd_t fd) {
  iwn_ws_client_close(_by_fd(p, fd));
}

void iwn_ws_client_send_close_by_fd(struct iwn_poller *p, iwn_fd_t fd) {
  iwn_ws_client_send_close(_by_fd(p, fd));
}

bool iwn_ws_client_write_text_fd(struct iwn_poller *p, iwn_fd_t fd, const void *buf, size_t len) {
  return iwn_ws_client_write_text(_by_fd(p, fd), buf, len);
}

bool iwn_ws_client_write_binary_fd(struct iwn_poller *p, iwn_fd_t fd, const void *buf, size_t len) {
  return iwn_ws_client_write_binary(_by_fd(p, fd), buf, len);
}

bool iwn_ws_client_write_json_fd(struct iwn_poller *p, iwn_fd_t fd, struct jbl_node *json) {
  return iwn_ws_client_write_json(_by_fd(p, fd), json);
}

bool iwn_ws_client_ping(struct iwn_ws_client *ws, const void *buf, size_t len) {
  return false;
}

bool iwn_ws_client_ping_fd(struct iwn_poller *p, iwn_fd_t fd, const void *buf, size_t len) {
  return false;
}
