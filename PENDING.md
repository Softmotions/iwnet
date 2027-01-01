# Pending

New records are on the top.

## Windows: poller is socket-only, Unix domain sockets are unsupported

- The Windows poller uses `WSAPoll` for sockets and supports timeout tasks.
  It cannot poll pipe or file handles.
- HTTP listeners and WebSocket clients using `socket://` and gRPC clients and
  servers using `grpc+socket://` return `IW_ERROR_NOT_IMPLEMENTED` on Windows.

## Windows: HTTP shell scenarios remain Unix-only

- The HTTP server, proxy and HTTP/2 curl scenarios, Valgrind checks, Unix socket tests,
  `poller_pipe_test1`, `poller_proc_test2` and `tls_arm1` still require Unix.
  In particular, the process group tests use a POSIX shell and do not exercise
  Windows Job Objects.

## Autark reuses instrumented dependencies after disabling sanitizers

- Switching from `ENABLE_ASAN=1` or `ENABLE_UBSAN=1` to a plain build in the
  same cache rebuilds `libiwnet.a` but leaves `libiowow.a` and `libbinnc.a`
  instrumented. Linking tests fails with undefined `__asan_*` or `__ubsan_*`
  references. Use separate caches (`-H`) or rebuild with `./build.sh -c`.

## s2n: the client trust store also loads the system CA certificates

- `iwn_s2n_client_config_new()` loads the system trust store via `s2n_config_new()`.
  With peer verification enabled, it adds `iwn_cacerts` or the caller's CA bundle.
  Switching to `s2n_config_new_minimal()` requires a decision on whether the
  client should still trust locally installed CAs absent from the bundle.

## HTTP/1.0 request carrying `Transfer-Encoding`

- The parser accepts `Transfer-Encoding: chunked` without checking the HTTP
  version. For HTTP/1.0, RFC 9112 §6.1 requires treating the framing as faulty
  and closing the connection even if the client requests keep-alive.

## Reverse proxy: only the first request's headers are parsed

- `_token_parse()` checks the first request's headers before calling
  `_proxy_check()` at the end of the header section. After `_proxy_init()`,
  `_proxy_client_on_ready()` relays bytes directly. The upstream server must
  validate the framing of subsequent requests on the same connection.

## BearSSL adapter: TLS engine access from task threads

- `iwn_brssl_poller_adapter`'s `read`/`write` operate on the BearSSL engine
  without `pa::mtx`, while the poller event handler (`_on_ready`) holds that
  mutex while it flushes/decrypts records and invokes `on_event`. HTTP/2
  response flushes issued from a poller task
  (`iwn_http2_server.c::_conn_flush_task`) can therefore touch the engine
  concurrently with the fd event. Adding the mutex to `read`/`write` alone
  would invert the existing lock order (the event handler holds `pa::mtx` and
  then waits for the connection mutex in `on_event`), so a fix needs the event
  handler to release `pa::mtx` around `on_event` or a dedicated engine lock.
  Found while adding TLS client stress tests to a downstream project; not
  reproduced as a failure yet.
