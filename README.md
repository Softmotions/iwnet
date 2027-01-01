# IWNET

Pure `C` asynchronous HTTP framework providing websockets client/server, SSL, reverse proxy and routing.

Works on Linux, macOS, FreeBSD and Windows (MinGW-w64). Emscripten targets browsers and Node.js.

* [Fast asynchronous HTTP server](./src/http) ([iwn_http_server.h](./src/http/iwn_http_server.h))
* [Web framework based on HTTP server](./src/http) ([iwn_wf.h](./src/http/iwn_wf.h))   
* Optional HTTP/2 server transport for HTTP server and web framework ([src/http2](./src/http2))
* Ultra fast HTTP Reverse Proxy ([iwn_http_server.h](./src/http/iwn_http_server.h))
* Websocket client and server ([iwn_ws_server.h](./src/ws/iwn_ws_server.h), [iwn_ws_client.h](./src/ws/iwn_ws_client.h))
* Low level gRPC client with no dependency on `libgrpc++` or other grpc staff. [iwn_grpc_client.h](./src/grpc/iwn_grpc_client.h)
* Low level gRPC server with no dependency on `libgrpc++` or other grpc staff. [iwn_grpc_server.h](./src/grpc/iwn_grpc_server.h)
* Poller reactor ([iwn_poller.h](./src/poller/iwn_poller.h))
* TLS layer with selectable backends ([iwn_tls.h](./src/ssl/iwn_tls.h), [iwn_tls_poller_adapter.h](./src/ssl/iwn_tls_poller_adapter.h))
* Manager of child processes ([iwn_proc.h](./src/poller/iwn_proc.h))
* Timer ([iwn_scheduler.h](./src/poller/iwn_scheduler.h))

## Build options

Build options are set as environment variables, for example:

```sh
IWN_ENABLE_GRPC=1 IWN_ENABLE_S2N=1 BUILD_TYPE=Debug ./build.sh -c
```

| Option                     | Default   | Meaning                                                                                  |
| -------------------------- | --------- | ---------------------------------------------------------------------------------------- |
| `IWN_ENABLE_GRPC`          | `0`       | Build native gRPC with libhive or binary gRPC-Web in browsers.                            |
| `IWN_EMSCRIPTEN_NODE`      | `0`       | Use Node.js raw TCP sockets with the wasm32 toolchain.                                    |
| `IWN_ENABLE_HTTP2`         | `0`       | Build the HTTP/2 server transport (requires libhive).                                     |
| `IWN_ENABLE_S2N`           | `0`       | Build the AWS s2n-tls TLS backend (fetched and compiled, needs `cmake` + OpenSSL `libcrypto`). |
| `IWN_S2N_OPENSSL_DIR`      | auto      | Windows/MinGW OpenSSL prefix used by s2n-tls (`include/`, `lib`/`lib64` `libcrypto.a`).       |
| `IWNET_BUILD_SHARED_LIBS`  | `0`       | Also build `libiwnet` as a shared library.                                                |
| `IWNET_BUILD_TESTS`        | `0`       | Build the test cases.                                                                     |
| `IWNET_RUN_TESTS`          | `0`       | Build and run the test cases.                                                             |
| `ENABLE_ASAN`              | `0`       | Build with the AddressSanitizer.                                                          |
| `ENABLE_UBSAN`             | `0`       | Build with the UndefinedBehaviorSanitizer.                                                |
| `ENABLE_DEBINFO`           | `0`       | Keep debug information in a `Release` build.                                              |
| `BUILD_TYPE`               | `Release` | `Release` or `Debug` build. `Debug` uses `-O0`, enables assertions and `-Werror`.         |
| `CC`                       | auto      | C compiler (`clang` is preferred, it enables the optional blocks API).                    |

The external dependency sources can be overridden with `IOWOW_URL`, `LIBHIVE_URL` and
`IWN_S2N_URL`. The defaults use pinned iowow and s2n-tls releases and the libhive
`main` branch. With `IWN_ENABLE_HTTP2=1`
(or `IWN_ENABLE_GRPC=1` outside browsers) the libhive static library and its public header are
installed next to `libiwnet` (`libhive.a` in the library directory and
`include/hive.h`); `libiwnet.pc` exports the prefix include directory, so code
that drives a libhive session directly (for example an HTTP/2 client) can
`#include <hive.h>`. The s2n-tls build can be tuned
with `IWN_S2N_CMAKE_ARGS` (extra CMake arguments) and `IWN_S2N_LIBS` (libraries required to
link it, `-lcrypto` by default on Unix). s2n-tls stacktraces are disabled by default to avoid the
`execinfo` link dependency on BSD systems; pass `IWN_S2N_CMAKE_ARGS="-DS2N_STACKTRACE=ON"`
(and the required libraries in `IWN_S2N_LIBS`) to re-enable them. A complete list of the
available options is printed by:

```sh
./build.sh -l
```

## TLS implementations

TLS connections are handled by a selectable backend (`iwn_tls_impl_e`):

* `IWN_TLS_IMPL_BEARSSL` — BearSSL, TLS 1.2, no external dependencies. This is the default.
* `IWN_TLS_IMPL_S2N` — [AWS s2n-tls](https://github.com/aws/s2n-tls), TLS 1.2 and TLS 1.3.

s2n-tls support is optional and enabled with `IWN_ENABLE_S2N=1`. The build fetches and
compiles a pinned s2n-tls release, so `cmake` (3.13 or newer) and OpenSSL `libcrypto`
development files are required:

```sh
  IWN_ENABLE_S2N=1 ./build.sh -c
```

On Linux and FreeBSD `libcrypto` is part of the base system. On macOS OpenSSL is usually
provided by Homebrew (keg-only), so point both the s2n-tls build and the final link to it:

```sh
  IWN_ENABLE_S2N=1 \
    IWN_S2N_CMAKE_ARGS="-DCMAKE_PREFIX_PATH=$(brew --prefix openssl)" \
    IWN_S2N_LIBS="-L$(brew --prefix openssl)/lib -lcrypto" \
    ./build.sh -c
```

On Windows/MinGW-w64 s2n-tls uses custom socket I/O callbacks and requires a
static OpenSSL `libcrypto.a` for the target toolchain. Set `IWN_S2N_OPENSSL_DIR` to the
absolute OpenSSL prefix containing `include/` and `lib64/` or `lib/`. It defaults to
the toolchain sysroot for cross builds and `/mingw64` in a native MSYS2 MinGW64 shell.

```sh
# Native MSYS2 MinGW64
CC=gcc IWN_ENABLE_S2N=1 IWN_S2N_OPENSSL_DIR=/mingw64 ./build.sh

# Cross compilation from Linux
IWN_ENABLE_S2N=1 IWN_S2N_OPENSSL_DIR=/path/to/mingw-openssl \
  ./build.sh --toolchain=toolchains/windows-x86_64.autark -H autark-cache/windows-s2n
```

The default Windows link selects `libcrypto.a` even when `libcrypto.dll.a` is
also installed and adds the Winsock and CryptoAPI libraries. The build script
removes the ELF-only `-Wa,--noexecstack` flag from the fetched s2n-tls sources.

The backend is selected per server/client with the `tls_impl` field of
`iwn_http_server_ssl_spec`, `iwn_grpc_server_spec::ssl`, `iwn_grpc_client_spec::ssl`
and `iwn_ws_client_spec`. The zero value (and the default when the field is not set)
is `IWN_TLS_IMPL_BEARSSL`.

```c
struct iwn_http_server_ssl_spec ssl = {
  .certs = "server-cert.pem",
  .private_key = "server-key.pem",
  .certs_len = -1,
  .private_key_len = -1,
  .tls_impl = IWN_TLS_IMPL_S2N,
};
```

Use `iwn_tls_impl_available()` to check whether the requested backend is compiled in.

With either backend the HTTP server parses its certificate chain and private key
once per TLS configuration. Each accepted connection has its own TLS state and
borrows the current configuration. On connection teardown both backends attempt to
flush a TLS `close_notify` alert before the transport is closed; if the nonblocking
flush cannot complete (or the peer has already gone), the connection is still
released.

## Build from sources

**Prerequisites**

* Linux, macOS, FreeBSD or Windows (MinGW-w64)
* gcc or clang compiler (clang is preferred since allows code blocks API provided by this project)
* pkgconf or pkg-config
* Windows builds require MinGW-w64 (including winpthreads) and its import libraries (`ws2_32`, `advapi32`); on Windows run the build from an MSYS2/MinGW shell

Builds powerd by [Autark](https://github.com/Softmotions/autark)

```sh
./build.sh
```

**Installation**

```sh
./build.sh --prefix=$HOME/.local
```

**Tests**

The test cases are built and run by:

```sh
IWNET_RUN_TESTS=1 ./build.sh -c

# Run only the cases whose name contains "echo" or "multipart"
IW_TEST_FILTER=echo,multipart IWNET_RUN_TESTS=1 ./build.sh -c
```

The C test cases are [iwtests.h](./src/iwtests.h) suites, see [TESTS.md](./TESTS.md)
for the harness documentation and the project specific test layout.

## Emscripten wasm32

Use a separate cache for each target. Both builds produce static libraries
and run callbacks on the JavaScript event loop without worker threads.
The tests use Emscripten 6.0.13-git, Firefox in headless mode with Python 3,
and Node.js 24. The Node.js build needs an SDK with `NODERAWSOCKETS` and
asynchronous `epoll_wait` support.

```sh
# Browser client, including optional gRPC-Web
IWNET_RUN_TESTS=1 IWN_ENABLE_GRPC=1 ./build.sh \
  --toolchain=toolchains/emscripten-wasm32.autark -H autark-cache/web

# Node.js clients and servers, including optional HTTP/2 and gRPC
IWNET_RUN_TESTS=1 IWN_EMSCRIPTEN_NODE=1 IWN_ENABLE_HTTP2=1 IWN_ENABLE_GRPC=1 \
  ./build.sh --toolchain=toolchains/emscripten-wasm32.autark -H autark-cache/node
```

Add `--prefix=/path/to/install` to install. Point `PKG_CONFIG_PATH` at
`/path/to/install/lib/pkgconfig` and link with
`emcc app.c $(pkg-config --static --cflags --libs libiwnet) -o app.js`.
Omit `IWNET_RUN_TESTS` to build without the test runners.

### Browsers

* [iwn_fetch_start](src/wasm/iwn_fetch.h) copies the request and delivers a
  buffered response. The handle expires when the callback starts.
  `iwn_fetch_cancel` completes a pending request synchronously.
* [WebSocket clients](src/ws/iwn_ws_client.h) use `ws://` or `wss://`.
  The browser handles TLS, cookies, origin checks and control frames.
  Custom handshake headers and manual ping/pong are unsupported.
  The client fd is a poller handle that stays valid across retries.
* Timers run automatically. `iwn_poller_poll` returns immediately.
  Keep callback data alive until disposal and destroy the client from
  `on_dispose`. HTTP requests have their own lifetime outside the poller.
* [iwn_grpc_web_call](src/grpc/iwn_grpc_web.h) needs a binary gRPC-Web
  endpoint with appropriate CORS headers. It accepts a single protobuf
  request and delivers uncompressed messages after buffering the response.
  Streaming uploads, text framing and compressed messages are unsupported.

Browser builds exclude raw sockets, servers, local TLS engines and libhive.

### Node.js

`iwn_poller_poll` yields to Node.js through Asyncify while waiting for TCP
events or timers. Use a single poller loop and keep callbacks short.
The loopback tests cover HTTP/1.1, WebSockets and BearSSL, plus HTTP/2 and
gRPC when enabled. The latter two use a build-local copy of libhive with a
wasm32 stream layout check. Process management, threaded polling and s2n
are unavailable on both wasm32 targets.

## Windows (MinGW-w64)

Cross compilation from Linux using the MinGW-w64 toolchain:

```sh
./build.sh --toolchain=toolchains/windows-x86_64.autark -H autark-cache/windows-x86_64
```

The native MSYS2/MinGW64 shell can be used as well (`CC=gcc ./build.sh`). The
Windows build produces `libiwnet.a` and, with `IWNET_BUILD_SHARED_LIBS=1`,
`libiwnet.dll` together with its import library `libiwnet.dll.a`. The default iowow
release includes the MinGW-w64 support needed by this build.

Windows specifics and current limitations:

* The poller uses `WSAPoll`; polled descriptors must be sockets (plain pipes and
  file handles are not pollable). Timeout tasks (`IWN_POLLTIMEOUT`) are supported.
* Unix domain sockets (`socket://` listen addresses, websocket URLs and
  `grpc+socket://` gRPC URLs) are not supported; gRPC over TCP (`grpc://`,
  `grpc+plaintext://`) works.
* `iwn_proc` uses `CreateProcess` with dedicated I/O threads instead of poller
  pipes; `kill_process_group` is implemented with Windows Job Objects.
* The HTTP/2 server transport (`IWN_ENABLE_HTTP2=1`) and gRPC client/server
  (`IWN_ENABLE_GRPC=1`) are supported on Windows over TCP with BearSSL TLS.
  AWS s2n-tls (`IWN_ENABLE_S2N=1`) is also supported on Windows/MinGW-w64 and
  requires a MinGW OpenSSL `libcrypto.a` via `IWN_S2N_OPENSSL_DIR`.
* `iwn_proc_spec::on_fork_child` runs in the parent before `CreateProcess`.
  The child can write to `comm_fds[1]` and read from `comm_fds[2]` using the
  inherited Windows handles. Spawn returns `IW_ERROR_OVERFLOW` if a handle
  cannot be passed through the existing `int` array.
* `IWNET_RUN_TESTS=1` runs the portable poller, process, HTTP parser, web
  framework, BearSSL, WebSocket and gRPC suites. The HTTP server/proxy and HTTP/2
  curl shell scenarios, Unix socket, pipe and process group tests, `tls_arm1` and
  Valgrind checks remain Unix-only.

### Testing under Wine

Autark builds the test helpers, statically links the MinGW thread runtime
into the tests and stages the WebSocket certificates. On a Linux host with
Wine installed, run the suite with:

```sh
WINEPREFIX="$PWD/autark-cache/wine" WINEDEBUG=-all \
  IWNET_RUN_TESTS=1 BUILD_TYPE=Debug \
  ./build.sh --toolchain=toolchains/windows-x86_64.autark -H autark-cache/windows-x86_64
```

The cross build uses the toolchain runner when configured and defaults to
`wine`. Native Windows builds run the executables directly. Set
`IWNET_BUILD_TESTS=1` on its own to build the tests without running them.
With `IWN_ENABLE_S2N=1` the WebSocket TLS tests are additionally executed with
`IWN_TEST_TLS=s2n`.

To run the s2n-tls tests and check the HTTP server under Wine, set the path
to the MinGW OpenSSL installation and run these commands from the project root.
The last command starts the server in the foreground.

```sh
R=autark-cache/windows-s2n-debug
export WINEPREFIX="$PWD/autark-cache/wine" WINEDEBUG=-all
IWN_ENABLE_S2N=1 IWN_S2N_OPENSSL_DIR=/path/to/mingw-openssl \
  IWNET_RUN_TESTS=1 BUILD_TYPE=Debug \
  ./build.sh --toolchain=toolchains/windows-x86_64.autark -H "$R"
(cd "$R/src/http/tests" && IWN_TEST_TLS=s2n wine ./server1.exe --ssl --port 9393)
```

In another terminal, check the response and the echoed body. Stop the server
with Ctrl+C in the first terminal.

```sh
curl -kfsS --resolve localhost:9393:127.0.0.1 https://localhost:9393/
curl -kfsS --resolve localhost:9393:127.0.0.1 -d 'hello' https://localhost:9393/echo
```

With `IWN_ENABLE_GRPC=1` the gRPC suite can also be run against the host Python
servers through Wine (plaintext and TLS):

```sh
R=autark-cache/windows-x86_64
GRPC_TEST_RUNNER=wine sh src/grpc/tests/tests.sh --bin-dir "$R/src/grpc/tests"
GRPC_TEST_RUNNER=wine sh src/grpc/tests/tests.sh --bin-dir "$R/src/grpc/tests" --ssl
```

With `IWN_ENABLE_HTTP2=1` the HTTP/2 server transport can be checked manually
under Wine using host `curl`:

```sh
(cd "$R/src/http/tests" && wine ./server1.exe --http2 --port 9393 &)
curl --http2-prior-knowledge http://localhost:9393/
# With --ssl: curl --http2 -k https://localhost:9393/
```



# Asynchronous HTTP Framework

## Examples
### Simple echo server

```sh
  ./echo_http_server --ssl
 
  curl -k -XPUT -d'Hello' https://localhost:8080/echo
  Hello
  I'm an echo web server
```

echo_http_server.c

```c
#include "iwn_wf.h"

#include <iowow/iwconv.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <errno.h>

static struct iwn_poller *poller;
static struct iwn_wf_ctx *ctx;

static void _on_signal(int signo) {
  fprintf(stderr, "\nExiting...\n");
  iwn_poller_shutdown_request(poller);
}

static int _handle_echo(struct iwn_wf_req *req, void *user_data) {
  fprintf(stderr, "Echo handler called\n");
  iwn_http_response_printf(req->http, 200, "text/plain", "%.*s\n%s\n",
                           (int) req->body_len, req->body, (char*) user_data);
  return IWN_WF_RES_PROCESSED;
}

int main(int argc, char *argv[]) {
  signal(SIGPIPE, SIG_IGN);
  if (  signal(SIGTERM, _on_signal) == SIG_ERR
     || signal(SIGINT, _on_signal) == SIG_ERR) {
    return EXIT_FAILURE;
  }

  iwrc rc = 0;
  bool ssl = false;
  int port = 8080;

  for (int i = 1; i < argc; ++i) {
    if (strcmp(argv[i], "--ssl") == 0) {
      ssl = true;
    } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
      port = iwatoi(argv[i + 1]);
    }
  }
  RCC(rc, finish, iw_init());              // Init iowow runtime, logging, etc..
  RCC(rc, finish, iwn_wf_create(0, &ctx)); // Create web server context
  RCC(rc, finish, iwn_wf_route(&(struct iwn_wf_route) {
    .ctx = ctx,
    .pattern = "/echo",
    .handler = _handle_echo,
    .user_data = "I'm an echo web server",
    .flags = IWN_WF_PUT | IWN_WF_POST
  }, 0));

  RCC(rc, finish, iwn_poller_create(0, 0, &poller));

  struct iwn_wf_server_spec spec = {
    .listen = "localhost",
    .port   = port,
    .poller = poller,
  };
  if (ssl) {
    spec.ssl.private_key = "./server-eckey.pem";
    spec.ssl.private_key_len = -1;
    spec.ssl.certs = "./server-ecdsacert.pem";
    spec.ssl.certs_len = -1;
  }

  // Print out a routes configuration.
  iwn_wf_route_print(ctx->root, stderr);
  // Configure HTTP server.
  RCC(rc, finish, iwn_wf_server(&spec, ctx));
  fprintf(stderr,
          "\nOpen terminal and run:\n\tcurl -k -XPUT -d'Hello' %s://%s:%d\n",
          (ssl ? "https" : "http"),
          spec.listen,
          spec.port);

  // Start fds poller reactor.
  iwn_poller_poll(poller);

finish:
  iwn_poller_destroy(&poller);
  if (rc) {
    iwlog_ecode_error3(rc);
    return EXIT_FAILURE;
  } else {
    return EXIT_SUCCESS;
  }
}
```

### Todo list REST API server

[todolist_http_server.c](https://github.com/Softmotions/iwnet/tree/master/src/http/examples/todolist_http_server.c)

```sh
./todolist_http_server --ssl
0001 [root:*] 
0002   [/todo> ALL
0003     {create:/([a-zA-z]+[a-z0-9A-Z]*)] PUT
0004     {get:/([0-9]+)] GET
0005     {remove:/([0-9]+)] DELETE
0006     [list:*] GET
0007     [done:*] POST

 Create a new 'Hello' todo entry:
	curl -k -XPUT -d'Say Hello' https://localhost:8080/todo/Hello
	curl -k -XPUT -d'Say Hello' https://localhost:8080/todo/Hello?done=1

 List all todo list items:
	curl -k https://localhost:8080/todo

 Get task #1 details:
	curl -k https://localhost:8080/todo/1

 Remove task #2 from todo list:
	curl -k -XDELETE https://localhost:8080/todo/2

 Update done status of task #2:
	curl -k -XPOST -d'id=2&done=1' https://localhost:8080/todo
```

### More examples 

You may find many helpful code examples by looking into 
[framework test code](https://github.com/Softmotions/iwnet/tree/master/src/http/tests)

* [server2.c](https://github.com/Softmotions/iwnet/tree/master/src/http/tests/server2.c)
* [server1.c](https://github.com/Softmotions/iwnet/tree/master/src/http/tests/server1.c)
* [HTTP Proxy: proxy1.c](https://github.com/Softmotions/iwnet/tree/master/src/http/tests/proxy1.c)

## HTTP/2

The HTTP server can transparently serve HTTP/1.1 and HTTP/2 clients on the same
listening socket. HTTP/2 is negotiated by TLS ALPN (`h2`) or, on plain text
connections, by the HTTP/2 connection preface (prior knowledge). The HTTP/1.1
`Upgrade: h2c` mechanism (RFC 9113 §3.2) is not supported.

HTTP/2 support is optional and requires the library to be built with
`IWN_ENABLE_HTTP2=1` (it depends on [libhive](https://github.com/Softmotions/libhive)).
The server opts in with `iwn_http_server_spec::http2` (`iwn_wf_server_spec::http2`
for the web framework). Requests are delivered to the very same request handler
and the `iwn_http_req` API (as well as the `iwn_wf` web framework) works
unchanged. Use `iwn_http_request_is_http2()` to detect the transport if needed.

```sh
  # Build with HTTP/2 support
  IWN_ENABLE_HTTP2=1 ./build.sh -c

  # Plain text HTTP/2 (prior knowledge)
  curl --http2-prior-knowledge http://localhost:8080/

  # HTTP/2 over TLS (ALPN)
  curl --http2 -k https://localhost:8443/
```

### HTTP/2 transport limitations

The HTTP/2 transport is a server side transport. Some HTTP/1.1 specific features
have no HTTP/2 counterpart:

* **Thread safety.** Of the response API only the *data* writes and the stream
  control calls are thread safe: `iwn_http_response_chunk_write()`,
  `iwn_http_response_stream_write()`, `iwn_http_response_chunk_end()`,
  `iwn_http_response_stream_end()` and `iwn_http_request_abort()` may be called
  from any thread; such calls are queued on the connection and applied by the
  connection thread. Response status/header setters and
  `iwn_http_response_stream_start()` must be called from the request handler
  thread.
* **Timeouts.** `iwn_http_server_spec::request_timeout_sec` is a whole-connection
  inactivity timeout. A quiet but healthy long-lived streaming request is
  terminated by it as well, since there is no per-stream idle timeout. Servers
  which serve such requests should disable the timeout (`request_timeout_sec = -1`)
  or keep it above the longest expected period of a completely idle stream.
* **Keep-alive.** An HTTP/2 connection is shared by concurrent streams and lives
  as long as both peers need it, so `iwn_http_connection_set_keep_alive()` and
  `iwn_http_connection_set_automatic()` have no effect on HTTP/2 requests.
* **Websocket.** Websocket over HTTP/2 (RFC 8441 extended `CONNECT`) is not
  implemented. `iwn_http_connection_set_upgrade()` and
  `iwn_http_inject_poller_events_handler()` are no-ops for HTTP/2 requests, so a
  websocket server must stay on HTTP/1.1.
* **Reverse proxy.** The `iwn_http_proxy_*` API is not available for requests
  served by the HTTP/2 transport, `iwn_http_proxy_url_set()` and friends return
  `false`.



# gRPC client and server

Lightweight asynchronous gRPC client and server for C built on top of HTTP/2 and the iwnet poller infrastructure.
This is a low level API that operates on already serialized Protocol Buffers messages and does not require generated
protobuf stubs. The module is experimental at this time and needs more testing.

## Features

- Unary RPC
- Server streaming
- Client streaming
- Bidirectional streaming
- Low level gRPC server with request dispatch by service path
- TLS with ALPN
- Plaintext HTTP/2 connections
- UNIX domain sockets (Unix hosts only; `grpc+socket://` is not supported on Windows)
- gRPC message compression negotiation
- gRPC status and error handling
- Asynchronous operation using `iwn_poller`
- Request cancellation
- Multiple concurrent HTTP/2 streams

## How to enable iwnet gRPC

Turn ON `IWN_ENABLE_GRPC` flag.

```sh
IWN_ENABLE_GRPC=1 .. ./build.sh ...
```

Call `iwn_grpc_init()` once before using the client or the server.

## Connection URLs

Supported URL schemes:

```text
grpc://host[:port]
grpc+plaintext://host[:port]
grpc+socket:///path/to/socket
```

`grpc://` establishes a TLS connection. For a server, the TLS certificate and private key are configured with
`iwn_grpc_server_spec::ssl`.

The client uses ports `443` and `80` by default. The server listens on port `50051` by default.

Windows (MinGW-w64) builds support TCP connections (`grpc://` and `grpc+plaintext://`)
with BearSSL TLS; `grpc+socket://` returns `IW_ERROR_NOT_IMPLEMENTED` on Windows.

## Client

### Opening a client

```c
struct iwn_grpc_client_spec spec = {
  .url = "grpc+plaintext://localhost:50051",
  .poller = poller,
  .on_handshake = on_handshake,
  .on_closed = on_closed,
  .on_error = on_error,
  .on_destroy = on_destroy,
};

struct iwn_grpc_client *client = 0;

iwrc rc = iwn_grpc_client_open(&spec, &client);
```

### Opening a request

Request messages are passed as serialized protobuf data using `struct iwn_val`.

```c
struct iwn_grpc_req_spec spec = {
  .client = client,
  .path = "/helloworld.Greeter/SayHello",
  .on_message = on_message,
  .on_error = on_request_error,
  .on_closed = on_request_closed,
  .on_destroy = on_request_destroy,
};

struct iwn_val msg = {
  .buf = protobuf_data,
  .len = protobuf_data_len,
};

uint32_t req_id;

iwrc rc = iwn_grpc_client_request_open(
  &spec,
  &msg,
  0,       // identity encoding
  &req_id);
```

The message data is copied internally before the function returns. Ownership of the supplied `struct iwn_val` and its
buffer remains with the caller. Incoming protobuf messages are delivered through:

```c
void (*on_message)(struct iwn_grpc_req_message*, bool *out_continue);
```

The client does not decode protobuf messages.

### Authorization

The `authorization` HTTP/2 header can be set for the whole client:

```c
struct iwn_grpc_client_spec spec = {
  .url = "grpc://api.example.com",
  .poller = poller,
  .authorization = "Bearer <token>",
  ...
};
```

or per request, overriding the client value:

```c
struct iwn_grpc_req_spec spec = {
  .client = client,
  .path = "/grpc.example.Service/Method",
  .authorization = "Bearer <token>",
  ...
};
```

Per-request authorization is used when the credential is obtained after the client connection is established
(for example by an authentication RPC) or when it is renewed during the session lifetime. The value is copied before
`iwn_grpc_client_request_open()` returns.

### Streaming messages

Enable client-side streaming with:

```c
struct iwn_grpc_req_spec spec = {
  .client = client,
  .path = "/helloworld.Greeter/SayHelloBidiStream",
  .client_streaming = true,
  ...
};
```

Additional messages can then be queued with:

```c
iwn_grpc_client_stream_next_message(ctx, &msg, false);
```

Send the final message with:

```c
iwn_grpc_client_stream_next_message(ctx, &msg, true);
```

The `stop_streaming` argument closes the client-to-server side of the gRPC stream after the queued message has been sent.
`on_outgoing_messages_queue_drained` is called whenever the outgoing message queue becomes empty.

### Request contexts

A request can be accessed asynchronously by its HTTP/2 stream ID:

```c
struct iwn_grpc_req_ctx ctx;

if (iwn_grpc_client_acquire_request_ctx(client, req_id, &ctx)) {
  // Use ctx.
  ...
  iwn_grpc_client_release_request_ctx(&ctx);
}
```

Every successfully acquired request context must be released.
To cancel an active request:

```c
iwn_grpc_client_request_cancel(&ctx);
```

This terminates the HTTP/2 stream with `RST_STREAM(CANCEL)`.

### Closing the client

```c
iwn_grpc_client_close(client);
```

The shutdown is asynchronous. `on_closed` is called when the network connection has been closed, and `on_destroy` is
called immediately before the client and its resources are destroyed.

After the client has been destroyed, all client and request handles are invalid.

## Server

### Opening a server

```c
static iwrc on_request(struct iwn_grpc_server_req *req) {
  if (!req->path || strcmp(req->path, "/helloworld.Greeter/SayHello") != 0) {
    return GRPC_ERROR_UNIMPLEMENTED;
  }
  return 0;
}

static void on_message(struct iwn_grpc_server_msg *msg, bool *out_continue) {
  iwrc rc = iwn_grpc_server_req_write_message(msg->req, &msg->msg, msg->compressed);
  if (rc) {
    *out_continue = false;
  }
}

static void on_request_end(struct iwn_grpc_server_req *req) {
  iwn_grpc_server_req_end(req, 0, 0);
}

struct iwn_grpc_server_spec spec = {
  .url = "grpc+plaintext://0.0.0.0:50051",
  .poller = poller,
  .on_request = on_request,
  .on_message = on_message,
  .on_request_end = on_request_end,
};

struct iwn_grpc_server *server = 0;

iwrc rc = iwn_grpc_server_open(&spec, &server);
```

A plaintext server example is shown above. For `grpc://` the TLS settings are required:

```c
struct iwn_grpc_server_spec spec = {
  .url = "grpc://0.0.0.0:50051",
  .poller = poller,
  .ssl = {
    .certs = "server-cert.pem",
    .private_key = "server-key.pem",
    .certs_len = -1,       // strlen()
    .private_key_len = -1, // strlen()
  },
  ...
};
```

PEM data can be passed directly with `certs_in_buffer = true` / `private_key_in_buffer = true`.

The TLS backend is selected by `iwn_grpc_server_spec::ssl::tls_impl` and
`iwn_grpc_client_spec::ssl::tls_impl`. `IWN_TLS_IMPL_BEARSSL` (TLS 1.2) is the default,
`IWN_TLS_IMPL_S2N` (TLS 1.2/1.3) is available when the library is built with
`IWN_ENABLE_S2N=1`.

Server defaults:

- `grpc.max_message_bytes` — `1048576`
- `grpc.max_concurrent_streams` — `256`
- `grpc.accept_encoding` — `identity`
- `flags` — `0`; set `IWN_GRPC_LOG_QUIET` to reduce connection logging.

### Request callbacks

```c
iwrc (*on_request)(struct iwn_grpc_server_req*);
void (*on_message)(struct iwn_grpc_server_msg*, bool *out_continue);
void (*on_request_end)(struct iwn_grpc_server_req*);
void (*on_request_closed)(const struct iwn_grpc_server_req*);
void (*on_request_destroy)(const struct iwn_grpc_server_req*);
```

- `on_request` is called when the request headers are received. The handler dispatches by `req->path`.
  Returning a non zero `iwrc` finishes the request with the corresponding gRPC status.
- `on_message` is called for every incoming message. Set `out_continue` to `false` to stop delivering further
  request messages. Messages are delivered in their original compressed form; `msg->compressed` and
  `req->data_encoding` describe the payload.
- `on_request_end` is called when the client side of the request stream is closed.
- `on_request_closed` is called when the request stream is closed.
- `on_request_destroy` is called before the request and its resources are destroyed.

Request fields:

```c
struct iwn_grpc_server_req {
  iwrc rc;
  struct iwn_grpc_server_conn_ctx conn_ctx;
  const char *path;          // :path
  const char *authority;     // :authority
  const char *method;        // :method
  const char *content_type;  // content-type
  const char *authorization; // authorization
  const char *data_encoding; // grpc-encoding
  uint32_t stream_id;
  void *user_data;           // Free for handler state
  void *impl;
};
```

`req->user_data` is the place to keep per-request handler state. Free it in `on_request_destroy`.

The request handle is valid only while the request is alive. Use
`iwn_grpc_server_req_ref()` / `iwn_grpc_server_req_unref()` if the handle has to be retained beyond a callback.

### Sending a response

Response headers are sent automatically by the first `iwn_grpc_server_req_write_message()` call using
`identity` encoding. To use another response encoding, write the headers explicitly first:

```c
iwn_grpc_server_req_write_headers(req, "gzip");
```

Queue response messages:

```c
struct iwn_val msg = {
  .buf = protobuf_data,
  .len = protobuf_data_len,
};

iwn_grpc_server_req_write_message(req, &msg, false);
```

The message is copied before the function returns. The `compressed` argument sets the gRPC per-message compressed flag.

Finish the response:

```c
iwn_grpc_server_req_end(req, 0, 0);
```

Queued messages are sent before the gRPC trailers. If neither response headers nor messages were written,
`iwn_grpc_server_req_end()` produces a trailers-only response.

To report an error, pass an `iwrc` error code and an optional message:

```c
iwn_grpc_server_req_end(req, GRPC_ERROR_NOT_FOUND, "not found");
```

The error code is mapped to a gRPC status, and `message` is sent as a percent-encoded `grpc-message` trailer.

To abort the stream immediately:

```c
iwn_grpc_server_req_cancel(req);
```

This terminates the HTTP/2 stream with `RST_STREAM(CANCEL)`.

### RPC modes

The same response API implements all gRPC modes:

| Mode | Server implementation |
|---|---|
| Unary | Reply in `on_message`, finish in `on_request_end`. |
| Server streaming | Write several messages in `on_request_end`, then call `iwn_grpc_server_req_end()`. |
| Client streaming | Accumulate request messages in `on_message`, reply once in `on_request_end`. |
| Bidirectional streaming | Reply from `on_message` and finish in `on_request_end`. |

The server does not decode protobuf messages.

### Connection and server callbacks

```c
void (*on_closed)(struct iwn_grpc_server_conn_ctx*);
void (*on_error)(struct iwn_grpc_server_conn_ctx*);
void (*on_destroy)(struct iwn_grpc_server_ctx*);
```

- `on_closed` is called when a network connection is closed. It is called after the `on_request_closed` callbacks of
  the requests belonging to that connection.
- `on_error` is called on a generic HTTP/2 session error. The error is available as `ctx->rc`.
- `on_destroy` is called before the server and its resources are destroyed.

### Closing the server

```c
iwn_grpc_server_close(server);
```

The shutdown is asynchronous. The listener is closed and active connections receive `GOAWAY`. `on_destroy` is called
before the server and its resources are destroyed.

### Clang blocks

Every client and server callback has a block counterpart enabled when the compiler supports blocks
(`IW_BLOCKS`). For example:

```c
struct iwn_grpc_server_spec spec = {
  .url = "grpc+plaintext://0.0.0.0:50051",
  .poller = poller,
  .on_request_block = ^iwrc(struct iwn_grpc_server_req *req) {
    return 0;
  },
  .on_request_end_block = ^(struct iwn_grpc_server_req *req) {
    iwn_grpc_server_req_end(req, 0, 0);
  },
  ...
};
```

## Errors

Request-level client errors are reported through:

```c
iwn_grpc_req_spec.on_error
```

The request context contains:

```c
ctx->rc
ctx->error_explained
```

Connection and HTTP/2 session errors are reported through:

```c
iwn_grpc_client_spec.on_error
iwn_grpc_server_spec.on_error
```

gRPC status codes are mapped to `GRPC_ERROR_*` values defined in `iwn_grpc.h`.

# License

```

MIT License

Copyright (c) 2012-2026 Softmotions Ltd <info@softmotions.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

```

