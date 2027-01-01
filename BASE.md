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
