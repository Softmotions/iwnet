# IWNET

Pure `C` asynchronous HTTP framework providing websockets client/server, SSL, reverse proxy and routing.

Works on Linux, macOS, FreeBSD and Windows (MinGW-w64)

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
| `IWN_ENABLE_GRPC`          | `0`       | Build the gRPC server/client (requires libhive).                                          |
| `IWN_ENABLE_HTTP2`         | `0`       | Build the HTTP/2 server transport (requires libhive).                                     |
| `IWN_ENABLE_S2N`           | `0`       | Build the AWS s2n-tls TLS backend (fetched and compiled, needs `cmake` + OpenSSL `libcrypto`). |
| `IWNET_BUILD_SHARED_LIBS`  | `0`       | Also build `libiwnet` as a shared library.                                                |
| `IWNET_BUILD_TESTS`        | `0`       | Build the test cases.                                                                     |
| `IWNET_RUN_TESTS`          | `0`       | Build and run the test cases.                                                             |
| `ENABLE_ASAN`              | `0`       | Build with the AddressSanitizer.                                                          |
| `ENABLE_UBSAN`             | `0`       | Build with the UndefinedBehaviorSanitizer.                                                |
| `ENABLE_DEBINFO`           | `0`       | Keep debug information in a `Release` build.                                              |
| `BUILD_TYPE`               | `Release` | `Release` or `Debug` build. `Debug` uses `-O0`, enables assertions and `-Werror`.         |
| `CC`                       | auto      | C compiler (`clang` is preferred, it enables the optional blocks API).                    |

The external dependency sources can be overridden with `IOWOW_URL`, `LIBHIVE_URL` and
`IWN_S2N_URL` (each defaults to a pinned upstream release). With `IWN_ENABLE_HTTP2=1`
(or `IWN_ENABLE_GRPC=1`) the libhive static library and its public header are
installed next to `libiwnet` (`libhive.a` in the library directory and
`include/hive.h`); `libiwnet.pc` exports the prefix include directory, so code
that drives a libhive session directly (for example an HTTP/2 client) can
`#include <hive.h>`. The s2n-tls build can be tuned
with `IWN_S2N_CMAKE_ARGS` (extra CMake arguments) and `IWN_S2N_LIBS` (libraries required to
link it, `-lcrypto` by default). s2n-tls stacktraces are disabled by default to avoid the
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

Both backends create the TLS server state per accepted connection: the certificate
chain and the private key are parsed for every accepted connection, no TLS
configuration is shared between connections. Neither backend sends the TLS
`close_notify` alert on teardown, the connection is simply released; peers see a
transport level close rather than an orderly TLS shutdown.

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
* Unix domain sockets (`socket://` listen addresses and websocket URLs) are not
  supported.
* `iwn_proc` uses `CreateProcess` with dedicated I/O threads instead of poller
  pipes; `kill_process_group` is implemented with Windows Job Objects.
* The optional s2n-tls, HTTP/2 and gRPC components are not ported to Windows.
* `iwn_proc_spec::on_fork_child` runs in the parent before `CreateProcess`.
  The child can write to `comm_fds[1]` and read from `comm_fds[2]` using the
  inherited Windows handles. Spawn returns `IW_ERROR_OVERFLOW` if a handle
  cannot be passed through the existing `int` array.
* `IWNET_RUN_TESTS=1` runs the portable poller, process, HTTP parser, web
  framework, BearSSL and WebSocket suites. The POSIX shell scenarios, Unix socket,
  pipe and process group tests, `tls_arm1` and Valgrind checks remain Unix-only.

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
