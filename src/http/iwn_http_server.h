#pragma once

/// Low level HTTP server.

#include "iwn_poller_adapter.h"
#include "iwn_pairs.h"
#include "iwn_tls.h"

#include <iowow/iwxstr.h>
#include <iowow/iwjson.h>

#include <pthread.h>
#include <stdarg.h>

IW_EXTERN_C_START;

/// HTTP/2: streamed/chunked response data writes and iwn_http_request_abort()
/// may be called from any thread (the operation is queued and applied by the
/// connection thread).
/// The response status/header setters and iwn_http_response_stream_start() are
/// request handler thread APIs.
#define IWN_HTTP_THREADSAFE_RESPONSE_WRITES 1
/// iwn_http_request_abort() is supported.
#define IWN_HTTP_RESPONSE_ABORT 1
/// iwn_http_response_pending() is supported.
#define IWN_HTTP_RESPONSE_PENDING 1

struct iwn_http_server {
  const char *listen;
  void       *user_data;
  iwn_fd_t    fd;
  int port;
};

struct iwn_http_req_ops;

struct iwn_http_req {
  void   *user_data;                                ///< Arbitrary user defined data.
  int64_t user_id;                                  ///< Application controlled user id.
  pthread_mutex_t user_mtx;                         ///< Mutex associated with request, can be used by user code.
  uint64_t    user_flags;                           ///< Arbitrary user defined flags
  void       *server_user_data;                     ///< User data specified in `iwn_http_server_spec`
  const char *session_cookie_params;                ///< Optional params used to store session cookie. Default: lax
  void (*on_request_dispose)(struct iwn_http_req*); ///< Request dispose handler.
  void (*on_response_headers_write)(struct iwn_http_req*);
  bool (*on_response_completed)(struct iwn_http_req*);
  struct iwn_poller_adapter *poller_adapter;
  int session_cookie_max_age_sec; ///< Max age of session cookies sec.

  /// Not NULL when request is served by an alternative transport (HTTP/2).
  /// @warning Internal use only.
  const struct iwn_http_req_ops *impl;
};

typedef void (*iwn_http_server_on_dispose)(const struct iwn_http_server*);

/// Request handler.
/// Returns `false` if client connection should be removed from poller (terminated).
///
typedef bool (*iwn_http_server_request_handler)(struct iwn_http_req*);
typedef bool (*iwn_http_server_chunk_handler)(struct iwn_http_req*, bool *again);

/// Handler responsible for establishing a new HTTP proxy session.
///
/// Returns true if a new proxy session should be started.
/// Use `iwn_http_proxy_xxx_set` methods to set specific procy configuration
/// @note At least iwn_http_proxy_url_set() must be called.
///
typedef bool (*iwn_http_server_proxy_handler)(struct iwn_http_req*);

/// Server TLS config.
struct iwn_http_server_ssl_spec {
  const char *certs;           ///< PEM certificates text data or path to PEM file.
  const char *private_key;     ///< PEM private key text data or path to PEM file.
  ssize_t     certs_len;       ///< -1 If `certs` data is a file path.
  ssize_t     private_key_len; ///< -1 If `private_key` data is a file path.
  bool private_key_in_buffer;  ///< true if `certs_data` specified as data buffer rather a file name.
  bool certs_in_buffer;        ///< true if `private_key_in_buffer` specified as data buffer rather a file name.
  iwn_tls_impl_e tls_impl;     ///< TLS implementation. Default: `IWN_TLS_IMPL_BEARSSL`.
};

struct iwn_http_server_spec {
  iwn_http_server_request_handler request_handler; ///< Request handler (Required).
  iwn_http_server_proxy_handler   proxy_handler;   ///< HTTP proxy session setup handler.
  struct iwn_poller *poller;                       ///< Poller reference (Required).

  /// IP/Host/Socket file HTTP server will listen on.
  /// If listen starts with: `socket://` it will be treated as Unix domain socket file.
  const char *listen;

  void *user_data;                                   ///< Arbitrary user data propagated into struct
                                                     ///  iwn_http_req::user_data
  iwn_http_server_on_dispose      on_server_dispose; ///< Server dispose callback handler.
  struct iwn_http_server_ssl_spec ssl;               ///< TLS parameters.
  int port;                                          ///< If -1 listen attribute treated as a Unix socket file.
                                                     ///  Default: 8080 http, 8443 https
  int socket_queue_size;                             ///< Default: 64
  int request_buf_max_size;                          ///< Default: 8Mb
  int request_buf_size;                              ///< Default: 1023, Min: 1023
  int request_timeout_keepalive_sec;                 ///< -1 Disable timeout, 0 Use default timeout: 120sec

  /// -1 Disable timeout, 0 Use default timeout: 20sec
  /// @note HTTP/2: a whole-connection inactivity timeout. There is no per-stream
  /// timeout, so a quiet but healthy long-lived streaming request is terminated
  /// as well. Disable the timeout for servers which serve such requests.
  int request_timeout_sec;
  int request_token_max_len;                         ///< Default: 8191, Min: 8191
  int request_max_headers_count;                     ///< Default:  127

  /// Enable transparent HTTP/1.1 <-> HTTP/2 transport negotiation on this server.
  /// HTTP/2 is negotiated by TLS ALPN (`h2`) or by the HTTP/2 connection preface
  /// (prior knowledge, plain text connections). The HTTP/1.1 `Upgrade: h2c`
  /// mechanism is not supported.
  /// Requires the library to be built with `IWN_ENABLE_HTTP2`, otherwise the flag is ignored.
  bool http2;
};

/// Creates an instance of http server.
///
/// Registers server in the poller provider by struct iwn_http_server_spec.
///
/// @param[out] out_fd File descriptor of the server listener socket
///
IW_EXPORT WUR iwrc iwn_http_server_create(
  const struct iwn_http_server_spec*,
  iwn_fd_t *out_fd);

/// Replaces the TLS settings of the server accept routine by the ones provided by `ssl`.
///
/// Certificates and the private key are parsed once here and shared by all new
/// connections. An `ssl` without certificates disables TLS. If the new certificate
/// chain or the private key cannot be parsed, the error is logged and the TLS
/// settings currently served are kept. Established connections are not affected.
///
/// @param poller Poller where server accept socket resides.
/// @param server_fd Server accept connection fd provided by iwn_http_server_create().
/// @param ssl SSL configuration.
///
IW_EXPORT bool iwn_http_server_ssl_set(
  struct iwn_poller                     *poller,
  iwn_fd_t                               server_fd,
  const struct iwn_http_server_ssl_spec *ssl);

/// Start reading the next chunk of data from request body.
IW_EXPORT void iwn_http_request_chunk_next(struct iwn_http_req*, iwn_http_server_chunk_handler);

/// Gets the current chunk of request data currently available.
/// Used by @ref iwn_http_server_chunk_handler
///
IW_EXPORT struct iwn_val iwn_http_request_chunk_get(struct iwn_http_req*);

/// Returns `true` when request in the streamed mode where `iwn_http_request_chunk_next()` calls in use.
/// Streamed mode is activated for chunked requests or when request body greater than 8Mb (defined by
/// @ref iwn_http_server_spec::request_buf_max_size)
///
/// @note A streamed request body is delivered to the application asynchronously, after the request
/// handler was called. The connection is closed after the response when the handler did not consume
/// the request body by `iwn_http_request_chunk_next()`.
///
IW_EXPORT bool iwn_http_request_is_streamed(struct iwn_http_req*);

/// Returns `true` when SSL(TLS) user i request transport connection.
IW_EXPORT bool iwn_http_request_is_secure(struct iwn_http_req*);

/// Returns `true` when request is served by the HTTP/2 transport.
IW_EXPORT bool iwn_http_request_is_http2(struct iwn_http_req*);

/// Returns remote ip address of request client.
IW_EXPORT const char* iwn_http_request_remote_ip(struct iwn_http_req*);

/// Get HTTP Target path for given request.
/// @note @ref iwn_val::buf "buf" value is not null terminated.
///
IW_EXPORT struct iwn_val iwn_http_request_target(struct iwn_http_req*);

/// Returns `true` if request target is matched to the given `target`
IW_EXPORT bool iwn_http_request_target_is(struct iwn_http_req*, const char *target, ssize_t target_len);

/// Get HTTP request method name.
/// @note @ref iwn_val::buf "buf" value is not null terminated.
///
IW_EXPORT struct iwn_val iwn_http_request_method(struct iwn_http_req*);

/// Get the body of HTTP request.
/// @warning This method works only when `iwn_http_request_is_streamed()` is false.
///
IW_EXPORT struct iwn_val iwn_http_request_body(struct iwn_http_req*);

/// Take a lock on generic user mutex associated with givene request.
IW_EXPORT void iwn_http_request_user_lock(struct iwn_http_req*);

/// Unlock generic user
IW_EXPORT void iwn_http_request_user_unlock(struct iwn_http_req*);

/// Get the first occurrence of request heade`r value with given `header_name`.
/// If no header is found the zero `iwn_val` structure will be returned.
///
IW_EXPORT struct iwn_val iwn_http_request_header_get(
  struct iwn_http_req*,
  const char *header_name,
  ssize_t     header_name_len);

/// Create an iterator over request header values.
/// Returns `true` until iterator has next value.
///
/// @param[out] key Header name
/// @param[out] val Header value
/// @param[in,out] Iterator step. Must be zero on first run.
///
IW_EXPORT bool iwn_http_request_headers_iterate(
  struct iwn_http_req*,
  struct iwn_val *key,
  struct iwn_val *val,
  int            *iter);

/// Sets automatic keep-alive detection for request connection. Active by default.
IW_EXPORT void iwn_http_connection_set_automatic(struct iwn_http_req *request);

/// Force request connection to be in keep-alive mode.
/// @note HTTP/2: no effect, a connection is shared by concurrent streams and
/// lives as long as both peers need it.
IW_EXPORT void iwn_http_connection_set_keep_alive(struct iwn_http_req*, bool keep_alive);

/// Sets connection in `upgrade` mode. User by websocket server.
/// @note HTTP/2: no-op. Websocket over HTTP/2 (RFC 8441 extended `CONNECT`)
/// is not implemented.
IW_EXPORT void iwn_http_connection_set_upgrade(struct iwn_http_req*);

/// Returns true if connection is in upgrade mode.
IW_EXPORT bool iwn_http_connection_is_upgrade(struct iwn_http_req*);

/// Returns an error code associated with http proxy.
IW_EXPORT iwrc iwn_http_proxy_is_error(struct iwn_http_req*);

/// Is http proxy enabled for given request.
IW_EXPORT bool iwn_http_proxy_is_enabled(struct iwn_http_req*);

/// Sets HTTP URL for proxied endpoint.
/// @note This method must be called by `iwn_http_server_proxy_handler` in order
/// to establish a proxy session.
/// @note HTTP/2: reverse proxy is not supported, `false` is returned.
IW_EXPORT bool iwn_http_proxy_url_set(struct iwn_http_req*, const char *url, ssize_t url_len);

/// Set a request header to the proxied endpoint.
IW_EXPORT bool iwn_http_proxy_header_set(
  struct iwn_http_req*,
  const char *header_name,
  const char *header_value,
  ssize_t     header_value_len);

/// Sets a maximum size of IO buffer between client and proxy endpoint in bytes.
/// Zero value means unlimited buffer.
IW_EXPORT bool iwn_http_proxy_channel_buf_max_size_set(struct iwn_http_req*, size_t max_size);

/// Sets timeout in seconds for connection to proxied endpoint.
/// ~7 seconds on Linux by default.
IW_EXPORT bool iwn_http_proxy_timeout_connect_set(struct iwn_http_req*, uint32_t timeout_sec);

/// Sets timeout for socket data inactivity. Default: 0 (unlimited)
IW_EXPORT bool iwn_http_proxy_timeout_data_set(struct iwn_http_req*, uint32_t timeout_sec);

/// Sets HTTP response status code for given request object.
IW_EXPORT iwrc iwn_http_response_code_set(struct iwn_http_req*, int code);

/// Returns current HTTP status code set by `iwn_http_response_code_set()`
IW_EXPORT int iwn_http_response_code_get(struct iwn_http_req*);

/// Sets HTTP response header.
/// @note If header with the same `header_name` was set previously its value will be updated.
IW_EXPORT iwrc iwn_http_response_header_set(
  struct iwn_http_req*,
  const char *header_name,
  const char *header_value,
  ssize_t     header_value_len);

/// Sets HTTP response header with header value given as integer.
/// @note If header with the same `header_name` was set previously its value will be updated.
///
IW_EXPORT iwrc iwn_http_response_header_i64_set(
  struct iwn_http_req*,
  const char *header_name,
  int64_t     header_value);

/// Sets HTTP response header with printf formatted value.
/// @note If header with the same `header_name` was set previously its value will be updated.
///
IW_EXPORT iwrc iwn_http_response_header_printf_va(
  struct iwn_http_req *req,
  const char          *header_name,
  const char          *format,
  va_list              va);

/// Set HTTP response header with printf formatted value.
/// @note If header with the same `header_name` was set previously its value will be updated.
///
IW_EXPORT iwrc iwn_http_response_header_printf(
  struct iwn_http_req *req,
  const char          *header_name,
  const char          *format,
  ...) __attribute__((format(IW_PRINTF_FORMAT, 3, 4)));

/// Added HTTP response header.
IW_EXPORT iwrc iwn_http_response_header_add(
  struct iwn_http_req*,
  const char *header_name,
  const char *header_value,
  ssize_t     header_value_len);

/// Gets value of HTTP response header.
/// If no header is found the zero `iwn_val` structure will be returned.
///
IW_EXPORT struct iwn_val iwn_http_response_header_get(struct iwn_http_req*, const char *header_name);

/// Dispose response body.
IW_EXPORT void iwn_http_response_body_clear(struct iwn_http_req*);

/// Set response body.
/// @param body Body data buffer
/// @param body_len Body data length
/// @param body_free Optional body dispose callback. Without a callback, the buffer
///                  must remain valid until ::iwn_http_response_end() returns.
///
IW_EXPORT void iwn_http_response_body_set(
  struct iwn_http_req*,
  const char *body,
  ssize_t     body_len,
  void      (*body_free)(void*));

/// Completes a response for given request.
/// All response headers, body will be transferred to the client peer.
///
IW_EXPORT iwrc iwn_http_response_end(struct iwn_http_req*);

/// Generate a minimal HTTP response according to the given HTTP response `code`.
IW_EXPORT bool iwn_http_response_by_code(struct iwn_http_req*, int code);

/// Writes a given response `body` and completes response for specified request.
/// The caller may reuse the buffer when this call returns.
IW_EXPORT bool iwn_http_response_write(
  struct iwn_http_req*,
  int         status_code,
  const char *content_type,
  const char *body,
  ssize_t     body_len);

/// Writes a response and takes ownership of `buf`, including on error.
IW_EXPORT iwrc iwn_http_response_write_transfer_buf(
  struct iwn_http_req *request,
  int                  status_code,
  const char          *content_type,
  struct iwxstr       *buf);

/// Writes a given JSON object and completes response for specified request.
IW_EXPORT bool iwn_http_response_write_jbl(
  struct iwn_http_req*,
  int         status_code,
  struct jbl *jbl);

/// Writes a given JSON object and completes response for specified request.
IW_EXPORT bool iwn_http_response_write_jbn(
  struct iwn_http_req*,
  int              status_code,
  struct jbl_node *n);

/// Writes a given response as prinf formatted value and completes response for specified request.
IW_EXPORT bool iwn_http_response_printf(
  struct iwn_http_req*,
  int status_code, const char *content_type,
  const char *body_fmt, ...)
__attribute__((format(IW_PRINTF_FORMAT, 4, 5)));

/// Writes a given response as prinf formatted value and completes response for specified request.
IW_EXPORT bool iwn_http_response_printf_va(
  struct iwn_http_req*,
  int status_code, const char *content_type,
  const char *body_fmt, va_list va);

/// Starts/continues writing a chunked response.
/// `chunk_cb` used to fill the next chunk of data.
/// Set `again` to true if you want to repeat chunk writing iteration instead of recursive calling
/// `iwn_http_response_chunk_write()` for next chunk.
///
/// @note HTTP/2: the write is thread safe. A write issued from a thread other
/// than the request handler thread is queued and applied by the connection
/// thread.
///
IW_EXPORT iwrc iwn_http_response_chunk_write(
  struct iwn_http_req*,
  char                         *body,
  ssize_t                       body_len,
  iwn_http_server_chunk_handler chunk_cb,
  bool                         *again);

/// Finishes a chunked response.
IW_EXPORT iwrc iwn_http_response_chunk_end(struct iwn_http_req*);

/// Starts writing of streamed response.
/// `chunk_cb` will be called later for fill next stream chunk.
///
/// @note Must be called from the request handler thread.
IW_EXPORT iwrc iwn_http_response_stream_start(struct iwn_http_req*, iwn_http_server_chunk_handler chunk_cb);

/// Continues writing a streamed response.
/// `chunk_cb` used to fill the next chunk of data.
/// Set `again` to true if you want to repeat chunk writing iteration instead of recursive calling
/// `iwn_http_response_stream_write()` for next chunk.
///
/// @note HTTP/2: the write is thread safe (see iwn_http_response_chunk_write()).
///
IW_EXPORT void iwn_http_response_stream_write(
  struct iwn_http_req*,
  char                         *buf,
  ssize_t                       buf_len,
  void                        (*buf_free)(void*),
  iwn_http_server_chunk_handler chunk_cb,
  bool                         *again);

/// Finishes a streamed response.
///
/// @note HTTP/2: thread safe.
IW_EXPORT void iwn_http_response_stream_end(struct iwn_http_req*);

/// Aborts the request stream.
///
/// HTTP/2: a `RST_STREAM` with the `CANCEL` code is submitted for the stream.
/// HTTP/1.1: the connection is closed after the current response.
///
/// The abort is queued, the function never blocks on the connection event
/// loop and may be called from any thread.
IW_EXPORT iwrc iwn_http_request_abort(struct iwn_http_req*);

/// Returns the number of the response payload bytes which are not yet handed
/// over to the transport (adapter output buffers and deferred writes).
///
/// Thread safe. Bytes already accepted by the TLS/socket layer are not
/// included.
IW_EXPORT size_t iwn_http_response_pending(struct iwn_http_req*);

/// @note HTTP/2: not supported, the call is a no-op.
IW_EXPORT void iwn_http_inject_poller_events_handler(struct iwn_http_req*, iwn_on_poller_adapter_event eh);

IW_EXTERN_C_END;
