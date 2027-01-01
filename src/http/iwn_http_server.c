/*
 * HTTP protocol parser is based on https://github.com/jeremycw/httpserver.h MIT code.
 */

#include "iwn_http_server_internal.h"
#include "iwn_http_server.h"
#include "iwn_pairs.h"
#include "iwn_poller.h"
#include "iwn_tls.h"
#include "iwn_poller_adapter.h"
#include "iwn_socket.h"
#include "iwn_url.h"
#include "iwn_scheduler.h"
#include "poller/iwn_direct_poller_adapter.h"
#include "ssl/iwn_tls_poller_adapter.h"
#include "ssl/iwn_tls_config.h"

#ifdef IWN_HTTP2
#include "http2/iwn_http2_server.h"
#endif

#include <iowow/basedefs.h>
#include <iowow/iwjbl.h>
#include <iowow/iwjbn.h>
#include <iowow/iwjson.h>
#include <iowow/iwarr.h>
#include <iowow/iwlog.h>
#include <iowow/iwutils.h>
#include <iowow/iwpool.h>
#include <iowow/iwxstr.h>

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <assert.h>
#include <stdatomic.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#ifndef _WIN32
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/file.h>
#include <unistd.h>
#endif

struct server {
  struct iwn_http_server      server;
  struct iwn_http_server_spec spec;
  long     stime; ///< Server time second since epoch.
  iwn_fd_t fd;
  int      refs;
  pthread_mutex_t mtx;
  pthread_mutex_t mtx_ssl;
  struct iwpool  *pool;
  char stime_text[32];    ///< Formatted as: `%a, %d %b %Y %T GMT`
  volatile bool https;

  /// TLS settings borrowed by all client connections, `0` if the server is not secure.
  struct iwn_tls_server_config *tls_config;
  /// TLS settings replaced by iwn_http_server_ssl_set() and possibly still borrowed
  /// by connections in flight. Freed with the server.
  struct iwulist tls_configs_retired;
};

struct token {
  int index;
  int len;
  int type;
};

struct tokens_buf {
  struct token *buf;
  ssize_t       capacity;
  ssize_t       size;
};

struct stream {
  char *buf;
  void  (*buf_free)(void*);
  struct token token;
  ssize_t      bytes_total;
  ssize_t      capacity;
  ssize_t      length;
  ssize_t      index;
  ssize_t      anchor;
  uint8_t      flags;
};

struct parser {
  ssize_t content_length;
  ssize_t body_consumed;
  int16_t match_index;
  int16_t header_count;
  int16_t error_status; ///< Rejection HTTP status of the request, `0` means `400 Bad Request`
  int8_t  state;
  int8_t  meta;
  int8_t  content_length_parsed;
  int8_t  content_length_ows;     ///< Trailing OWS seen after the `Content-Length` value digits
  int8_t  content_length_digits;  ///< At least one `Content-Length` value digit was parsed
  int8_t  transfer_encoding_parsed;
  int8_t  transfer_encoding_chunked;
  int8_t  current_header_is_te;
  int8_t  current_header_is_cl;
};

struct header {
  char *name;
  char *value;
  struct header *next;
};

struct response {
  struct header *headers;
  struct iwpool *pool;
  const char    *body;
  void   (*body_free)(void*);
  size_t body_len;
  int    code;
};

struct proxy {
  iwrc rc;                            ///< Not zero if proxy connection failed
  struct iwxstr   *from_endpoint_buf; ///< proxy <- proxied endpoint buffer
  struct iwxstr   *to_endpoint_buf;   ///< proxy -> proxied endpoint buffer
  const char      *url_raw;
  struct iwn_pairs headers;  ///< Extra headers to add to the proxied request
  struct iwn_url   url;
  pthread_mutex_t  mtx;
  size_t channel_buf_max_size;  ///< Max size of intemediate data buffer for read/write proxy channels.
                                /// Default: 1048576(1MB)
  uint32_t timeout_connect_sec; ///< Socket connect timeout in seconds.
  uint32_t timeout_data_sec;    ///< Socket data events timeout in seconds.
  volatile iwn_fd_t fd;
  volatile iwn_fd_t fd_timeout;
  volatile bool     connected;
  volatile bool     disconnected;
};

struct client {
  struct iwn_http_req request;
  struct iwn_poller  *poller;
  iwn_http_server_chunk_handler chunk_cb;
  struct iwpool *pool;
  iwn_on_poller_adapter_event injected_poller_evh;
  struct server    *server;
  struct tokens_buf tokens;
  struct stream     stream;
  struct parser     parser;
  struct response   response;
  struct proxy      proxy;
  struct sockaddr_storage sockaddr;

  // Web-framework implementation hooks (do not use these in app)
  // TODO: Review it
  void *_ws_data;
  void *_wf_data;
  void  (*_wf_on_request_dispose)(struct iwn_http_req*);
  void  (*_wf_on_response_headers_write)(struct iwn_http_req*);

  // Alternative transport (HTTP/2) connection context
  void   *_transport_data;
  void    (*_transport_dispose)(struct iwn_http_req*);
  int64_t _transport_events; ///< Poller events requested by the transport

  atomic_int refs;
  iwn_fd_t   fd;
  uint8_t    state;  ///< HTTP_SESSION_{INIT,READ,WRITE,NOP}
  uint16_t   flags;  ///< HTTP_END_SESSION,HTTP_AUTOMATIC,HTTP_CHUNKED_RESPONSE...

  char ip[46]; ///< Client ip address
};

// stream flags
enum {
  HS_SF_CONSUMED = 0x01U,
};

// http session states
enum {
  HTTP_SESSION_INIT  = 0,
  HTTP_SESSION_READ  = 1,
  HTTP_SESSION_WRITE = 2,
  HTTP_SESSION_NOP   = 3,
};

// http session flags
enum {
  HTTP_KEEP_ALIVE       = 0x01U,
  HTTP_STREAMED         = 0x02U,
  HTTP_END_SESSION      = 0x04U,
  HTTP_AUTOMATIC        = 0x08U,
  HTTP_CHUNKED_RESPONSE = 0x10U,
  HTTP_STREAM_RESPONSE  = 0x20U,
  HTTP_UPGRADE          = 0x40U,
  HTTP_HAS_CONTENT_LEN  = 0x80U,
  HTTP_REQ_COMPLETE     = 0x0100U, ///< The current request (including its body) is fully parsed
  HTTP_RESPONSE_QUEUED  = 0x0200U, ///< A response for the current request has been queued
};

// http version indicators
enum {
  HTTP_1_0 = 0,
  HTTP_1_1 = 1,
};

enum {
  HS_META_NON_ZERO     = 0,
  HS_META_END_CHK_SIZE = 1,
  HS_META_END_CHUNK    = 2,
  HS_META_NEXT         = 0,
};

// uncrustify:off
enum token_e {
  HS_TOK_NONE,        HS_TOK_METHOD,     HS_TOK_TARGET,     HS_TOK_VERSION,
  HS_TOK_HEADER_KEY,  HS_TOK_HEADER_VAL, HS_TOK_CHUNK_BODY, HS_TOK_BODY,
  HS_TOK_BODY_STREAM, HS_TOK_REQ_END,    HS_TOK_EOF,        HS_TOK_ERROR
};

enum char_type_e {
  HS_SPC,   HS_NL,  HS_CR,    HS_COLN,  HS_TAB,   HS_SCOLN,
  HS_DIGIT, HS_HEX, HS_ALPHA, HS_TCHAR, HS_VCHAR, HS_ETC,   HS_CHAR_TYPE_LEN
};

enum meta_state_e {
  M_WFK, M_ANY, M_MTE, M_MCL, M_CLV, M_MCK, M_SML, M_CHK, M_BIG, M_ZER, M_CSZ,
  M_CBD, M_LST, M_STR, M_SEN, M_BDY, M_END, M_ERR
};

enum meta_type_e {
  HS_META_NOT_CONTENT_LEN, HS_META_NOT_TRANSFER_ENC, HS_META_END_KEY,
  HS_META_END_VALUE,       HS_META_END_HEADERS,      HS_META_LARGE_BODY,
  HS_META_TYPE_LEN
};

enum state_e {
  ST, MT, MS, TR, TS, VN, RR, RN, HK, HS, HV, HR, HE,
  ER, HN, BD, CS, CB, CE, CR, CN, CD, C1, C2, BR,
  TV, T1, CW, HS_STATE_LEN
};

static const int8_t _transitions[] = {
//                                            A-Z G-Z
//                spc \n  \r  :   \t  ;   0-9 a-f g-z tch vch etc
/* ST start */    BR, BR, BR, BR, BR, BR, BR, MT, MT, MT, BR, BR,
/* MT method */ MS, BR, BR, BR, BR, BR, MT, MT, MT, MT, BR, BR,
/* MS methodsp */ BR, BR, BR, BR, BR, BR, TR, TR, TR, TR, TR, BR,
/* TR target */ TS, BR, BR, TR, BR, TR, TR, TR, TR, TR, TR, BR,
/* TS targetsp */ BR, BR, BR, BR, BR, BR, VN, VN, VN, VN, VN, BR,
/* VN version */ BR, BR, RR, BR, BR, BR, VN, VN, VN, VN, VN, BR,
/* RR rl \r */ BR, RN, BR, BR, BR, BR, BR, BR, BR, BR, BR, BR,
/* RN rl \n */ BR, BR, ER, BR, BR, BR, HK, HK, HK, HK, BR, BR,
/* HK headkey */ BR, BR, BR, HS, BR, BR, HK, HK, HK, HK, BR, BR,
/* HS headspc */ HS, BR, HR, HV, HS, HV, HV, HV, HV, HV, HV, BR,
/* HV headval */ HV, BR, HR, HV, HV, HV, HV, HV, HV, HV, HV, BR,
/* HR head\r */ BR, HE, BR, BR, BR, BR, BR, BR, BR, BR, BR, BR,
/* HE head\n */ BR, BR, ER, BR, BR, BR, HK, HK, HK, HK, BR, BR,
/* ER hend\r */ BR, HN, BR, BR, BR, BR, BR, BR, BR, BR, BR, BR,
/* HN hend\n */ BD, BD, BD, BD, BD, BD, BD, BD, BD, BD, BD, BD,
/* BD body */ BD, BD, BD, BD, BD, BD, BD, BD, BD, BD, BD, BD,
/* CS chksz */ BR, BR, CR, BR, BR, CE, CS, CS, BR, BR, BR, BR,
/* CB chkbd */ CB, CB, CB, CB, CB, CB, CB, CB, CB, CB, CB, CB,
/* CE chkext */ CE, BR, CR, CE, CE, CE, CE, CE, CE, CE, CE, BR,
/* CR chksz\r */ BR, CN, BR, BR, BR, BR, BR, BR, BR, BR, BR, BR,
/* CN chksz\n */ CB, CB, CB, CB, CB, CB, CB, CB, CB, CB, CB, CB,
/* CD chkend */ BR, BR, C1, BR, BR, BR, BR, BR, BR, BR, BR, BR,
/* C1 chkend\r */ BR, C2, BR, BR, BR, BR, BR, BR, BR, BR, BR, BR,
/* C2 chkend\n */ BR, BR, BR, BR, BR, BR, CS, CS, BR, BR, BR, BR,
/* BR badreq */ BR, BR, BR, BR, BR, BR, BR, BR, BR, BR, BR, BR,
/* TV trailer */ TV, BR, T1, TV, TV, TV, TV, TV, TV, TV, TV, TV,
/* T1 trailer\r */ BR, CD, BR, BR, BR, BR, BR, BR, BR, BR, BR, BR,
/* CW chksz ows */ CW, BR, BR, BR, CW, CE, BR, BR, BR, BR, BR, BR
};

static const int8_t _meta_transitions[] = {
//                 no chk
//                 not cl not te endkey endval end h  toobig
/* WFK wait */     M_WFK, M_WFK, M_WFK, M_ANY, M_END, M_ERR,
/* ANY matchkey */ M_MTE, M_MCL, M_WFK, M_ERR, M_END, M_ERR,
/* MTE matchte */ M_MTE, M_WFK, M_MCK, M_ERR, M_ERR, M_ERR,
/* MCL matchcl */ M_WFK, M_MCL, M_CLV, M_ERR, M_ERR, M_ERR,
/* CLV clvalue */ M_ERR, M_ERR, M_ERR, M_SML, M_ERR, M_ERR,
/* MCK matchchk */ M_WFK, M_ERR, M_ERR, M_CHK, M_ERR, M_ERR,
/* SML smallbdy */ M_SML, M_SML, M_SML, M_SML, M_BDY, M_BIG,
/* CHK chunkbdy */ M_CHK, M_CHK, M_CHK, M_CHK, M_ZER, M_ERR,
/* BIG bigbody */ M_BIG, M_BIG, M_BIG, M_BIG, M_STR, M_ERR,

//                         *** chunked body ***

//                 nonzer endsz  endchk
/* ZER zerochk */ M_CSZ, M_LST, M_ERR, M_ERR, M_ERR, M_ERR,
/* CSZ chksize */ M_CSZ, M_CBD, M_ERR, M_ERR, M_ERR, M_ERR,
/* CBD readchk */ M_CBD, M_CBD, M_ZER, M_ERR, M_ERR, M_ERR,
/* LST lastchk */ M_LST, M_END, M_END, M_ERR, M_ERR, M_ERR,

//                         *** streamed body ***

//                 next
/* STR readstr */ M_SEN, M_ERR, M_ERR, M_ERR, M_ERR, M_ERR,
/* SEN strend */ M_END, M_ERR, M_ERR, M_ERR, M_ERR, M_ERR,

//                         *** small body ***

//                 next
/* BDY readbody */ M_END, M_ERR, M_ERR, M_ERR, M_ERR, M_ERR,
/* END reqend */ M_WFK, M_ERR, M_ERR, M_ERR, M_ERR, M_ERR,
/* ERR */ M_ERR, M_ERR, M_ERR, M_ERR, M_ERR, M_ERR
};

static const int8_t _ctype[] = {
  HS_ETC, HS_ETC, HS_ETC, HS_ETC, HS_ETC, HS_ETC, HS_ETC,
  HS_ETC, HS_ETC, HS_TAB, HS_NL, HS_ETC, HS_ETC, HS_CR,
  HS_ETC, HS_ETC, HS_ETC, HS_ETC, HS_ETC, HS_ETC, HS_ETC,
  HS_ETC, HS_ETC, HS_ETC, HS_ETC, HS_ETC, HS_ETC, HS_ETC,
  HS_ETC, HS_ETC, HS_ETC, HS_ETC, HS_SPC, HS_TCHAR, HS_VCHAR,
  HS_TCHAR, HS_TCHAR, HS_TCHAR, HS_TCHAR, HS_TCHAR, HS_VCHAR, HS_VCHAR,
  HS_TCHAR, HS_TCHAR, HS_TCHAR, HS_TCHAR, HS_TCHAR, HS_VCHAR, HS_DIGIT,
  HS_DIGIT, HS_DIGIT, HS_DIGIT, HS_DIGIT, HS_DIGIT, HS_DIGIT, HS_DIGIT,
  HS_DIGIT, HS_DIGIT, HS_COLN, HS_SCOLN, HS_VCHAR, HS_VCHAR, HS_VCHAR,
  HS_VCHAR, HS_VCHAR, HS_HEX, HS_HEX, HS_HEX, HS_HEX, HS_HEX,
  HS_HEX, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA,
  HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA,
  HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA,
  HS_VCHAR, HS_VCHAR, HS_VCHAR, HS_TCHAR, HS_TCHAR, HS_TCHAR, HS_HEX,
  HS_HEX, HS_HEX, HS_HEX, HS_HEX, HS_HEX, HS_ALPHA, HS_ALPHA,
  HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA,
  HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA,
  HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_ALPHA, HS_VCHAR, HS_TCHAR, HS_VCHAR,
  HS_TCHAR, HS_ETC
};

static int8_t const _token_start_states[] = {
//ST MT             MS TR             TS VN              RR RN HK
  0, HS_TOK_METHOD, 0, HS_TOK_TARGET, 0, HS_TOK_VERSION, 0, 0, HS_TOK_HEADER_KEY,
//HS HV                 HR HE ER HN BD           CS CB                 CE CR CN
  0, HS_TOK_HEADER_VAL, 0, 0, 0, 0, HS_TOK_BODY, 0, HS_TOK_CHUNK_BODY, 0, 0, 0,
//CD C1 C2 BR TV T1 CW
  0, 0, 0, 0, 0, 0, 0
};

static char const *_status_text[] = {
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",

  //100s
  "Continue", "Switching Protocols", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",

  //200s
  "OK", "Created", "Accepted", "Non-Authoritative Information", "No Content",
  "Reset Content", "Partial Content", "", "", "",

  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",

  //300s
  "Multiple Choices", "Moved Permanently", "Found", "See Other", "Not Modified",
  "Use Proxy", "", "Temporary Redirect", "", "",

  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",

  //400s
  "Bad Request", "Unauthorized", "Payment Required", "Forbidden", "Not Found",
  "Method Not Allowed", "Not Acceptable", "Proxy Authentication Required",
  "Request Timeout", "Conflict",

  "Gone", "Length Required", "", "Payload Too Large", "", "", "", "", "", "",

  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",

  //500s
  "Internal Server Error", "Not Implemented", "Bad Gateway", "Service Unavailable",
  "Gateway Timeout", "", "", "", "", "",

  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", "",
  "", "", "", "", "", "", "", "", "", ""
};
// uncrustify:on

static iwrc _server_ref(struct server *server, struct server **out);
static void _server_unref(struct server *server);
static int64_t _proxy_client_on_ready(struct iwn_poller_adapter *pa, void *user_data, uint32_t events);

static void _noop_free(void *ptr) {
  ;
}

static void _server_time(struct server *server, char out_buf[32]) {
  static_assert(sizeof(server->stime_text) == 32, "sizeof(server->stime) == 32");
  time_t rawtime;
  time(&rawtime);
  pthread_mutex_lock(&server->mtx);
  if (server->stime != rawtime) {
    server->stime = rawtime;
    struct tm *timeinfo = gmtime(&rawtime);
    if (timeinfo) {
      strftime(server->stime_text, sizeof(server->stime_text), "%a, %d %b %Y %H:%M:%S GMT", timeinfo);
    } else {
      out_buf[0] = '\0';
    }
  }
  memcpy(out_buf, server->stime_text, sizeof(server->stime_text));
  pthread_mutex_unlock(&server->mtx);
}

IW_INLINE void _stream_free_buffer(struct client *client) {
  if (IW_UNLIKELY(client->stream.buf_free)) {
    client->stream.buf_free(client->stream.buf);
  } else {
    free(client->stream.buf);
  }
  memset(&client->stream, 0, sizeof(client->stream));
}

IW_INLINE void _tokens_free_buffer(struct client *client) {
  free(client->tokens.buf);
  memset(&client->tokens, 0, sizeof(client->tokens));
}

IW_INLINE void _request_data_free(struct client *client) {
  if (client->request.on_request_dispose) {
    client->request.on_request_dispose(&client->request);
    client->request.on_request_dispose = 0;
  }
  if (client->_wf_on_request_dispose) {
    client->_wf_on_request_dispose(&client->request);
    client->_wf_on_request_dispose = 0;
  }
  client->_wf_data = 0;
  client->_ws_data = 0;
  client->request.user_data = 0;
  client->request.user_flags = 0;
}

static bool _stream_next(struct stream *stream, char *c) {
  stream->flags &= ~HS_SF_CONSUMED;
  if (stream->index >= stream->length) {
    return false;
  }
  *c = stream->buf[stream->index];
  return true;
}

static void _stream_consume(struct stream *stream) {
  if (stream->flags & HS_SF_CONSUMED) {
    return;
  }
  stream->flags |= HS_SF_CONSUMED;
  stream->index++;
  int nlen = stream->token.len + 1;
  stream->token.len = stream->token.type ? nlen : 0;
}

static void _stream_shift(struct stream *stream) {
  if (stream->token.index == stream->anchor) {
    return;
  }
  if (stream->token.len > 0) {
    char *dst = stream->buf + stream->anchor;
    char *src = stream->buf + stream->token.index;
    ssize_t bytes = stream->length - stream->token.index;
    memmove(dst, src, bytes);
  }
  stream->token.index = stream->anchor;
  stream->index = stream->anchor + stream->token.len;
  stream->length = stream->index;
}

IW_INLINE void _stream_anchor(struct stream *stream) {
  stream->anchor = stream->index;
}

IW_INLINE void _stream_begin_token(struct stream *stream, int token_type) {
  stream->token.type = token_type;
  stream->token.index = stream->index;
}

IW_INLINE struct token _stream_emit(struct stream *stream) {
  struct token token = stream->token;
  memset(&stream->token, 0, sizeof(stream->token));
  return token;
}

IW_INLINE bool _stream_can_contain(struct client *client, int64_t size) {
  return client->server->spec.request_buf_max_size - client->stream.index + 1 >= size;
}

/// Appends `digit` to the number accumulated in `acc` in given `base`.
/// Returns `false` if the result would not fit into `ssize_t`.
static bool _length_accumulate(ssize_t *acc, int digit, int base) {
  if (*acc > (SSIZE_MAX - digit) / base) {
    return false;
  }
  *acc = *acc * base + digit;
  return true;
}

/// Checks a request header field name for request smuggling vectors
/// (RFC 9112 §6.1): a duplicated `Content-Length` header or `Content-Length`
/// combined with `Transfer-Encoding`. Such ambiguity is rejected because
/// intermediaries may disagree about the message framing.
/// @return `false` if the request must be rejected.
static bool _header_name_check(struct parser *parser, struct stream *stream, const struct token *key) {
  if (key->type != HS_TOK_HEADER_KEY) {
    return true;
  }
  parser->current_header_is_te = 0;
  parser->current_header_is_cl = 0;
  const char *name = stream->buf + key->index;
  bool is_content_length = key->len == (int) IW_LLEN("content-length")
                           && strncasecmp(name, "content-length", key->len) == 0;
  bool is_transfer_encoding = key->len == (int) IW_LLEN("transfer-encoding")
                              && strncasecmp(name, "transfer-encoding", key->len) == 0;
  if (!is_content_length && !is_transfer_encoding) {
    // The parser state machine matches the `content-length`/`transfer-encoding` key prefixes,
    // a shorter header name must not be taken as one of them.
    if (parser->meta == M_CLV || parser->meta == M_MCK) {
      parser->meta = M_WFK;
    }
    return true;
  }
  if (is_content_length) {
    if (parser->content_length_parsed || parser->transfer_encoding_parsed) {
      return false;
    }
    parser->content_length_parsed = 1;
    parser->current_header_is_cl = 1;
    return true;
  }
  if (parser->content_length_parsed) {
    return false;
  }
  parser->transfer_encoding_parsed = 1;
  parser->current_header_is_te = 1;
  return true;
}

/// Checks `tchar` of RFC 9110 §5.6.2.
IW_INLINE bool _is_tchar(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
         || c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\''
         || c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_'
         || c == '`' || c == '|' || c == '~';
}

/// Parses a `Transfer-Encoding` field value of the current request (RFC 9112 §6.1).
///
/// The `chunked` transfer coding is the only coding implemented by this parser, it
/// must be the sole and the final coding of the request. Any other transfer coding
/// (including `chunked` parameters, which are not implemented) is reported as
/// `501 Not Implemented`, while a repeated `chunked` coding or an invalid field
/// value is a malformed request (`400 Bad Request`).
///
/// @return HTTP status code of the request rejection, `0` on success.
static int _transfer_encoding_parse(struct parser *parser, const char *buf, int len) {
  int status = 0;
  int pos = 0;
  while (pos < len) {
    while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t' || buf[pos] == ',')) {
      ++pos;
    }
    if (pos >= len) {
      break;
    }
    int start = pos;
    while (pos < len && _is_tchar(buf[pos])) {
      ++pos;
    }
    if (pos == start) {
      return 400; // Not a transfer coding token
    }
    bool is_chunked = (pos - start) == (int) IW_LLEN("chunked")
                      && strncasecmp(buf + start, "chunked", IW_LLEN("chunked")) == 0;
    while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t')) {
      ++pos;
    }
    if (pos < len && buf[pos] == ';') {
      return 501; // Parameterized transfer codings are not implemented
    }
    if (!is_chunked) {
      status = 501; // Transfer coding is not implemented
    } else if (parser->transfer_encoding_chunked) {
      return 400; // The chunked coding applied more than once
    } else {
      parser->transfer_encoding_chunked = 1;
    }
    if (pos < len && buf[pos] != ',') {
      return 400;
    }
  }
  if (!parser->transfer_encoding_chunked && !status) {
    return 400; // No transfer codings given
  }
  return status;
}

static bool _stream_jump(struct stream *stream, ssize_t offset) {
  stream->flags |= HS_SF_CONSUMED;
  if (offset < 0 || offset > stream->length - stream->index) {
    return false;
  }
  stream->index += offset;
  int nlen = stream->token.len + offset;
  stream->token.len = stream->token.type == 0 ? 0 : nlen;
  return true;
}

static ssize_t _stream_jumpall(struct stream *stream) {
  stream->flags |= HS_SF_CONSUMED;
  ssize_t offset = stream->length - stream->index;
  stream->index += offset;
  int nlen = (int) (stream->token.len + offset);
  stream->token.len = stream->token.type == 0 ? 0 : nlen;
  return offset;
}

///////////////////////////////////////////////////////////////////////////
//								              Client                                   //
///////////////////////////////////////////////////////////////////////////

IW_INLINE void _response_body_free(struct response *response) {
  if (response->body) {
    if (response->body_free) {
      response->body_free((void*) response->body);
      response->body_free = 0;
    }
    response->body = 0;
  }
}

IW_INLINE void _response_free(struct client *client) {
  struct response *response = &client->response;
  if (response->pool) {
    iwpool_destroy(response->pool);
    response->pool = 0;
  }
  _response_body_free(response);
  response->headers = 0;
  response->body_len = 0;
  response->code = 200;
}

static bool _client_response_error(struct client *client, int code, char *response) {
  // The request could not be parsed: the connection can not be reused
  client->flags |= HTTP_END_SESSION;
  return iwn_http_response_write(&client->request, code, "text/plain", response, -1);
}

static void _client_reset(struct client *client) {
  _request_data_free(client);
  _stream_free_buffer(client);
  _tokens_free_buffer(client);
  _response_free(client);
}

static void _proxy_destroy(struct client *client) {
  struct proxy *proxy = &client->proxy;
  pthread_mutex_destroy(&proxy->mtx);
  iwxstr_destroy(proxy->from_endpoint_buf);
  iwxstr_destroy(proxy->to_endpoint_buf);
  memset(&client->proxy, 0, sizeof(client->proxy));
}

static void _client_destroy(struct client *client) {
  if (client) {
    if (client->_transport_dispose) {
      void (*dispose)(struct iwn_http_req*) = client->_transport_dispose;
      client->_transport_dispose = 0;
      dispose(&client->request);
    }
    if (client->injected_poller_evh == _proxy_client_on_ready) {
      _proxy_destroy(client);
    }
    _client_reset(client);
    if (client->server) {
      _server_unref(client->server);
    }
    pthread_mutex_destroy(&client->request.user_mtx);
    iwpool_destroy(client->pool);
  }
}

static void _client_unref(struct client *client) {
  if (--client->refs == 0) {
    _client_destroy(client);
  }
}

static iwrc _client_init(struct client *client) {
  iwrc rc = 0;
  _client_reset(client);
  client->flags = HTTP_AUTOMATIC;
  memset(&client->parser, 0, sizeof(client->parser));
  client->parser.meta = M_ANY;
  client->chunk_cb = 0;
  client->tokens.capacity = 32;
  client->tokens.size = 0;
  client->tokens.buf = malloc(sizeof(client->tokens.buf[0]) * client->tokens.capacity);
  if (!client->tokens.buf) {
    client->tokens.capacity = 0;
    rc = iwrc_set_errno(IW_ERROR_ALLOC, errno);
    goto finish;
  }
  if (client->server->spec.request_timeout_sec > 0) {
    iwn_poller_set_timeout(client->server->spec.poller, client->fd, client->server->spec.request_timeout_sec);
  }

finish:
  return rc;
}

IW_INLINE bool _client_write_bytes(struct client *client) {
  struct iwn_poller_adapter *pa = client->request.poller_adapter;
  struct stream *stream = &client->stream;
  if (stream->length > stream->bytes_total) {
    ssize_t bytes = pa->write(pa,
                              (uint8_t*) stream->buf + stream->bytes_total,
                              stream->length - stream->bytes_total);
    if (bytes > 0) {
      stream->bytes_total += bytes;
    }
    return errno != EPIPE;
  } else {
    return true;
  }
}

static void _client_write(struct client *client) {
  iwrc rc = 0;
  struct stream *stream = &client->stream;
  struct iwn_poller_adapter *pa = client->request.poller_adapter;

again:
  if (!_client_write_bytes(client)) {
    client->flags |= HTTP_END_SESSION;
    return;
  }
  if (stream->bytes_total != stream->length || pa->has_pending_write_bytes(pa)) {
    rc = pa->arm(pa, IWN_POLLOUT);
  } else if (client->flags & (HTTP_CHUNKED_RESPONSE | HTTP_STREAM_RESPONSE)) {
    _stream_free_buffer(client);
    if (client->server->spec.request_timeout_sec > 0) {
      iwn_poller_set_timeout(client->server->spec.poller, client->fd, client->server->spec.request_timeout_sec);
    }
    bool again = false;
    if (!client->chunk_cb || !client->chunk_cb((void*) client, &again)) {
      client->flags |= HTTP_END_SESSION;
    } else if (again) {
      goto again;
    }
  } else {
    bool (*on_response_completed)(struct iwn_http_req*) = client->request.on_response_completed;
    if (IW_UNLIKELY(on_response_completed)) {
      client->request.on_response_completed = 0;
      if (!on_response_completed(&client->request)) {
        client->flags |= HTTP_END_SESSION;
      }
    } else if (  (client->flags & HTTP_KEEP_ALIVE)
              && (client->flags & HTTP_REQ_COMPLETE)) {
      client->state = HTTP_SESSION_INIT;
      if (client->server->spec.request_timeout_keepalive_sec > 0) {
        iwn_poller_set_timeout(client->server->spec.poller, client->fd,
                               client->server->spec.request_timeout_keepalive_sec);
      }
    } else {
      // The request body was not fully parsed (a streamed request body ignored by
      // the handler) or keep-alive is not requested: the parser state does not
      // match the connection stream anymore, do not reuse the connection.
      client->flags |= HTTP_END_SESSION;
    }
  }

  if (rc) {
    iwlog_ecode_error3(rc);
    client->flags |= HTTP_END_SESSION;
  }
}

static bool _client_read_bytes(struct client *client) {
  struct iwn_poller_adapter *pa = client->request.poller_adapter;
  struct stream *stream = &client->stream;
  struct server *server = client->server;
  if (stream->index < stream->length) {
    return true;
  }
  if (!stream->buf) {
    stream->length = 0;
    stream->capacity = 0;
    stream->buf = malloc(server->spec.request_buf_size + 1 /* \0 */);
    if (!stream->buf) {
      return false;
    }
    stream->capacity = server->spec.request_buf_size;
  }
  ssize_t bytes;
  do {
    bytes = pa->read(pa, (uint8_t*) stream->buf + stream->length, stream->capacity - stream->length);
    if (bytes > 0) {
      stream->length += bytes;
      stream->bytes_total += bytes;
    }
    if (stream->length == stream->capacity) {
      if (stream->capacity != server->spec.request_buf_max_size) {
        ssize_t ncap = stream->capacity * 2;
        if (ncap > server->spec.request_buf_max_size) {
          ncap = server->spec.request_buf_max_size;
        }
        char *nbuf = realloc(stream->buf, ncap + 1 /* \0 */);
        if (!nbuf) {
          bytes = 0;
          break;
        }
        stream->capacity = ncap;
        stream->buf = nbuf;
      } else {
        break;
      }
    }
  } while (bytes > 0);

  return bytes != 0;
}

IW_INLINE bool _meta_trigger(struct parser *parser, int event) {
  if (parser->meta == M_ERR) {
    return true;
  }
  int8_t to = _meta_transitions[parser->meta * HS_META_TYPE_LEN + event];
  parser->meta = to;
  return to == M_ERR;
}

struct token _meta_emit_token(struct parser *parser) {
  struct token token = { 0 };
  switch (parser->meta) {
    case M_SEN:
      token.type = HS_TOK_CHUNK_BODY;
      _meta_trigger(parser, HS_META_NEXT);
      break;
    case M_END:
      token.type = HS_TOK_REQ_END;
      memset(parser, 0, sizeof(*parser));
      break;
    default:
      break;
  }
  return token;
}

struct token _transition(struct client *client, char c, int8_t from, int8_t to) {
  struct server *server = client->server;
  struct parser *parser = &client->parser;
  struct stream *stream = &client->stream;
  struct token emitted = { 0 };

  if (from == HN) {
    _stream_anchor(stream);
  }
  if (from != to) {
    int8_t type = _token_start_states[to];
    if (type != HS_TOK_NONE) {
      _stream_begin_token(stream, type);
    }
    if (from == CS && _meta_trigger(parser, HS_META_END_CHK_SIZE)) {
      emitted.type = HS_TOK_ERROR;
      return emitted;
    }
    if (to == HK) {
      ++parser->header_count;
      if (parser->header_count > server->spec.request_max_headers_count) {
        emitted.type = HS_TOK_ERROR;
      }
    } else if (to == HS) {
      if (_meta_trigger(parser, HS_META_END_KEY)) {
        emitted.type = HS_TOK_ERROR;
        return emitted;
      }
      emitted = _stream_emit(stream);
      if (!_header_name_check(parser, stream, &emitted)) {
        emitted.type = HS_TOK_ERROR;
        return emitted;
      }
    } else if (from == HS && to == HR) {
      _stream_begin_token(stream, HS_TOK_HEADER_VAL);
    }
    parser->match_index = 0;
  }

  char low, m = '\0';
  int in_bounds = 0;
  ssize_t body_left = 0;

#define MATCH(str__, meta__)                                       \
        in_bounds = parser->match_index < (int) sizeof(str__) - 1; \
        m = in_bounds ? str__[parser->match_index] : m;            \
        low = c >= 'A' && c <= 'Z' ? c + 32 : c;                   \
        if (low != m && _meta_trigger(parser, meta__)) {           \
          emitted.type = HS_TOK_ERROR;                             \
          return emitted;                                          \
        }

  switch (to) {
    case MS:
    case TS:
      emitted = _stream_emit(stream);
      break;
    case RR:
      emitted = _stream_emit(stream);
      break;
    case HR:
      if (parser->current_header_is_cl) {
        parser->current_header_is_cl = 0;
        if (!parser->content_length_digits) {
          // `Content-Length` value must be 1*DIGIT (RFC 9112 §6.3)
          emitted.type = HS_TOK_ERROR;
          return emitted;
        }
      } else if (parser->current_header_is_te) {
        parser->current_header_is_te = 0;
        int status = _transfer_encoding_parse(parser, stream->buf + stream->token.index, stream->token.len);
        if (status) {
          parser->error_status = (int16_t) status;
          emitted.type = HS_TOK_ERROR;
          return emitted;
        }
        parser->meta = M_MCK; // The chunked coding: `END_VALUE` moves to `M_CHK`
      }
      if (_meta_trigger(parser, HS_META_END_VALUE)) {
        emitted.type = HS_TOK_ERROR;
        return emitted;
      }
      emitted = _stream_emit(stream);
      break;
    case HK:
      MATCH("transfer-encoding", HS_META_NOT_TRANSFER_ENC);
      MATCH("content-length", HS_META_NOT_CONTENT_LEN);
      parser->match_index++;
      break;
    case HV:
      if (parser->meta == M_CLV) {
        if (c == ' ' || c == '\t') {
          parser->content_length_ows = 1; // Trailing OWS of the field value is ignored
        } else if (  c < '0' || c > '9' || parser->content_length_ows
                  || !_length_accumulate(&parser->content_length, c - '0', 10)) {
          emitted.type = HS_TOK_ERROR;
          break;
        } else {
          parser->content_length_digits = 1;
        }
      }
      break;
    case HN:
      if (  parser->meta == M_SML
         && !_stream_can_contain(client, parser->content_length)
         && _meta_trigger(parser, HS_META_LARGE_BODY)) {
        emitted.type = HS_TOK_ERROR;
        return emitted;
      }
      if (parser->meta == M_BIG || parser->meta == M_CHK) {
        emitted.type = HS_TOK_BODY_STREAM;
      }
      if (_meta_trigger(parser, HS_META_END_HEADERS)) {
        emitted.type = HS_TOK_ERROR;
        return emitted;
      }
      if (parser->content_length == 0 && parser->meta == M_BDY) {
        parser->meta = M_END;
      }
      if (parser->meta == M_END) {
        emitted.type = HS_TOK_BODY;
      }
      break;
    case CS:
      if (c != '0' && _meta_trigger(parser, HS_META_NON_ZERO)) {
        emitted.type = HS_TOK_ERROR;
        return emitted;
      }
      int digit = -1;
      if (c >= 'A' && c <= 'F') {
        digit = c - 'A' + 10;
      } else if (c >= 'a' && c <= 'f') {
        digit = c - 'a' + 10;
      } else if (c >= '0' && c <= '9') {
        digit = c - '0';
      }
      if (digit < 0 || !_length_accumulate(&parser->content_length, digit, 0x10)) {
        // The chunk size is a sequence of HEXDIG (RFC 9112 §7.1)
        emitted.type = HS_TOK_ERROR;
        return emitted;
      }
      break;
    case CB:
    case BD:
      if (parser->meta == M_STR) {
        _stream_begin_token(stream, HS_TOK_CHUNK_BODY);
      }
      body_left = parser->content_length - parser->body_consumed;
      if (_stream_jump(stream, body_left)) {
        emitted = _stream_emit(stream);
        if (_meta_trigger(parser, HS_META_NEXT)) {
          emitted.type = HS_TOK_ERROR;
          return emitted;
        }
        if (to == CB) {
          parser->state = CD;
          if (parser->content_length == 0) {
            // Terminal zero-length chunk: the body is complete, its trailer section follows.
            // The empty chunk body token is not reported, `HS_TOK_REQ_END` concludes the body.
            emitted.type = HS_TOK_NONE;
          }
        }
        parser->content_length = 0;
        parser->body_consumed = 0;
      } else {
        parser->body_consumed += _stream_jumpall(stream);
        if (parser->meta == M_STR) {
          emitted = _stream_emit(stream);
          _stream_shift(stream);
        }
      }
      break;
    case C2:
      if (_meta_trigger(parser, HS_META_END_CHUNK)) {
        emitted.type = HS_TOK_ERROR;
        return emitted;
      }
      break;
    case BR:
      emitted.type = HS_TOK_ERROR;
      break;
    default:
      break;
  }
#undef MATCH

  return emitted;
}

static iwrc _fd_make_non_blocking(iwn_fd_t fd) {
  if (iwn_socket_set_nonblock(fd, true) != 0) {
    return iwrc_set_errno(IW_ERROR_ERRNO, errno);
  }
  return 0;
}

static void _proxy_connect_check_timeout(void *d) {
  struct client *client = d;
  if (client) {
    struct proxy *proxy = &client->proxy;
    proxy->fd_timeout = -1;
    if (!proxy->connected) {
      iwlog_warn("Proxy | Connection timeout %s on timeout %u sec", proxy->url_raw, proxy->timeout_connect_sec);
      iwn_fd_t fd = proxy->fd;
      if (fd > -1) {
        iwn_poller_remove(client->poller, fd);
      }
    }
    _client_unref(client);
  }
}

static void _proxy_connect_check_cancel(void *d) {
  struct client *client = d;
  if (client) {
    client->proxy.fd_timeout = -1;
    _client_unref(client);
  }
}

static void _proxy_endpoint_on_dispose(const struct iwn_poller_task *t) {
  struct client *client = t->user_data;
  if (client) {
    client->proxy.connected = false;
    client->proxy.disconnected = true;
    client->proxy.fd = -1;
    iwn_fd_t fd = client->fd;
    if (fd > -1) { // Flush rest of buffers if any
      iwn_poller_arm_events(t->poller, fd, IWN_POLLOUT);
    }
    fd = client->proxy.fd_timeout;
    if (fd != -1) { // Close timeout checker
      iwn_poller_remove(t->poller, fd);
    }
    _client_unref(client);
  }
}

static iwrc _proxy_to_endpoint_write_lk(struct client *client) {
  iwrc rc = 0;
  struct proxy *proxy = &client->proxy;
  while (iwxstr_size(proxy->to_endpoint_buf)) {
    ssize_t rci = iwn_socket_send(proxy->fd,
                                  iwxstr_ptr(proxy->to_endpoint_buf),
                                  iwxstr_size(proxy->to_endpoint_buf),
                                  IWN_MSG_NOSIGNAL);
    if (rci == -1) {
      if (errno == EINTR) {
        continue;
      } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
      break;
    } else if (rci == 0) {
      rc = IW_ERROR_EOF;
      break;
    }
    iwxstr_shift(proxy->to_endpoint_buf, rci);
  }
  return rc;
}

static iwrc _proxy_from_endpoint_read_lk(struct client *client) {
  iwrc rc = 0;
  while (!rc) {
    char buf[1024];
    ssize_t rci = iwn_socket_recv_nonblock(client->proxy.fd, buf, sizeof(buf));
    if (rci == -1) {
      if (errno == EINTR) {
        continue;
      } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
      break;
    } else if (rci == 0) {
      rc = IW_ERROR_EOF;
      break;
    }
    rc = iwxstr_cat(client->proxy.from_endpoint_buf, buf, rci);
  }
  return rc;
}

static int64_t _proxy_endpoint_on_ready(const struct iwn_poller_task *t, uint32_t events) {
  iwrc rc = 0;
  uint32_t arm_client = 0;
  uint32_t ret = IWN_POLLET;

  struct client *client = t->user_data;
  struct proxy *proxy = &client->proxy;

  if (!proxy->connected) {
    struct sockaddr_storage sa = { 0 };
    iwn_socklen_t sa_len = sizeof(sa);
    if (iwn_socket_getpeername(t->fd, (void*) &sa, &sa_len) == 0) {
      proxy->connected = true;
      arm_client |= IWN_POLLIN;
      ret |= IWN_POLLOUT;
    } else {
      proxy->rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
      iwlog_ecode_error(proxy->rc, "Proxy | Connection to the proxy endpoint: %s failed", proxy->url_raw);
      return -1;
    }
  }

  if (events & IWN_POLLIN) {
    pthread_mutex_lock(&proxy->mtx);
    rc = _proxy_from_endpoint_read_lk(client);
    pthread_mutex_unlock(&proxy->mtx);
    RCGO(rc, finish);
  }

  if (events & IWN_POLLOUT) {
    pthread_mutex_lock(&proxy->mtx);
    rc = _proxy_to_endpoint_write_lk(client);
    pthread_mutex_unlock(&proxy->mtx);
    RCGO(rc, finish);
  }

  pthread_mutex_lock(&proxy->mtx);
  if (iwxstr_size(proxy->from_endpoint_buf)) {
    arm_client |= IWN_POLLOUT;
  }
  if (!proxy->channel_buf_max_size || iwxstr_size(proxy->from_endpoint_buf) < proxy->channel_buf_max_size) {
    ret |= IWN_POLLIN;
  }
  if (iwxstr_size(proxy->to_endpoint_buf)) {
    ret |= IWN_POLLOUT;
  } else {
    arm_client |= IWN_POLLIN;
  }
  pthread_mutex_unlock(&proxy->mtx);

  if (arm_client) {
    iwn_poller_arm_events(t->poller, client->fd, arm_client);
  }

finish:
  return rc ? -1 : ret;
}

static iwrc _proxy_endpoint_connect(struct client *client) {
  iwrc rc = 0;
  int rci = 0;
  iwn_fd_t fd = -1;

  struct proxy *proxy = &client->proxy;
  if (proxy->fd > -1) {
    return IW_ERROR_INVALID_STATE;
  }

  char nbuf[IWNUMBUF_SIZE];
  snprintf(nbuf, sizeof(nbuf), "%d", proxy->url.port);
  char *port = nbuf;

  struct addrinfo *si, *p, hints = {
    .ai_family = PF_UNSPEC,
    .ai_socktype = SOCK_STREAM
  };

  rci = getaddrinfo(proxy->url.host, port, &hints, &si);
  if (rci) {
    rc = IW_ERROR_FAIL;
    iwlog_ecode_error(rc, "Proxy | getaddrinfo() fail %s:%d %s", proxy->url.host, proxy->url.port, gai_strerror(rci));
    return rc;
  }

  p = 0;
  while ((p = iwn_socket_addr_next(si, p))) {
    char saddr[INET6_ADDRSTRLEN + 50];
    struct sockaddr *sa = p->ai_addr;
    void *addr = 0;

    if (sa->sa_family == AF_INET) {
      addr = &((struct sockaddr_in*) sa)->sin_addr;
    } else if (sa->sa_family == AF_INET6) {
      addr = &((struct sockaddr_in6*) sa)->sin6_addr;
    } else {
      rc = IW_ERROR_FAIL;
      iwlog_ecode_error(rc, "Proxy | Unsupported address family: 0x%x", (int) sa->sa_family);
      goto finish;
    }

    if (!inet_ntop(p->ai_family, addr, saddr, sizeof(saddr))) {
      rc = iwrc_set_errno(IW_ERROR_ERRNO, errno);
      goto finish;
    }

    fd = iwn_socket_new(p->ai_family, p->ai_socktype, p->ai_protocol);
    if (fd == -1) {
      iwlog_warn("Proxy | Error opening socket %s:%d %s %s", proxy->url.host, proxy->url.port, saddr,
                 strerror(errno));
      continue;
    }

    RCC(rc, finish, _fd_make_non_blocking(fd));

#ifdef TCP_SYNCNT
    if (proxy->timeout_connect_sec == 0) { // Apply 7s default timeout on Linux
      int syn_ret = 2;                     // Send a total of 3 SYN packets
      iwn_socket_setsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, &syn_ret, sizeof(syn_ret));
    }
#endif

    do {
      rci = iwn_socket_connect(fd, p->ai_addr, p->ai_addrlen);
    } while (rci == -1 && errno == EINTR);

    if (rci == -1 && errno != EAGAIN && errno != EINPROGRESS) {
      iwlog_warn("Proxy | Error connecting %s %s %s", proxy->url_raw, saddr, strerror(errno));
      iwn_socket_close(fd), fd = -1;
      continue;
    }
    break;
  }

  if (!p) {
    rc = IW_ERROR_FAIL;
    iwlog_ecode_error(rc, "Proxy | Invalid endpoint address provided: %s", proxy->url_raw);
    goto finish;
  }

  ++client->refs;
  proxy->fd = fd;
  rc = iwn_poller_add(&(struct iwn_poller_task) {
    .fd = fd,
    .user_data = client,
    .poller = client->poller,
    .on_ready = _proxy_endpoint_on_ready,
    .on_dispose = _proxy_endpoint_on_dispose,
    .timeout = proxy->timeout_data_sec,
    .events = IWN_POLLOUT,
    .events_mod = IWN_POLLET,
  });
  if (rc) {
    proxy->fd = -1;
    _client_unref(client);
    goto finish;
  }

  if (proxy->timeout_connect_sec) {
    ++client->refs;
    rc = iwn_schedule2(&(struct iwn_scheduler_spec) {
      .poller = client->poller,
      .user_data = client,
      .task_fn = _proxy_connect_check_timeout,
      .on_cancel = _proxy_connect_check_cancel,
      .timeout_ms = 1000U * proxy->timeout_connect_sec,
    }, &fd);
    if (rc) {
      _client_unref(client);
      rc = 0; // Do not allow this error to be propagated
    } else {
      proxy->fd_timeout = fd;
    }
  }

finish:
  freeaddrinfo(si);
  if (rc) {
    if (fd > -1) {
      iwn_socket_close(fd);
    }
  }

  return rc;
}

static iwrc _proxy_to_client_write_lk(struct client *client) {
  iwrc rc = 0;
  struct proxy *proxy = &client->proxy;
  while (iwxstr_size(proxy->from_endpoint_buf)) {
    ssize_t rci = iwn_socket_send(client->fd,
                                  iwxstr_ptr(proxy->from_endpoint_buf),
                                  iwxstr_size(proxy->from_endpoint_buf),
                                  IWN_MSG_NOSIGNAL);
    if (rci == -1) {
      if (errno == EINTR) {
        continue;
      } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
      break;
    } else if (rci == 0) {
      rc = IW_ERROR_EOF;
      break;
    }
    iwxstr_shift(proxy->from_endpoint_buf, rci);
  }
  return rc;
}

static iwrc _proxy_from_client_read_lk(struct client *client) {
  iwrc rc = 0;
  while (!rc) {
    char buf[1024];
    ssize_t rci = iwn_socket_recv_nonblock(client->fd, buf, sizeof(buf));
    if (rci == -1) {
      if (errno == EINTR) {
        continue;
      } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
      break;
    } else if (rci == 0) {
      rc = IW_ERROR_EOF;
      break;
    }
    rc = iwxstr_cat(client->proxy.to_endpoint_buf, buf, rci);
  }
  return rc;
}

static int64_t _proxy_client_on_ready(struct iwn_poller_adapter *pa, void *user_data, uint32_t events) {
  iwrc rc = 0;
  // force ret to be > 0 in order to not apply default slot events mask (IWN_POLLIN)
  // do read client channel only if proxy endpoint in connected state.
  int64_t ret = IWN_POLLET;
  uint32_t arm_endpoint = 0;
  struct client *client = user_data;
  struct proxy *proxy = &client->proxy;

  if (events & IWN_POLLIN) {
    pthread_mutex_lock(&proxy->mtx);
    rc = _proxy_from_client_read_lk(client);
    pthread_mutex_unlock(&proxy->mtx);
    RCGO(rc, finish);
  }

  if (events & IWN_POLLOUT) {
    pthread_mutex_lock(&proxy->mtx);
    rc = _proxy_to_client_write_lk(client);
    pthread_mutex_unlock(&proxy->mtx);
    RCGO(rc, finish);
  }

  pthread_mutex_lock(&proxy->mtx);
  if (!proxy->channel_buf_max_size || iwxstr_size(proxy->to_endpoint_buf) < proxy->channel_buf_max_size) {
    ret |= IWN_POLLIN;
  }
  if (iwxstr_size(proxy->to_endpoint_buf)) {
    // Also keeps waiting for the connect completion while the connection is in progress.
    arm_endpoint |= IWN_POLLOUT;
  }
  if (iwxstr_size(proxy->from_endpoint_buf)) {
    ret |= IWN_POLLOUT;
  } else if (proxy->disconnected) {
    ret = -1;
  } else if (proxy->connected) {
    arm_endpoint |= IWN_POLLIN;
  }
  pthread_mutex_unlock(&proxy->mtx);

  if (arm_endpoint) {
    iwn_poller_arm_events(client->poller, proxy->fd, arm_endpoint);
  }

finish:
  return rc ? -1 : ret;
}

static bool _proxy_init(struct client *client) {
  iwrc rc = 0;
  struct proxy *proxy = &client->proxy;

  if (!proxy->url_raw || proxy->rc) {
    proxy->rc = IW_ERROR_INVALID_STATE;
    return false;
  }
  if (!proxy->channel_buf_max_size) {
    proxy->channel_buf_max_size = (size_t) 1024 * 1024; // 1 Mb
  }
  pthread_mutex_init(&proxy->mtx, 0);
  RCB(finish, proxy->from_endpoint_buf = iwxstr_create_empty());

  RCB(finish, proxy->to_endpoint_buf = iwxstr_wrap(client->stream.buf, client->stream.length, client->stream.capacity));
  if (proxy->headers.first) {              // We have an extra headers for proxy endpoint
    for (struct iwn_pair *p = proxy->headers.first; p; p = p->next) {
      iwxstr_insert_printf(proxy->to_endpoint_buf, client->stream.index - 1,
                           "%.*s: %.*s\r\n", (int) p->key_len, p->key, (int) p->val_len, p->val);
    }
  }

  rc = _proxy_endpoint_connect(client);
  if (rc) {
    // Restore the original stream buffer
    client->stream.capacity = iwxstr_asize(proxy->to_endpoint_buf);
    client->stream.length = iwxstr_size(proxy->to_endpoint_buf);
    client->stream.buf = iwxstr_destroy_keep_ptr(proxy->to_endpoint_buf);
    proxy->to_endpoint_buf = 0;
    goto finish;
  }

  client->stream.buf = 0, client->stream.length = 0;
  client->injected_poller_evh = _proxy_client_on_ready;

finish:
  if (rc) {
    proxy->rc = rc;
    _proxy_destroy(client);
    iwlog_ecode_error3(rc);
    return false;
  }
  return true;
}

iwrc iwn_http_proxy_is_error(struct iwn_http_req *req) {
  if (IW_UNLIKELY(req->impl)) {
    return 0;
  }
  struct client *client = (void*) req;
  return client->proxy.rc;
}

bool iwn_http_proxy_is_enabled(struct iwn_http_req *req) {
  if (IW_UNLIKELY(req->impl)) {
    return false;
  }
  struct client *client = (void*) req;
  return client->proxy.url_raw != 0;
}

bool iwn_http_proxy_timeout_connect_set(struct iwn_http_req *req, uint32_t timeout_sec) {
  if (IW_UNLIKELY(req->impl)) {
    return false;
  }
  struct client *client = (void*) req;
  client->proxy.timeout_connect_sec = timeout_sec;
  return true;
}

bool iwn_http_proxy_timeout_data_set(struct iwn_http_req *req, uint32_t timeout_sec) {
  if (IW_UNLIKELY(req->impl)) {
    return false;
  }
  struct client *client = (void*) req;
  client->proxy.timeout_data_sec = timeout_sec;
  return true;
}

bool iwn_http_proxy_channel_buf_max_size_set(struct iwn_http_req *req, size_t max_size) {
  if (IW_UNLIKELY(req->impl)) {
    return false;
  }
  struct client *client = (void*) req;
  client->proxy.channel_buf_max_size = max_size;
  return true;
}

bool iwn_http_proxy_header_set(
  struct iwn_http_req *req,
  const char          *header_name,
  const char          *header_value,
  ssize_t              header_value_len) {
  if (IW_UNLIKELY(req->impl)) {
    return false;
  }
  struct client *client = (void*) req;
  size_t header_name_len = strlen(header_name);
  char *hname = iwpool_strndup2(client->pool, header_name, header_name_len);
  if (!hname) {
    return false;
  }
  char *hvalue = iwpool_strndup2(client->pool, header_value, header_value_len);
  if (!hvalue) {
    return false;
  }
  return iwn_pair_add_pool(client->pool,
                           &client->proxy.headers,
                           hname, header_name_len,
                           hvalue, header_value_len) == 0;
}

bool iwn_http_proxy_url_set(struct iwn_http_req *req, const char *url, ssize_t url_len) {
  if (IW_UNLIKELY(req->impl)) {
    return false;
  }
  iwrc rc = 0;
  if (!url || !req) {
    return false;
  }
  if (url_len < 0) {
    url_len = strlen(url);
  }
  struct client *client = (void*) req;
  struct proxy *proxy = &client->proxy;

  if (client->proxy.url_raw) { // url is set already
    return false;
  }

  char *urlbuf;
  RCB(finish, urlbuf = iwpool_strndup2(client->pool, url, url_len));
  RCB(finish, client->proxy.url_raw = iwpool_strndup2(client->pool, url, url_len));

  if (iwn_url_parse(&proxy->url, urlbuf) == -1) {
    rc = IW_ERROR_INVALID_VALUE;
    iwlog_ecode_error(rc, "Proxy | Malformed endpoint url: %s", url);
    goto finish;
  }
  if (!proxy->url.scheme) {
    proxy->url.scheme = "http";
  }
  if (strcmp(proxy->url.scheme, "http") != 0) {
    rc = IW_ERROR_UNSUPPORTED;
    iwlog_ecode_error(rc, "Proxy | %s protocol is not supported, url: %s", proxy->url.scheme, url);
    goto finish;
  }
  if (!proxy->url.path || !strcmp(proxy->url.path, "/")) {
    proxy->url.path = "";
  }
  if (strlen(proxy->url.path)) {
    rc = IW_ERROR_UNSUPPORTED;
    iwlog_ecode_error(rc, "Proxy | Non root url paths are not supported, url: %s", url);
    goto finish;
  }
  if (!proxy->url.port) {
    proxy->url.port = 80;
  }

finish:
  if (rc) {
    client->proxy.rc = rc;
    return false;
  }
  return true;
}

static bool _proxy_check(struct client *client) {
  if (client->server->spec.proxy_handler) {
    if (  client->server->spec.proxy_handler(&client->request)
       && client->proxy.url_raw) {
      return _proxy_init(client);
    }
  }
  return false;
}

struct token _token_parse(struct client *client) {
  struct server *server = client->server;
  struct parser *parser = &client->parser;
  struct stream *stream = &client->stream;
  struct token token = _meta_emit_token(parser);

  if (token.type != HS_TOK_NONE) {
    return token;
  }

  char c = 0;
  while (_stream_next(stream, &c)) {
    int8_t type = c < 0 ? HS_ETC : _ctype[(size_t) c];
    int8_t to = _transitions[parser->state * HS_CHAR_TYPE_LEN + type];
    if (to == HN) { // Headers end
      if (_proxy_check(client)) {
        token.type = HS_TOK_NONE;
        return token;
      }
    } else if (to == BD && parser->state == HN && parser->meta == M_ZER) {
      to = CS;
    } else if (to == BR && parser->state == CD && parser->meta == M_LST && type != HS_NL) {
      // Trailer section of the chunked request body (RFC 9112 §7.1.2), its fields are ignored
      to = TV;
    } else if (to == BR && parser->state == CS && (type == HS_SPC || type == HS_TAB)) {
      // BWS before a chunk extension (RFC 9112 §7.1.1)
      to = CW;
    }
    int8_t from = parser->state;
    parser->state = to;
    struct token emitted = _transition(client, c, from, to);
    _stream_consume(stream);
    if (emitted.type != HS_TOK_NONE) {
      return emitted;
    }
    if (parser->meta == M_END) {
      // The request is complete, do not consume bytes of the next pipelined request
      return _meta_emit_token(parser);
    }
  }
  if (parser->state == CB) {
    _stream_shift(stream);
  }
  token = _meta_emit_token(parser);
  struct token *ct = &stream->token;
  if (  ct->type != HS_TOK_CHUNK_BODY
     && ct->type != HS_TOK_BODY
     && ct->len > server->spec.request_token_max_len) {
    token.type = HS_TOK_ERROR;
  }
  return token;
}

static struct iwn_val _token_get_string(struct client *client, int token_type) {
  struct iwn_val ret = { 0 };
  if (client->tokens.buf == 0) {
    return ret;
  }
  for (int i = 0; i < client->tokens.size; ++i) {
    struct token token = client->tokens.buf[i];
    if (token.type == token_type) {
      ret.buf = &client->stream.buf[token.index];
      ret.len = token.len;
      return ret;
    }
  }
  return ret;
}

#ifdef IWN_HTTP2

// HTTP/2 connection preface (RFC 9113 §3.3)
#define IWN_H2_PREFACE     "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define IWN_H2_PREFACE_LEN (sizeof(IWN_H2_PREFACE) - 1)

/// Hands the connection over to the HTTP/2 transport.
/// `buf`/`len` are the already read bytes following the connection preface.
static bool _client_http2_attach(struct client *client, const uint8_t *buf, size_t len) {
  if (!client->server->spec.http2) {
    return false;
  }
  struct iwn_http_req *request = &client->request;
  if (!iwn_http2_conn_attach_preface(request, buf, len)) {
    return false;
  }
  client->state = HTTP_SESSION_NOP;
  client->_transport_events = client->injected_poller_evh(request->poller_adapter, request, IWN_POLLIN);
  if (client->_transport_events < 0) {
    client->flags |= HTTP_END_SESSION;
  }
  return true;
}

/// Probes the unparsed connection data for the HTTP/2 connection preface.
/// @return 1 if the connection was handed over to HTTP/2, 2 if more data is needed,
///         0 if the connection does not start with the HTTP/2 preface.
static int _client_http2_preface_probe(struct client *client) {
  struct stream *stream = &client->stream;
  if (!client->server->spec.http2 || stream->index != 0 || stream->length == 0) {
    return 0;
  }
  size_t len = (size_t) stream->length;
  size_t n = len < IWN_H2_PREFACE_LEN ? len : IWN_H2_PREFACE_LEN;
  if (memcmp(stream->buf, IWN_H2_PREFACE, n) != 0) {
    return 0;
  }
  if (len < IWN_H2_PREFACE_LEN) {
    return 2;
  }
  return _client_http2_attach(client, (uint8_t*) stream->buf + IWN_H2_PREFACE_LEN, len - IWN_H2_PREFACE_LEN) ? 1 : 0;
}

#endif

static void _client_read(struct client *client) {
  struct token token;

again:
  client->state = HTTP_SESSION_READ;
  if (client->server->spec.request_timeout_sec > 0) {
    iwn_poller_set_timeout(client->server->spec.poller, client->fd, client->server->spec.request_timeout_sec);
  }
  if (!_client_read_bytes(client)) {
    client->flags |= HTTP_END_SESSION;
    return;
  }
#ifdef IWN_HTTP2
  if (IW_UNLIKELY(client->server->spec.http2)) {
    int probe = _client_http2_preface_probe(client);
    if (probe == 1) {
      return;
    } else if (probe == 2) {
      // The connection may start with the HTTP/2 preface. Try to read the rest of it
      // before running the HTTP/1 parser.
      struct stream *stream = &client->stream;
      ssize_t index = stream->index;
      stream->index = stream->length;
      bool ok = _client_read_bytes(client);
      stream->index = index;
      if (!ok) {
        client->flags |= HTTP_END_SESSION;
        return;
      }
      if (_client_http2_preface_probe(client) != 0) {
        return;
      }
    }
  }
#endif
  do {
    token = _token_parse(client);
    if (token.type == HS_TOK_REQ_END || client->parser.meta == M_END) {
      client->flags |= HTTP_REQ_COMPLETE;
    }
    if (token.type != HS_TOK_NONE) {
      if (IW_UNLIKELY(client->tokens.size == client->tokens.capacity)) {
        ssize_t ncap = client->tokens.capacity * 2;
        struct token *nbuf = realloc(client->tokens.buf, ncap * sizeof(client->tokens.buf[0]));
        if (!nbuf) {
          client->flags |= HTTP_END_SESSION;
          return;
        }
        client->tokens.buf = nbuf;
        client->tokens.capacity = ncap;
      }
      client->tokens.buf[client->tokens.size++] = token;
    }
    switch (token.type) {
      case HS_TOK_ERROR:
        if (client->flags & HTTP_RESPONSE_QUEUED) {
          // The response has already been written: the request error cannot be
          // reported anymore, close the connection instead of appending a second
          // response to the same request.
          client->flags |= HTTP_END_SESSION;
        } else if (client->parser.error_status == 501) {
          _client_response_error(client, 501, "Not implemented");
        } else {
          _client_response_error(client, 400, "Bad request");
        }
        break;
      case HS_TOK_BODY:
        client->state = HTTP_SESSION_NOP;
        if (token.len > 0) {
          // We have allocated one extra byte behind client->stream-capacity
          client->stream.buf[token.index + token.len] = '\0';
        }
        if (!client->server->spec.request_handler(&client->request)) {
          client->flags |= HTTP_END_SESSION;
          return;
        }
        break;
      case HS_TOK_BODY_STREAM:
        client->state = HTTP_SESSION_NOP;
        client->flags |= HTTP_STREAMED;
        if (!client->server->spec.request_handler(&client->request)) {
          client->flags |= HTTP_END_SESSION;
          return;
        }
        break;
      case HS_TOK_CHUNK_BODY:
      case HS_TOK_REQ_END:
        client->state = HTTP_SESSION_NOP;
        if (!client->chunk_cb) {
          break;
        }
        bool again = false;
        if (!client->chunk_cb(&client->request, &again)) {
          client->flags |= HTTP_END_SESSION;
          return;
        } else if (again) {
          goto again;
        }
        break;
      default:
        break;
    }
  } while (token.type != HS_TOK_NONE && client->state == HTTP_SESSION_READ);
}

static int64_t _client_on_poller_adapter_event(struct iwn_poller_adapter *pa, void *user_data, uint32_t events) {
  struct client *client = user_data;
  if (client->request.poller_adapter != pa) {
    client->request.poller_adapter = pa;
  }
#ifdef IWN_HTTP2
  if (IW_UNLIKELY(client->state == HTTP_SESSION_INIT && client->server->spec.http2)) {
    if (iwn_http2_conn_attach_alpn(&client->request)) {
      client->state = HTTP_SESSION_NOP;
    }
  }
#endif
  if (client->injected_poller_evh) {
    return client->injected_poller_evh(pa, &client->request, events);
  }

  iwrc rc = 0;
  int64_t resp = 0;

  switch (client->state) {
    case HTTP_SESSION_INIT:
      RCC(rc, finish, _client_init(client));
      client->state = HTTP_SESSION_READ;
    // NOTE: Fallthrough
    case HTTP_SESSION_READ:
      _client_read(client);
      if (IW_UNLIKELY(client->_transport_events)) {
        resp = client->_transport_events;
        client->_transport_events = 0;
      }
      break;
    case HTTP_SESSION_WRITE:
      _client_write(client);
      break;
    default:
      break;
  }
  if (client->flags & HTTP_END_SESSION) {
    resp = -1;
  }

finish:
  if (rc) {
    iwlog_ecode_error3(rc);
    resp = -1;
  }
  return resp;
}

void iwn_http_inject_poller_events_handler(struct iwn_http_req *request, iwn_on_poller_adapter_event eh) {
  if (IW_UNLIKELY(request->impl)) {
    request->impl->poller_events_inject(request, eh);
    return;
  }
  struct client *client = (void*) request;
  client->injected_poller_evh = eh;
}

static void _client_on_poller_adapter_dispose(struct iwn_poller_adapter *pa, void *user_data) {
  struct client *client = user_data;
  client->fd = -1;
  if (client->proxy.fd > -1) { // Shutdown associated proxy channel
    iwn_poller_remove(pa->poller, client->proxy.fd);
  }
  _client_unref(client);
}

static iwrc _client_accept(struct server *server, iwn_fd_t fd, struct sockaddr_storage *sockaddr) {
  iwrc rc = 0;
  struct iwpool *pool = iwpool_create_empty();
  if (!pool) {
    rc = iwrc_set_errno(IW_ERROR_ALLOC, errno);
    iwn_socket_close(fd);
    return rc;
  }
  struct client *client = iwpool_calloc(sizeof(*client), pool);
  if (!client) {
    rc = iwrc_set_errno(IW_ERROR_ALLOC, errno);
    goto finish;
  }
  client->pool = pool;
  client->poller = server->spec.poller;
  client->fd = fd;
  client->proxy.fd = -1;
  client->proxy.fd_timeout = -1;
  client->refs = 1;
  memcpy(&client->sockaddr, sockaddr, sizeof(client->sockaddr));

  struct sockaddr *sa = (void*) sockaddr;

  if (sa->sa_family == AF_INET) {
    if (inet_ntop(AF_INET, &(((struct sockaddr_in*) sa)->sin_addr), client->ip, sizeof(client->ip)) == 0) {
      client->ip[0] = '\0';
    }
  } else if (sa->sa_family == AF_INET6) {
    if (inet_ntop(AF_INET6, &(((struct sockaddr_in6*) sa)->sin6_addr), client->ip, sizeof(client->ip)) == 0) {
      client->ip[0] = '\0';
    }
  } else {
    client->ip[0] = '\0';
  }

  pthread_mutexattr_t attr;
  pthread_mutexattr_init(&attr);
  pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
  pthread_mutex_init(&client->request.user_mtx, &attr);
  pthread_mutexattr_destroy(&attr);

  RCC(rc, finish, _server_ref(server, &client->server));
  client->request.server_user_data = client->server->spec.user_data;

  RCC(rc, finish, _fd_make_non_blocking(fd));

  struct iwn_tls_server_config *tls_config = 0;
  pthread_mutex_lock(&server->mtx_ssl);
  tls_config = server->tls_config;
  if (tls_config) {
    // TLS settings and their ALPN protocols are shared with other connections.
    rc = iwn_tls_server_poller_adapter_borrow(&(struct iwn_tls_server_poller_adapter_spec) {
      .tls_impl = server->spec.ssl.tls_impl,
      .events = IWN_POLLIN,
      .events_mod = IWN_POLLET,
      .fd = fd,
      .on_dispose = _client_on_poller_adapter_dispose,
      .on_event = _client_on_poller_adapter_event,
      .poller = server->spec.poller,
      .timeout_sec = server->spec.request_timeout_sec,
      .user_data = client,
    }, tls_config);
  }
  pthread_mutex_unlock(&server->mtx_ssl);
  if (!tls_config) {
    rc = iwn_direct_poller_adapter(
      server->spec.poller, fd,
      _client_on_poller_adapter_event,
      _client_on_poller_adapter_dispose,
      client, IWN_POLLIN, IWN_POLLET,
      server->spec.request_timeout_sec);
  }

finish:
  if (rc) {
    iwn_socket_close(fd);
    if (client) {
      _client_unref(client);
    } else {
      iwpool_destroy(pool);
    }
  }

  return rc;
}

///////////////////////////////////////////////////////////////////////////
//								      Client Public API                                //
///////////////////////////////////////////////////////////////////////////

bool iwn_http_request_is_streamed(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->request_is_streamed(request);
  }
  struct client *client = (void*) request;
  return (client->flags & HTTP_STREAMED);
}

bool iwn_http_request_is_secure(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->request_is_secure(request);
  }
  struct client *client = (void*) request;
  return client->server->https;
}

bool iwn_http_request_is_http2(struct iwn_http_req *request) {
  return request->impl && request->impl->request_is_http2(request);
}

const char* iwn_http_request_remote_ip(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->request_remote_ip(request);
  }
  struct client *client = (void*) request;
  return client->ip;
}

struct iwn_val iwn_http_request_target(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->request_target(request);
  }
  return _token_get_string((void*) request, HS_TOK_TARGET);
}

bool iwn_http_request_target_is(struct iwn_http_req *request, const char *target, ssize_t target_len) {
  struct iwn_val val = iwn_http_request_target(request);
  if (target_len < 0) {
    target_len = strlen(target);
  }
  return val.len == target_len && memcmp(val.buf, target, target_len) == 0;
}

struct iwn_val iwn_http_request_method(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->request_method(request);
  }
  return _token_get_string((void*) request, HS_TOK_METHOD);
}

struct iwn_val iwn_http_request_body(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->request_body(request);
  }
  return _token_get_string((void*) request, HS_TOK_BODY);
}

void iwn_http_request_user_lock(struct iwn_http_req *request) {
  pthread_mutex_lock(&request->user_mtx);
}

void iwn_http_request_user_unlock(struct iwn_http_req *request) {
  pthread_mutex_unlock(&request->user_mtx);
}

void iwn_http_request_chunk_next(struct iwn_http_req *request, iwn_http_server_chunk_handler chunk_cb) {
  if (IW_UNLIKELY(request->impl)) {
    request->impl->request_chunk_next(request, chunk_cb);
    return;
  }
  struct client *client = (void*) request;
  client->chunk_cb = chunk_cb;
  _client_read(client);
}

struct iwn_val iwn_http_request_chunk_get(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->request_chunk_get(request);
  }
  struct client *client = (void*) request;
  struct token *token = &client->tokens.buf[client->tokens.size - 1];
  return (struct iwn_val) {
           .buf = &client->stream.buf[token->index],
           .len = token->len
  };
}

void iwn_http_connection_set_automatic(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    request->impl->connection_set_automatic(request);
    return;
  }
  struct client *client = (void*) request;
  client->flags |= HTTP_AUTOMATIC;
  client->flags &= ~HTTP_KEEP_ALIVE;
}

void iwn_http_connection_set_keep_alive(struct iwn_http_req *request, bool keep_alive) {
  if (IW_UNLIKELY(request->impl)) {
    request->impl->connection_set_keep_alive(request, keep_alive);
    return;
  }
  struct client *client = (void*) request;
  client->flags &= ~HTTP_AUTOMATIC;
  if (keep_alive) {
    client->flags |= HTTP_KEEP_ALIVE;
  } else {
    client->flags &= ~HTTP_KEEP_ALIVE;
  }
}

void iwn_http_connection_set_upgrade(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    request->impl->connection_set_upgrade(request);
    return;
  }
  struct client *client = (void*) request;
  client->flags &= ~HTTP_AUTOMATIC;
  client->flags &= ~HTTP_KEEP_ALIVE;
  client->flags |= HTTP_UPGRADE;
}

bool iwn_http_connection_is_upgrade(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->connection_is_upgrade(request);
  }
  struct client *client = (void*) request;
  return client->flags & HTTP_UPGRADE;
}

struct iwn_val iwn_http_request_header_get(
  struct iwn_http_req *request,
  const char          *header_name,
  ssize_t              header_name_len) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->request_header_get(request, header_name, header_name_len);
  }
  struct client *client = (void*) request;
  if (header_name_len < 0) {
    header_name_len = strlen(header_name);
  }
  for (int i = 0; i < client->tokens.size; ++i) {
    struct token token = client->tokens.buf[i];
    if (token.type == HS_TOK_HEADER_KEY && token.len == header_name_len) {
      if (strncasecmp(&client->stream.buf[token.index], header_name, header_name_len) == 0) {
        token = client->tokens.buf[i + 1];
        return (struct iwn_val) {
                 .buf = &client->stream.buf[token.index],
                 .len = token.len
        };
      }
    }
  }
  return (struct iwn_val) {};
}

static bool _iteration_headers_assign(
  struct client  *client,
  struct iwn_val *key,
  struct iwn_val *val,
  int            *iter) {
  struct token token = client->tokens.buf[*iter];
  if (client->tokens.buf[*iter].type == HS_TOK_BODY) {
    return false;
  }
  *key = (struct iwn_val) {
    .buf = &client->stream.buf[token.index],
    .len = token.len
  };
  (*iter)++;
  token = client->tokens.buf[*iter];
  *val = (struct iwn_val) {
    .buf = &client->stream.buf[token.index],
    .len = token.len
  };
  return true;
}

bool iwn_http_request_headers_iterate(
  struct iwn_http_req *request,
  struct iwn_val      *key,
  struct iwn_val      *val,
  int                 *iter) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->request_headers_iterate(request, key, val, iter);
  }
  struct client *client = (void*) request;
  if (*iter == 0) {
    for ( ; *iter < client->tokens.size; (*iter)++) {
      struct token token = client->tokens.buf[*iter];
      if (token.type == HS_TOK_HEADER_KEY) {
        return _iteration_headers_assign(client, key, val, iter);
      }
    }
    return false;
  } else {
    (*iter)++;
    return _iteration_headers_assign(client, key, val, iter);
  }
}

int iwn_http_response_code_get(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->response_code_get(request);
  }
  return ((struct client*) request)->response.code;
}

iwrc iwn_http_response_code_set(struct iwn_http_req *request, int code) {
  if (code < 0 || code > 599) {
    return IW_ERROR_INVALID_ARGS;
  }
  if (code == 0) {
    code = 200;
  }
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->response_code_set(request, code);
  }
  struct client *client = (void*) request;
  client->response.code = code;
  return 0;
}

struct iwn_val iwn_http_response_header_get(struct iwn_http_req *request, const char *header_name) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->response_header_get(request, header_name);
  }
  struct client *client = (void*) request;
  for (struct header *h = client->response.headers; h; h = h->next) {
    if (strcasecmp(h->name, header_name) == 0) {
      return (struct iwn_val) {
               .buf = h->value,
               .len = strlen(h->value)
      };
    }
  }
  return (struct iwn_val) {};
}

iwrc iwn_http_response_header_add(
  struct iwn_http_req *request,
  const char          *header_name,
  const char          *header_value,
  ssize_t              header_value_len) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->response_header_add(request, header_name, header_value, header_value_len);
  }
  iwrc rc = 0;
  struct client *client = (void*) request;
  struct response *response = &client->response;
  struct header *header = 0;

  if (header_value_len < 0) {
    header_value_len = strlen(header_value);
  }
  if (!response->pool) {
    RCA(response->pool = iwpool_create_empty(), finish);
  }
  RCA(header = iwpool_alloc(sizeof(*header), response->pool), finish);
  RCA(header->name = iwpool_strdup2(response->pool, header_name), finish);
  for (char *p = header->name; *p != '\0'; ++p) {
    *p = (char) tolower((unsigned char) *p);
  }
  RCA(header->value = iwpool_strndup2(response->pool, header_value, header_value_len), finish);
  header->next = response->headers;
  response->headers = header;

finish:
  return rc;
}

iwrc iwn_http_response_header_set(
  struct iwn_http_req *request,
  const char          *header_name,
  const char          *header_value,
  ssize_t              header_value_len) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->response_header_set(request, header_name, header_value, header_value_len);
  }
  iwrc rc = 0;
  struct client *client = (void*) request;
  struct response *response = &client->response;
  struct header *header = 0;

  if (header_value_len < 0) {
    header_value_len = strlen(header_value);
  }

  if (!response->pool) {
    RCA(response->pool = iwpool_create_empty(), finish);
  }
  for (struct header *h = response->headers; h; h = h->next) {
    if (strcasecmp(h->name, header_name) == 0) {
      header = h;
      break;
    }
  }
  if (IW_LIKELY(header == 0)) {
    RCA(header = iwpool_alloc(sizeof(*header), response->pool), finish);
    RCA(header->name = iwpool_strdup2(response->pool, header_name), finish);
    for (char *p = header->name; *p != '\0'; ++p) {
      *p = (char) tolower((unsigned char) *p);
    }
    RCA(header->value = iwpool_strndup2(response->pool, header_value, header_value_len), finish);
    header->next = response->headers;
    response->headers = header;
  } else {
    RCA(header->value = iwpool_strndup2(response->pool, header_value, header_value_len), finish);
  }

finish:
  return rc;
}

iwrc iwn_http_response_header_i64_set(
  struct iwn_http_req *req,
  const char          *header_name,
  int64_t              header_value) {
  char buf[64];
  int len = snprintf(buf, sizeof(buf), "%" PRId64, header_value);
  return iwn_http_response_header_set(req, header_name, buf, len);
}

iwrc iwn_http_response_header_printf_va(
  struct iwn_http_req *req,
  const char          *header_name,
  const char          *fmt,
  va_list              va) {
  iwrc rc = 0;
  char buf[1024];
  char *wp = buf;

  va_list cva;
  va_copy(cva, va);

  int size = vsnprintf(wp, sizeof(buf), fmt, va);
  if (size < 0) {
    rc = IW_ERROR_FAIL;
    goto finish;
  }
  if (size >= sizeof(buf)) {
    RCA(wp = malloc(size + 1), finish);
    size = vsnprintf(wp, size + 1, fmt, cva);
    if (size < 0) {
      rc = IW_ERROR_FAIL;
      goto finish;
    }
  }

  rc = iwn_http_response_header_set(req, header_name, wp, size);

finish:
  va_end(cva);
  if (wp != buf) {
    free(wp);
  }
  return rc;
}

iwrc iwn_http_response_header_printf(
  struct iwn_http_req *req,
  const char          *header_name,
  const char          *fmt,
  ...) {
  va_list va;
  va_start(va, fmt);
  iwrc rc = iwn_http_response_header_printf_va(req, header_name, fmt, va);
  va_end(va);
  return rc;
}

void iwn_http_response_body_clear(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    request->impl->response_body_clear(request);
    return;
  }
  struct client *client = (void*) request;
  if (client->response.body) {
    if (client->response.body_free) {
      client->response.body_free((void*) client->response.body);
      client->response.body_free = 0;
    }
    client->response.body = 0;
  }
  client->response.body_len = 0;
}

void iwn_http_response_body_set(
  struct iwn_http_req *request,
  const char          *body,
  ssize_t              body_len,
  void               (*body_free)(void*)) {
  if (IW_UNLIKELY(request->impl)) {
    request->impl->response_body_set(request, body, body_len, body_free);
    return;
  }
  if (!body || body_len == 0) {
    iwn_http_response_body_clear(request);
    return;
  }
  struct client *client = (void*) request;
  if (body_len < 0) {
    body_len = strlen(body);
  }
  iwn_http_response_body_clear(request);
  client->response.body = body;
  client->response.body_len = body_len;
  client->response.body_free = body_free;
}

static void _client_autodetect_keep_alive(struct client *client) {
  struct iwn_val val = _token_get_string(client, HS_TOK_VERSION);
  if (val.buf == 0) {
    return;
  }
  int version = val.buf[val.len - 1] == '1';
  val = iwn_http_request_header_get(&client->request, "connection", IW_LLEN("connection"));
  if (  (client->flags & HTTP_END_SESSION)
     || (val.len == IW_LLEN("close") && strncasecmp(val.buf, "close", IW_LLEN("close")) == 0)
     || (val.len == 0 && version == HTTP_1_0)) {
    client->flags &= ~HTTP_KEEP_ALIVE;
  } else {
    client->flags |= HTTP_KEEP_ALIVE;
  }
}

static iwrc _client_response_headers_write(struct client *client, struct iwxstr *xstr) {
  iwrc rc = 0;
  for (struct header *h = client->response.headers; h; h = h->next) {
    RCC(rc, finish, iwxstr_printf(xstr, "%s: %s\r\n", h->name, h->value));
  }
  if (!(client->flags & (HTTP_CHUNKED_RESPONSE | HTTP_STREAM_RESPONSE | HTTP_HAS_CONTENT_LEN))) {
    RCC(rc, finish, iwxstr_printf(xstr, "content-length: %d\r\n", (int) client->response.body_len));
  }
  rc = iwxstr_cat(xstr, "\r\n", sizeof("\r\n") - 1);

finish:
  return rc;
}

static iwrc _client_response_headers_write_http(struct client *client, struct iwxstr *xstr) {
  iwrc rc = 0;
  struct iwn_val val = iwn_http_response_header_get(&client->request, "content-length");
  if (val.len) {
    client->flags |= HTTP_HAS_CONTENT_LEN;
  }
  if (client->flags & HTTP_AUTOMATIC) {
    _client_autodetect_keep_alive(client);
  }

  if (client->request.on_response_headers_write) {
    client->request.on_response_headers_write(&client->request);
  }
  if (client->_wf_on_response_headers_write) {
    client->_wf_on_response_headers_write(&client->request);
  }

  if (IW_UNLIKELY(client->flags & HTTP_UPGRADE)) {
    iwn_http_response_header_set(&client->request, "connection", "upgrade", IW_LLEN("upgrade"));
  } else if (client->flags & HTTP_KEEP_ALIVE) {
    iwn_http_response_header_set(&client->request, "connection", "keep-alive", IW_LLEN("keep-alive"));
  } else {
    iwn_http_response_header_set(&client->request, "connection", "close", IW_LLEN("close"));
  }

  if (client->response.code == 0) {
    client->response.code = 200;
  }
  char dbuf[32];
  _server_time(client->server, dbuf);
  RCC(rc, finish, iwxstr_printf(xstr, "HTTP/1.1 %d %s\r\ndate: %s\r\n",
                                client->response.code,
                                _status_text[client->response.code],
                                dbuf));

  rc = _client_response_headers_write(client, xstr);

finish:
  return rc;
}

IW_INLINE void _client_response_setbuf(struct client *client, struct iwxstr *xstr) {
  _stream_free_buffer(client);
  struct stream *s = &client->stream;
  s->length = iwxstr_size(xstr);
  s->buf = iwxstr_destroy_keep_ptr(xstr);
  s->capacity = s->length;
  client->state = HTTP_SESSION_WRITE;
  client->flags |= HTTP_RESPONSE_QUEUED;
  _response_free(client);
}

IW_INLINE void _client_response_setbuf2(struct client *client, char *buf, ssize_t buf_len, void (*buf_free)(void*)) {
  _stream_free_buffer(client);
  struct stream *s = &client->stream;
  s->buf = buf;
  s->buf_free = buf_free;
  s->length = buf_len;
  s->capacity = s->length;
  client->state = HTTP_SESSION_WRITE;
  client->flags |= HTTP_RESPONSE_QUEUED;
  _response_free(client);
}

iwrc iwn_http_response_end(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->response_end(request);
  }
  iwrc rc = 0;
  struct client *client = (void*) request;
  struct response *response = &client->response;
  struct iwxstr *xstr = iwxstr_create_empty();
  if (!xstr) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  RCC(rc, finish, _client_response_headers_write_http(client, xstr));
  if (response->body) {
    RCC(rc, finish, iwxstr_cat(xstr, response->body, response->body_len));
  }

  _client_response_setbuf(client, xstr);
  _client_write(client);

finish:
  if (rc) {
    iwxstr_destroy(xstr);
  }
  return rc;
}

static iwrc iwn_http_response_end_transfer_buf(struct iwn_http_req *request, struct iwxstr *buf) {
  iwrc rc = 0;
  struct client *client = (void*) request;
  struct iwxstr *hdrs = iwxstr_create_empty();
  if (!hdrs) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  iwn_http_response_body_clear(request);
  client->response.body_len = iwxstr_size(buf);
  RCC(rc, finish, _client_response_headers_write_http(client, hdrs));
  RCC(rc, finish, iwxstr_unshift(buf, iwxstr_ptr(hdrs), iwxstr_size(hdrs)));

  _client_response_setbuf(client, buf);
  _client_write(client);

finish:
  iwxstr_destroy(hdrs);
  return rc;
}

iwrc iwn_http_response_stream_start(
  struct iwn_http_req          *request,
  iwn_http_server_chunk_handler chunk_cb) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->response_stream_start(request, chunk_cb);
  }
  iwrc rc = 0;
  struct client *client = (void*) request;
  struct iwxstr *xstr = iwxstr_create_empty();
  if (!xstr) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  client->chunk_cb = chunk_cb;
  if (!(client->flags & HTTP_STREAM_RESPONSE)) {
    client->flags |= HTTP_STREAM_RESPONSE;
    RCC(rc, finish, _client_response_headers_write_http(client, xstr));
  }

  _client_response_setbuf(client, xstr);
  _client_write(client);

finish:
  if (rc) {
    iwxstr_destroy(xstr);
  }
  return rc;
}

void iwn_http_response_stream_write(
  struct iwn_http_req          *request,
  char                         *buf,
  ssize_t                       buf_len,
  void                        (*buf_free)(void*),
  iwn_http_server_chunk_handler chunk_cb,
  bool                         *again) {
  if (IW_UNLIKELY(request->impl)) {
    request->impl->response_stream_write(request, buf, buf_len, buf_free, chunk_cb, again);
    return;
  }
  if (!buf_free) {
    buf_free = _noop_free;
  }
  if (buf_len < 0) {
    buf_len = strlen(buf);
  }
  struct client *client = (void*) request;
  client->chunk_cb = chunk_cb;
  if (chunk_cb) {
    if (again) {
      *again = true;
    }
  } else {
    client->flags &= ~HTTP_STREAM_RESPONSE;
  }
  _client_response_setbuf2(client, buf, buf_len, buf_free);
  if (!again || *again != true) {
    _client_write(client);
  }
}

void iwn_http_response_stream_end(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    request->impl->response_stream_end(request);
    return;
  }
  iwn_http_response_stream_write(request, 0, 0, 0, 0, 0);
}

iwrc iwn_http_request_abort(struct iwn_http_req *request) {
  if (!request) {
    return IW_ERROR_INVALID_ARGS;
  }
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->request_abort(request);
  }
  // HTTP/1.1 has no stream reset: the connection is closed after the current
  // response.
  struct client *client = (void*) request;
  client->flags |= HTTP_END_SESSION;
  return 0;
}

size_t iwn_http_response_pending(struct iwn_http_req *request) {
  if (!request) {
    return 0;
  }
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->response_pending(request);
  }
  // HTTP/1.1 responses are written synchronously by the poller.
  return 0;
}

iwrc iwn_http_response_chunk_write(
  struct iwn_http_req          *request,
  char                         *body,
  ssize_t                       body_len,
  iwn_http_server_chunk_handler chunk_cb,
  bool                         *again) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->response_chunk_write(request, body, body_len, chunk_cb, again);
  }
  iwrc rc = 0;
  struct client *client = (void*) request;
  if (body_len < 0) {
    body_len = strlen(body);
  }
  struct iwxstr *xstr = iwxstr_create_empty();
  if (!xstr) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  client->chunk_cb = chunk_cb;
  if (chunk_cb && again) {
    *again = true;
  }

  if (!(client->flags & HTTP_CHUNKED_RESPONSE)) {
    client->flags |= HTTP_CHUNKED_RESPONSE;
    iwn_http_response_header_set(request, "transfer-encoding", "chunked", IW_LLEN("chunked"));
    RCC(rc, finish, _client_response_headers_write_http(client, xstr));
  }
  RCC(rc, finish, iwxstr_printf(xstr, "%X\r\n", (unsigned int) body_len));
  RCC(rc, finish, iwxstr_cat(xstr, body, body_len));
  RCC(rc, finish, iwxstr_cat(xstr, "\r\n", sizeof("\r\n") - 1));

  _client_response_setbuf(client, xstr);
  if (!again || *again != true) {
    _client_write(client);
  }

finish:
  if (rc) {
    iwxstr_destroy(xstr);
  }
  return rc;
}

iwrc iwn_http_response_chunk_end(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->response_chunk_end(request);
  }
  iwrc rc = 0;
  struct client *client = (void*) request;
  struct iwxstr *xstr = iwxstr_create_empty();
  if (!xstr) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  RCC(rc, finish, iwxstr_cat(xstr, "0\r\n", sizeof("0\r\n") - 1));
  RCC(rc, finish, _client_response_headers_write(client, xstr));
  RCC(rc, finish, iwxstr_cat(xstr, "\r\n", sizeof("\r\n") - 1));
  client->flags &= ~HTTP_CHUNKED_RESPONSE;

  _client_response_setbuf(client, xstr);
  _client_write(client);

finish:
  if (rc) {
    iwxstr_destroy(xstr);
  }
  return rc;
}

bool iwn_http_response_write(
  struct iwn_http_req *request,
  int                  status_code,
  const char          *content_type,
  const char          *body,
  ssize_t              body_len) {
  iwrc rc = 0;
  RCC(rc, finish, iwn_http_response_code_set(request, status_code));
  if (!content_type) {
    content_type = "text/plain";
  }
  if (*content_type != '\0') {
    // Content-type header disabled if empty
    RCC(rc, finish, iwn_http_response_header_set(request, "content-type", content_type, -1));
  }
  iwn_http_response_body_set(request, body, body_len, 0);
  rc = iwn_http_response_end(request);

finish:
  if (rc) {
    iwlog_ecode_error3(rc);
    return false;
  }
  return true;
}

iwrc iwn_http_response_write_transfer_buf(
  struct iwn_http_req *request,
  int                  status_code,
  const char          *content_type,
  struct iwxstr       *buf) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->response_transfer_buf(request, status_code, content_type, buf);
  }
  iwrc rc = 0;
  RCC(rc, finish, iwn_http_response_code_set(request, status_code));
  if (!content_type) {
    content_type = "text/plain";
  }
  if (*content_type != '\0') {
    // Content-type header disabled if empty
    RCC(rc, finish, iwn_http_response_header_set(request, "content-type", content_type, -1));
  }
  rc = iwn_http_response_end_transfer_buf(request, buf);
finish:
  if (rc) {
    iwxstr_destroy(buf);
  }
  return rc;
}

bool iwn_http_response_write_jbl(
  struct iwn_http_req *request,
  int                  status_code,
  struct jbl          *jbl) {
  iwrc rc = 0;
  struct iwxstr *xstr;
  RCB(finish, xstr = iwxstr_create_empty());
  RCC(rc, finish, jbl_as_json(jbl, jbl_xstr_json_printer, xstr, 0));
  rc = iwn_http_response_write_transfer_buf(request, status_code, "application/json", xstr);
  xstr = 0;

finish:
  if (rc) {
    iwxstr_destroy(xstr);
    iwlog_ecode_error3(rc);
    return false;
  }
  return true;
}

bool iwn_http_response_write_jbn(
  struct iwn_http_req *request,
  int                  status_code,
  struct jbl_node     *n) {
  iwrc rc = 0;
  struct iwxstr *xstr;
  RCB(finish, xstr = iwxstr_create_empty());
  RCC(rc, finish, jbn_as_json(n, jbl_xstr_json_printer, xstr, 0));
  rc = iwn_http_response_write_transfer_buf(request, status_code, "application/json", xstr);
  xstr = 0;

finish:
  if (rc) {
    iwxstr_destroy(xstr);
    iwlog_ecode_error3(rc);
    return false;
  }
  return true;
}

bool iwn_http_response_by_code(struct iwn_http_req *request, int code) {
  const char *text = _status_text[code];
  return iwn_http_response_write(request, code, "text/plain", text, -1);
}

bool iwn_http_response_printf_va(
  struct iwn_http_req *req,
  int status_code, const char *content_type,
  const char *fmt, va_list va) {
  iwrc rc = 0;
  bool ret = false;
  char buf[1024];
  char *wp = buf;

  va_list cva;
  va_copy(cva, va);

  int size = vsnprintf(wp, sizeof(buf), fmt, va);
  if (size < 0) {
    rc = IW_ERROR_FAIL;
    goto finish;
  }
  if (size >= sizeof(buf)) {
    RCA(wp = malloc(size + 1), finish);
    size = vsnprintf(wp, size + 1, fmt, cva);
    if (size < 0) {
      rc = IW_ERROR_FAIL;
      goto finish;
    }
  }

  ret = iwn_http_response_write(req, status_code, content_type, wp, size);

finish:
  va_end(cva);
  if (wp != buf) {
    free(wp);
  }
  return ret && rc == 0;
}

bool iwn_http_response_printf(
  struct iwn_http_req *req,
  int status_code, const char *content_type,
  const char *fmt, ...) {
  va_list va;
  va_start(va, fmt);
  bool res = iwn_http_response_printf_va(req, status_code, content_type, fmt, va);
  va_end(va);
  return res;
}

///////////////////////////////////////////////////////////////////////////
//								             Server                                    //
///////////////////////////////////////////////////////////////////////////

static void _server_destroy(struct server *server) {
  if (!server) {
    return;
  }
  if (server->spec.on_server_dispose) {
    server->spec.on_server_dispose((void*) server);
  }
  free((void*) server->spec.ssl.certs);
  free((void*) server->spec.ssl.private_key);
  iwn_tls_server_config_free(server->tls_config);
  for (size_t i = 0, len = iwulist_length(&server->tls_configs_retired); i < len; ++i) {
    iwn_tls_server_config_free(*(struct iwn_tls_server_config**) iwulist_at2(&server->tls_configs_retired, i));
  }
  iwulist_destroy_keep(&server->tls_configs_retired);
  pthread_mutex_destroy(&server->mtx);
  pthread_mutex_destroy(&server->mtx_ssl);
  iwpool_destroy(server->pool);
}

static int64_t _server_on_ready(const struct iwn_poller_task *t, uint32_t events) {
  struct server *server = t->user_data;
  iwn_fd_t client_fd = 0;
  struct sockaddr_storage sockaddr = { 0 };
  iwn_socklen_t sockaddr_len = sizeof(sockaddr);

  do {
    client_fd = iwn_socket_accept(t->fd, (struct sockaddr*) &sockaddr, &sockaddr_len);
    if (client_fd == -1) {
      break;
    }
    iwrc rc = _client_accept(server, client_fd, &sockaddr);
    if (rc) {
      iwlog_ecode_error(rc, "Failed to initiate client connection fd: %lld", (long long) client_fd);
    }
  } while (1);

  return 0;
}

static iwrc _server_ref(struct server *server, struct server **out) {
  iwrc rc = 0;
  pthread_mutex_lock(&server->mtx);
  if (server->refs == 0) {
    *out = 0;
    rc = IW_ERROR_ASSERTION;
    iwlog_ecode_error(rc, "Server instance fd: %lld is already disposed", (long long) server->fd);
    assert(server->refs);
  } else {
    *out = server;
    ++server->refs;
  }
  pthread_mutex_unlock(&server->mtx);
  return rc;
}

static void _server_unref(struct server *server) {
  int refs;
  pthread_mutex_lock(&server->mtx);
  refs = --server->refs;
  pthread_mutex_unlock(&server->mtx);
  if (refs < 1) {
    _server_destroy(server);
  }
}

static void _server_on_dispose(const struct iwn_poller_task *t) {
  struct server *server = t->user_data;
  _server_unref(server);
}

void iwn_http_request_wf_set(
  struct iwn_http_req *request, void *user_data,
  void (*wf_on_request_dispose)(struct iwn_http_req*),
  void (*wf_on_response_headers_write)(struct iwn_http_req*)) {
  if (IW_UNLIKELY(request->impl)) {
    request->impl->wf_set(request, user_data, wf_on_request_dispose, wf_on_response_headers_write);
    return;
  }
  struct client *client = (void*) request;
  client->_wf_data = user_data;
  client->_wf_on_request_dispose = wf_on_request_dispose;
  client->_wf_on_response_headers_write = wf_on_response_headers_write;
}

void* iwn_http_request_wf_data(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->wf_data(request);
  }
  struct client *client = (void*) request;
  return client->_wf_data;
}

void iwn_http_request_ws_set(struct iwn_http_req *request, void *user_data) {
  if (IW_UNLIKELY(request->impl)) {
    request->impl->ws_set(request, user_data);
    return;
  }
  struct client *client = (void*) request;
  client->_ws_data = user_data;
}

void* iwn_http_request_ws_data(struct iwn_http_req *request) {
  if (IW_UNLIKELY(request->impl)) {
    return request->impl->ws_data(request);
  }
  struct client *client = (void*) request;
  return client->_ws_data;
}

iwrc iwn_http_request_parse_buf(const char *buf, size_t len, struct iwn_http_parse_result *out) {
  iwrc rc = 0;
  int status = 0;
  struct token token;
  struct server *server = 0;
  struct client *client = 0;
  ssize_t iterations;

  if (!out || (!buf && len)) {
    return IW_ERROR_INVALID_ARGS;
  }
  memset(out, 0, sizeof(*out));
  out->body_len = -1;
  if (len == 0) {
    out->status = 400;
    return 0;
  }
  server = calloc(1, sizeof(*server));
  client = calloc(1, sizeof(*client));
  if (!server || !client) {
    rc = iwrc_set_errno(IW_ERROR_ALLOC, errno);
    goto finish;
  }
  // Defaults applied by iwn_http_server_create()
  server->spec.request_buf_max_size = 8 * 1024 * 1024;
  server->spec.request_max_headers_count = 127;
  server->spec.request_token_max_len = 8191;
  server->spec.request_timeout_sec = -1;
  client->server = server;
  client->fd = -1;
  RCC(rc, finish, _client_init(client));
  client->stream.buf = malloc(len + 1 /* \0 */);
  if (!client->stream.buf) {
    rc = iwrc_set_errno(IW_ERROR_ALLOC, errno);
    goto finish;
  }
  memcpy(client->stream.buf, buf, len);
  client->stream.buf[len] = '\0';
  client->stream.length = (ssize_t) len;
  client->stream.capacity = (ssize_t) len;

  iterations = (ssize_t) len * 2 + 64;
  for ( ; ; ) {
    if (--iterations < 0) {
      // The parser must consume at least one byte of the buffer per `_token_parse()` call
      out->violation = "the parser does not make progress";
      rc = IW_ERROR_ASSERTION;
      goto finish;
    }
    token = _token_parse(client);
    if (token.type == HS_TOK_REQ_END || client->parser.meta == M_END) {
      client->flags |= HTTP_REQ_COMPLETE;
    }
    if (  client->parser.content_length < 0
       || client->parser.body_consumed > client->parser.content_length) {
      out->violation = "invalid request body length bookkeeping";
      rc = IW_ERROR_ASSERTION;
      goto finish;
    }
    if (token.type != HS_TOK_NONE) {
      // The stream buffer is rewound to the stream anchor for a streamed body, so the token bounds
      // are checked against the whole parse buffer
      if (  token.index < 0 || token.len < 0 || token.len > (ssize_t) len
         || token.index > (ssize_t) len - token.len) {
        out->violation = "a token points outside of the parse buffer";
        rc = IW_ERROR_ASSERTION;
        goto finish;
      }
    }
    if (client->parser.header_count > out->headers) {
      out->headers = client->parser.header_count;
    }
    switch (token.type) {
      case HS_TOK_ERROR:
        status = client->parser.error_status ? client->parser.error_status : 400;
        goto done;
      case HS_TOK_BODY:
        out->body_len = token.len;
        out->complete = (client->flags & HTTP_REQ_COMPLETE) != 0;
        goto done;
      case HS_TOK_BODY_STREAM:
        out->streamed = true;
        out->body_len = 0;
        continue;
      case HS_TOK_CHUNK_BODY:
        out->body_len = out->body_len < 0 ? token.len : out->body_len + token.len;
        continue;
      case HS_TOK_REQ_END:
        out->complete = true;
        goto done;
      case HS_TOK_NONE:
        goto done;
      default:
        continue;
    }
  }
done:
  if (client->flags & HTTP_REQ_COMPLETE) {
    out->complete = true;
  }
  out->status = status;

finish:
  if (client) {
    _client_reset(client);
    free(client);
  }
  free(server);
  return rc;
}

struct iwn_http_server_spec* iwn_http_request_server_spec(struct iwn_http_req *request) {
  struct client *client = (void*) request;
  return &client->server->spec;
}

bool iwn_http_request_conn_is_secure(struct iwn_http_req *request) {
  struct client *client = (void*) request;
  return client->server->https;
}

void iwn_http_request_server_date(struct iwn_http_req *request, char out_buf[32]) {
  struct client *client = (void*) request;
  _server_time(client->server, out_buf);
}

void iwn_http_request_transport_set(
  struct iwn_http_req *request,
  void                *data,
  void               (*dispose)(struct iwn_http_req*)) {
  struct client *client = (void*) request;
  client->_transport_data = data;
  client->_transport_dispose = dispose;
}

void* iwn_http_request_transport_data(struct iwn_http_req *request) {
  struct client *client = (void*) request;
  return client->_transport_data;
}

static const char* _server_alpn(const struct server *server) {
  return server->spec.http2 ? "h2,http/1.1" : 0;
}

/// Creates shared TLS settings from the given server TLS spec.
///
/// Returns 0 with `*out_config == 0` if the spec does not configure TLS.
static iwrc _server_tls_config_create(
  const struct server                   *server,
  const struct iwn_http_server_ssl_spec *ssl,
  struct iwn_tls_server_config         **out_config) {
  if (!ssl->certs || !ssl->private_key) {
    return 0;
  }
  if (!iwn_tls_impl_available(ssl->tls_impl)) {
    iwlog_ecode_error(IWN_TLS_ERROR_NOT_AVAILABLE, "TLS implementation '%s' is not available",
                      iwn_tls_impl_name(ssl->tls_impl));
    return IWN_TLS_ERROR_NOT_AVAILABLE;
  }
  return iwn_tls_server_config_new(&(struct iwn_tls_server_config_spec) {
    .tls_impl = ssl->tls_impl,
    .alpn_protocol_names = _server_alpn(server),
    .certs = ssl->certs,
    .certs_in_buffer = ssl->certs_in_buffer,
    .certs_len = ssl->certs_len,
    .private_key = ssl->private_key,
    .private_key_in_buffer = ssl->private_key_in_buffer,
    .private_key_len = ssl->private_key_len,
  }, out_config);
}

static void _probe_ssl_set(struct iwn_poller *p, void *slot_data, void *fn_data) {
  struct server *server = slot_data;
  const struct iwn_http_server_ssl_spec *ssl = fn_data;

  // Parse the new certificates before taking the lock and keep the TLS settings
  // currently served on any failure.
  struct iwn_tls_server_config *config = 0;
  iwrc rc = _server_tls_config_create(server, ssl, &config);
  if (rc) {
    iwlog_ecode_error3(rc);
    return;
  }

  pthread_mutex_lock(&server->mtx_ssl);

  free((void*) server->spec.ssl.certs);
  free((void*) server->spec.ssl.private_key);
  server->spec.ssl.certs_len = ssl->certs_len;
  server->spec.ssl.private_key_len = ssl->private_key_len;
  if (ssl->certs) {
    if (ssl->certs_len < 0) {
      server->spec.ssl.certs_len = strlen(ssl->certs);
    }
    server->spec.ssl.certs = iwu_strndup(ssl->certs, server->spec.ssl.certs_len);
  } else {
    server->spec.ssl.certs = 0;
  }
  if (ssl->private_key) {
    if (ssl->private_key_len < 0) {
      server->spec.ssl.private_key_len = strlen(ssl->private_key);
    }
    server->spec.ssl.private_key = iwu_strndup(ssl->private_key, server->spec.ssl.private_key_len);
  } else {
    server->spec.ssl.private_key = 0;
  }
  server->spec.ssl.certs_in_buffer = ssl->certs_in_buffer;
  server->spec.ssl.private_key_in_buffer = ssl->private_key_in_buffer;
  server->spec.ssl.tls_impl = ssl->tls_impl;
  server->https = config != 0;

  if (server->tls_config) {
    // Connections in flight may still borrow the replaced settings, release them
    // with the server.
    iwrc lrc = iwulist_push(&server->tls_configs_retired, &server->tls_config);
    if (lrc) {
      // The retired settings cannot be safely freed here, they are intentionally leaked.
      iwlog_ecode_error(lrc, "Failed to record retired TLS settings");
    }
  }
  server->tls_config = config;

  pthread_mutex_unlock(&server->mtx_ssl);
}

bool iwn_http_server_ssl_set(
  struct iwn_poller                     *poller,
  iwn_fd_t                               server_fd,
  const struct iwn_http_server_ssl_spec *ssl) {
  if (!poller || !ssl) {
    return false;
  }
  return iwn_poller_probe(poller, server_fd, _probe_ssl_set, (void*) ssl);
}

iwrc iwn_http_server_create(const struct iwn_http_server_spec *spec_, iwn_fd_t *out_fd) {
  iwrc rc = 0;
  if (out_fd) {
    *out_fd = -1;
  }
  int optval;
  struct server *server;
  struct iwn_http_server_spec *spec;
  struct iwpool *pool = iwpool_create_empty();
  if (!pool) {
    return iwrc_set_errno(IW_ERROR_ALLOC, errno);
  }
  RCA(server = iwpool_calloc(sizeof(*server), pool), finish);
  pthread_mutex_init(&server->mtx, 0);
  pthread_mutex_init(&server->mtx_ssl, 0);

  server->pool = pool;
  server->refs = 1;
  RCC(rc, finish, iwulist_init(&server->tls_configs_retired, 4, sizeof(struct iwn_tls_server_config*)));
  spec = &server->spec;
  memcpy(spec, spec_, sizeof(*spec));

#ifndef IWN_HTTP2
  if (spec->http2) {
    iwlog_warn("HTTP/2 support is not compiled in (IWN_ENABLE_HTTP2), ignoring (struct iwn_http_server_spec)::http2");
    spec->http2 = false;
  }
#endif

  if (!spec->request_handler) {
    rc = IW_ERROR_INVALID_ARGS;
    iwlog_ecode_error2(rc, "No request_handler specified");
    goto finish;
  }
  if (!spec->poller) {
    rc = IW_ERROR_INVALID_ARGS;
    iwlog_ecode_error2(rc, "No poller specified");
    goto finish;
  }
  if (spec->socket_queue_size < 1) {
    spec->socket_queue_size = 64;
  }
  if (spec->request_buf_size < 1023) {
    spec->request_buf_size = 1023;
  }
  if (spec->request_timeout_sec == 0) {
    spec->request_timeout_sec = 20;
  }
  if (spec->request_timeout_keepalive_sec == 0) {
    spec->request_timeout_keepalive_sec = 120;
  }
  if (spec->request_token_max_len < 8191) {
    spec->request_token_max_len = 8191;
  }
  if (spec->request_max_headers_count < 1) {
    spec->request_max_headers_count = 127;
  }
  if (spec->request_buf_max_size < 1024 * 1024) {
    spec->request_buf_max_size = 8 * 1024 * 1024;
  }

  server->https = spec->ssl.certs && spec->ssl.certs_len && spec->ssl.private_key && spec->ssl.private_key_len;
  if (server->https && !iwn_tls_impl_available(spec->ssl.tls_impl)) {
    rc = IWN_TLS_ERROR_NOT_AVAILABLE;
    iwlog_ecode_error(rc, "TLS implementation '%s' is not available", iwn_tls_impl_name(spec->ssl.tls_impl));
    goto finish;
  }
  // The server owns its copies of the TLS spec data, so that it can be replaced
  // later by iwn_http_server_ssl_set().
  if (spec->ssl.certs) {
    if (spec->ssl.certs_len < 0) {
      spec->ssl.certs_len = strlen(spec->ssl.certs);
    }
    RCA(spec->ssl.certs = iwu_strndup(spec->ssl.certs, spec->ssl.certs_len), finish);
  }
  if (spec->ssl.private_key) {
    if (spec->ssl.private_key_len < 0) {
      spec->ssl.private_key_len = strlen(spec->ssl.private_key);
    }
    RCA(spec->ssl.private_key = iwu_strndup(spec->ssl.private_key, spec->ssl.private_key_len), finish);
  }
  if (server->https) {
    // Parse certificates and the private key once for all accepted connections.
    RCC(rc, finish, _server_tls_config_create(server, &spec->ssl, &server->tls_config));
  }

  if (!spec->port) {
    spec->port = server->https ? 8443 : 8080;
  }
  if (!spec->listen) {
    spec->listen = "localhost";
  } else if (strstr(spec->listen, "socket://") == spec->listen) {
    spec->listen = spec->listen + IW_LLEN("socket://");
    spec->port = -1;
  }

  RCB(finish, spec->listen = iwpool_strdup2(pool, spec->listen));

  struct iwn_poller_task task = {
    .user_data = server,
    .on_ready = _server_on_ready,
    .on_dispose = _server_on_dispose,
    .events = IWN_POLLIN,
    .events_mod = IWN_POLLET,
    .poller = spec->poller
  };

  if (spec->port > 0) { // Network socket
    struct addrinfo hints = {
      .ai_socktype = SOCK_STREAM,
      .ai_family = AF_UNSPEC,
      .ai_flags = AI_PASSIVE
    };

    struct addrinfo *result, *rp;
    char port[32];
    snprintf(port, sizeof(port), "%d", spec->port);

    int rci = getaddrinfo(spec->listen, port, &hints, &result);
    if (rci) {
      rc = IW_ERROR_FAIL;
      iwlog_error("Error getting local address and port: %s", gai_strerror(rci));
      goto finish;
    }

    optval = 1;
    rp = 0;
    while ((rp = iwn_socket_addr_next(result, rp))) {
      task.fd = iwn_socket_new(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
      server->fd = task.fd;
      if (task.fd < 0) {
        continue;
      }
      iwn_socket_set_cloexec(task.fd);
      iwn_socket_setsockopt(task.fd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));
      if (iwn_socket_bind(task.fd, rp->ai_addr, rp->ai_addrlen) == 0) {
        break;
      }
      iwn_socket_close(task.fd);
    }

    freeaddrinfo(result);
    if (!rp) {
      rc = iwrc_set_errno(IW_ERROR_ERRNO, errno);
      iwlog_ecode_error2(rc, "Could not find any suitable address to bind");
      goto finish;
    }
  } else { // Unix socket file
#ifndef _WIN32
    struct sockaddr_un saddr = {
      .sun_family = AF_UNIX,
    };

    int lock_fd;
    char lock_path[sizeof(saddr.sun_path) + IW_LLEN(".lock")];
    size_t listensz = strlen(spec->listen);

    if (listensz >= sizeof(saddr.sun_path)) {
      rc = IW_ERROR_INVALID_ARGS;
      iwlog_ecode_error(rc, "Unix socket path exceeds its maximum length: %zd", sizeof(saddr.sun_path) - 1);
      goto finish;
    }
    memcpy(saddr.sun_path, spec->listen, listensz + 1);
    memcpy(lock_path, spec->listen, listensz);
    memcpy(lock_path + listensz, ".lock", IW_LLEN(".lock") + 1);

    RCN(finish, lock_fd = open(lock_path, O_RDONLY | O_CREAT | O_CLOEXEC, 0600));
    int rci = flock(lock_fd, LOCK_EX | LOCK_NB);
    if (rci == -1) {
      rc = iwrc_set_errno(IW_ERROR_IO_ERRNO, errno);
      iwlog_ecode_error(rc, "Unix socket path: %s is held by another process", lock_path);
      goto finish;
    }
    unlink(spec->listen);

    RCN(finish, task.fd = socket(AF_UNIX, SOCK_STREAM, 0));
    server->fd = task.fd;
    RCN(finish, bind(task.fd, (void*) &saddr, sizeof(saddr)));
#else
    rc = IW_ERROR_NOT_IMPLEMENTED;
    iwlog_ecode_error2(rc, "Unix domain sockets are not supported on Windows");
    goto finish;
#endif
  }

  rc = _fd_make_non_blocking(task.fd);
  if (!rc && iwn_socket_listen(task.fd, spec->socket_queue_size) == -1) {
    rc = iwrc_set_errno(IW_ERROR_ERRNO, errno);
  }
  if (rc) {
    iwn_socket_close(task.fd);
    goto finish;
  }

  server->server.listen = spec->listen;
  server->server.fd = task.fd;
  server->server.port = spec->port;
  server->server.user_data = spec->user_data;

  rc = iwn_poller_add(&task);
  if (rc) {
    iwn_socket_close(task.fd);
    goto finish;
  }

finish:
  if (rc) {
    iwlog_ecode_error3(rc);
    if (server) {
      _server_destroy(server);
    } else {
      iwpool_destroy(pool);
    }
  } else if (out_fd) {
    *out_fd = server->fd;
  }
  return rc;
};
