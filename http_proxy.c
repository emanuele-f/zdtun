/* ----------------------------------------------------------------------------
 * Zero Dep Tunnel: VPN library without dependencies
 * ----------------------------------------------------------------------------
 *
 * Copyright (C) 2026 - Emanuele Faranda
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 * MA 02110-1301, USA.
 *
 */

#include "zdtun.h"

// HTTP CONNECT method, see RFC 9110 9.3.6

#define HTTP_PROXY_MAX_REPLY_LEN 16384
#define HTTP_PROXY_VERSION "HTTP/1."

/* ******************************************************* */

static char* base64_encode(const char *data, size_t len) {
  static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const uint8_t *in = (const uint8_t*) data;
  char *rv, *p;

  rv = p = malloc(((len + 2) / 3) * 4 + 1);
  if(!rv)
    return NULL;

  for(size_t i = 0; i < len; i += 3) {
    size_t left = len - i;
    uint32_t v = in[i] << 16;

    if(left > 1)
      v |= in[i + 1] << 8;
    if(left > 2)
      v |= in[i + 2];

    (*p++) = table[(v >> 18) & 0x3F];
    (*p++) = table[(v >> 12) & 0x3F];
    (*p++) = (left > 1) ? table[(v >> 6) & 0x3F] : '=';
    (*p++) = (left > 2) ? table[v & 0x3F] : '=';
  }

  *p = '\0';
  return rv;
}

/* ******************************************************* */

zdtun_proxy_t* zdtun_add_http_proxy(zdtun_t *tun, const zdtun_ip_t *proxy_ip,
        uint16_t proxy_port, uint8_t ipver) {
  return add_proxy(tun, PROXY_HTTP, proxy_ip, proxy_port, ipver);
}

/* ******************************************************* */

// Returns the Basic authentication credentials, to be freed by the caller
static char* http_proxy_basic_auth(const zdtun_proxy_t *proxy) {
  size_t len = strlen(proxy->user) + 1 + strlen(proxy->pass);
  char *userpass = malloc(len + 1);

  if(!userpass)
    return NULL;

  snprintf(userpass, len + 1, "%s:%s", proxy->user, proxy->pass);

  char *rv = base64_encode(userpass, len);
  free(userpass);

  return rv;
}

/* ******************************************************* */

int http_proxy_connect(zdtun_conn_t *conn) {
  const proxy_t *dnat = conn->dnat;
  uint8_t ipver = dnat ? dnat->ipver : conn->tuple.ipver;
  const zdtun_ip_t *ip = dnat ? &dnat->ip : &conn->tuple.dst_ip;
  uint16_t port = ntohs(dnat ? dnat->port : conn->tuple.dst_port);
  char *auth = NULL;
  char ip_str[INET6_ADDRSTRLEN];
  char dst[INET6_ADDRSTRLEN + 8]; // "[ip]:port"

  inet_ntop((ipver == 4) ? AF_INET : AF_INET6, ip, ip_str, sizeof(ip_str));
  snprintf(dst, sizeof(dst), (ipver == 4) ? "%s:%u" : "[%s]:%u", ip_str, port);

  if(conn->proxy->user) {
    auth = http_proxy_basic_auth(conn->proxy);

    if(!auth) {
      error("malloc(HTTP auth) failed");
      zdtun_conn_close(conn, CONN_STATUS_ERROR);
      return -1;
    }
  }

  size_t bufsize = 128 + 2 * sizeof(dst) + (auth ? strlen(auth) : 0);
  char *req = malloc(bufsize);

  if(!req) {
    error("malloc(HTTP CONNECT) failed");
    free(auth);
    zdtun_conn_close(conn, CONN_STATUS_ERROR);
    return -1;
  }

  int len = snprintf(req, bufsize, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s%s%s\r\n", dst, dst,
    auth ? "Proxy-Authorization: Basic " : "", auth ? auth : "", auth ? "\r\n" : "");
  int rv = send(conn->sock, req, len, 0);

  free(req);
  free(auth);

  if(rv < 0)
    return close_with_socket_error(conn, "HTTP CONNECT send");

  return 0;
}

/* ******************************************************* */

static int http_proxy_connect_failed(zdtun_conn_t *conn, int code) {
  debug("HTTP CONNECT failed with code %d", code);

  switch(code) {
    case 403: // Forbidden
    case 405: // Method Not Allowed
      return close_with_proxy_error(conn, PROXY_ERR_NOT_ALLOWED_BY_RULESET);
    case 407: // Proxy Authentication Required
      return close_with_proxy_error(conn, conn->proxy->user ?
        PROXY_ERR_AUTH_FAILED : PROXY_ERR_AUTH_METHOD_REJECTED);
    case 502: // Bad Gateway
    case 503: // Service Unavailable
    case 504: // Gateway Timeout
      conn->proxy_error = PROXY_ERR_HOST_UNREACHABLE;
      zdtun_conn_close(conn, CONN_STATUS_UNREACHABLE);
      return 0;
    default:
      return close_with_proxy_error(conn, PROXY_ERR_GENERAL_FAILURE);
  }
}

/* ******************************************************* */

// Returns -1 if invalid
static int http_proxy_status_code(const http_proxy_state_t *state) {
  const char *line = state->status_line;
  int code = 0;

  if((state->status_len < HTTP_PROXY_STATUS_LEN) || (line[8] != ' '))
    return -1;

  // Some proxies omit the space after the code when there is no reason phrase
  if((line[12] != ' ') && (line[12] != '\r') && (line[12] != '\n'))
    return -1;

  for(int i = 9; i < 12; i++) {
    char c = line[i];

    if((c < '0') || (c > '9'))
      return -1;

    code = code * 10 + (c - '0');
  }

  return code;
}

/* ******************************************************* */

int handle_http_proxy_reply(zdtun_conn_t *conn) {
  http_proxy_state_t *state = &conn->http_proxy;
  uint8_t completed = 0;
  char buf[1024];
  int hdr_len = 0;

  // The reply can be followed by the server data, which must be left in the socket
  int len = recv(conn->sock, buf, sizeof(buf), MSG_PEEK);

  if(len == SOCKET_ERROR)
    return close_with_socket_error(conn, "HTTP proxy recv");

  if(len == 0) {
    error("HTTP proxy closed the connection during the handshake");
    return close_with_proxy_error(conn, PROXY_ERR_CONNECTION_CLOSED);
  }

  while((hdr_len < len) && !completed) {
    char c = buf[hdr_len++];

    if(state->status_len < HTTP_PROXY_STATUS_LEN)
      state->status_line[state->status_len++] = c;

    if(c == '\n') {
      completed = state->empty_line;
      state->empty_line = 1;
    } else if(c != '\r')
      state->empty_line = 0;
  }

  if(recv(conn->sock, buf, hdr_len, 0) != hdr_len)
    return close_with_socket_error(conn, "HTTP proxy recv");

  conn->tstamp = zdtun_now(conn->tun);
  state->reply_len += hdr_len;

  if(memcmp(state->status_line, HTTP_PROXY_VERSION,
        min(state->status_len, sizeof(HTTP_PROXY_VERSION) - 1)) ||
      (state->reply_len > HTTP_PROXY_MAX_REPLY_LEN)) {
    error("Invalid HTTP proxy reply");
    return close_with_proxy_error(conn, PROXY_ERR_INVALID_REPLY);
  }

  if(!completed)
    return 0;

  int code = http_proxy_status_code(state);
  if(code < 0) {
    error("Invalid HTTP proxy status code");
    return close_with_proxy_error(conn, PROXY_ERR_INVALID_REPLY);
  }

  // Interim responses can precede the final one, see RFC 9110 15.2
  if((code >= 100) && (code < 200) && (code != 101)) {
    state->status_len = 0;
    state->empty_line = 0;
    return 0;
  }

  if((code < 200) || (code > 299))
    return http_proxy_connect_failed(conn, code);

  state->established = 1;

  return (conn->tuple.ipproto == IPPROTO_TCP) ? send_syn_ack(conn) : flush_proxied_udp(conn);
}
