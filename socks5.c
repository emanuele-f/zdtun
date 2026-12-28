/* ----------------------------------------------------------------------------
 * Zero Dep Tunnel: VPN library without dependencies
 * ----------------------------------------------------------------------------
 *
 * Copyright (C) 2021-26 - Emanuele Faranda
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

// See https://en.wikipedia.org/wiki/SOCKS#SOCKS5

#define SOCKS5_AUTH_USERNAME_PASSWORD 0x02
#define SOCKS5_UDP_MAX_HEADER_LEN 22

PACK_ON
struct socks5_srv_choice {
  uint8_t ver;
  uint8_t cauth;
} PACK_OFF;

PACK_ON
struct socks5_auth_response {
  uint8_t ver;
  uint8_t status;
} PACK_OFF;

PACK_ON
struct socks5_connect_reply {
  uint8_t ver;
  uint8_t status;
  uint8_t rsv;
  uint8_t bndaddr[];
  //uint16_t bndport;
} PACK_OFF;

/* ******************************************************* */

void zdtun_set_socks5_proxy(zdtun_t *tun, const zdtun_ip_t *proxy_ip,
        uint16_t proxy_port, uint8_t ipver) {
  set_proxy(tun, PROXY_SOCKS5, proxy_ip, proxy_port, ipver);
}

/* ******************************************************* */

void zdtun_set_socks5_proxy_userpass(zdtun_t *tun, const char *username, const char *password) {
  free(tun->socks5_user);
  free(tun->socks5_pass);

  tun->socks5_user = strdup(username);
  tun->socks5_pass = strdup(password);
}

/* ******************************************************* */

int socks5_connect(zdtun_conn_t *conn) {
  // ver, nauth, no_auth|username_password
  uint8_t hello[] = {5, 1, conn->tun->socks5_user ? SOCKS5_AUTH_USERNAME_PASSWORD : 0};

  if(send(conn->sock, hello, 3, 0) < 0)
    return close_with_socket_error(conn, "SOCKS5_HELLO send");

  //debug("SOCKS5_HELLO sent");

  conn->socks5.status = SOCKS5_HELLO;

  return 0;
}

/* ******************************************************* */

// Client auth request - https://datatracker.ietf.org/doc/html/rfc1929
static int socks5_auth(zdtun_conn_t *conn) {
  zdtun_t *tun = conn->tun;
  int user_len = strlen(tun->socks5_user);
  int pass_len = strlen(tun->socks5_pass);
  int i = 0;

  uint8_t auth_req[3 + user_len + pass_len];

  auth_req[i++] = 1;

  auth_req[i++] = user_len;
  memcpy(auth_req + i, tun->socks5_user, user_len);
  i += user_len;

  auth_req[i++] = pass_len;
  memcpy(auth_req + i, tun->socks5_pass, pass_len);
  i += pass_len;

  if(send(conn->sock, auth_req, i, 0) < 0)
    return close_with_socket_error(conn, "SOCKS5_AUTH send");

  //debug("SOCKS5_AUTH sent");

  conn->socks5.status = SOCKS5_AUTH;

  return 0;
}

/* ******************************************************* */

// Writes the address type, the destination address and port, returning their size
static int socks5_put_dst(const zdtun_conn_t *conn, uint8_t *p) {
  const proxy_t *dnat = conn->dnat;
  uint8_t ipver = dnat ? dnat->ipver : conn->tuple.ipver;
  const zdtun_ip_t *ip = dnat ? &dnat->ip : &conn->tuple.dst_ip;
  const uint16_t *port = dnat ? &dnat->port : &conn->tuple.dst_port;
  int addrsize;

  if(ipver == 4) {
    (*p++) = 1; // IPv4 address
    memcpy(p, &ip->ip4, 4);
    addrsize = 4;
  } else {
    (*p++) = 4; // IPv6 address
    memcpy(p, &ip->ip6, 16);
    addrsize = 16;
  }

  memcpy(p+addrsize, port, 2);

  return 1+addrsize+2;
}

/* ******************************************************* */

static int socks5_req(zdtun_conn_t *conn) {
  uint8_t req[32], *p;

  p = req;
  (*p++) = 5; // ver

  if((conn->tuple.ipproto == IPPROTO_UDP) && !conn->udp.dns_over_tcp) {
    (*p++) = 3; // cmd: UDP port association
    (*p++) = 0; // reserved

    // The relay socket is only opened after the reply, so its address is
    // not known yet. All zeros, as specified in RFC 1928 7
    (*p++) = 1; // IPv4 address
    memset(p, 0, 6);
    p += 6;
  } else {
    (*p++) = 1; // cmd: TCP/IP connection
    (*p++) = 0; // reserved
    p += socks5_put_dst(conn, p);
  }

  if(send(conn->sock, req, p - req, 0) < 0)
    return close_with_socket_error(conn, "SOCKS5_CONNECTING send");

  //debug("SOCKS5_CONNECTING sent");

  conn->socks5.status = SOCKS5_CONNECTING;
  return 0;
}

/* ******************************************************* */

static int handle_socks5_reply(zdtun_conn_t *conn, char *data, int len) {
  if(conn->socks5.status == SOCKS5_HELLO) {
    struct socks5_srv_choice *reply = (struct socks5_srv_choice*) data;

    if((len != 2) || (reply->ver != 5))
      return close_with_proxy_error(conn, PROXY_ERR_INVALID_REPLY);

    if(reply->cauth != 0) {
      if((reply->cauth == SOCKS5_AUTH_USERNAME_PASSWORD) && conn->tun->socks5_user)
        return socks5_auth(conn);

      error("SOCKS5 bad auth: %d", reply->cauth);
      return close_with_proxy_error(conn, PROXY_ERR_AUTH_METHOD_REJECTED);
    }

    return socks5_req(conn);
  } else if(conn->socks5.status == SOCKS5_AUTH) {
    struct socks5_auth_response *reply = (struct socks5_auth_response*) data;

    if(len < sizeof(*reply))
      return close_with_proxy_error(conn, PROXY_ERR_INVALID_REPLY);

    if((reply->ver != 1) || (reply->status != 0)) {
      error("SOCKS5 bad auth reply[v%d]: %d", reply->ver, reply->status);
      return close_with_proxy_error(conn, PROXY_ERR_AUTH_FAILED);
    }

    return socks5_req(conn);
  } else if(conn->socks5.status == SOCKS5_CONNECTING) {
    struct socks5_connect_reply *reply = (struct socks5_connect_reply*) data;

    if((len < 4) || (reply->ver != 5))
      return close_with_proxy_error(conn, PROXY_ERR_INVALID_REPLY);

    if(reply->status != 0) {
      zdtun_conn_status_t status;
      int rv;

      debug("SOCKS5 connect failed with code %d", reply->status);

      conn->proxy_error = (reply->status <= PROXY_ERR_ADDRTYPE_UNSUPPORTED) ?
        reply->status : PROXY_ERR_INVALID_REPLY;

      switch(reply->status) {
        case PROXY_ERR_HOST_UNREACHABLE:
        case PROXY_ERR_NETWORK_UNREACHABLE:
          status = CONN_STATUS_UNREACHABLE;
          rv = 0;
          break;
        case PROXY_ERR_CONNECTION_REFUSED:
          status = CONN_STATUS_SOCKET_ERROR;
          rv = 0;
          break;
        default:
          status = CONN_STATUS_PROXY_ERROR;
          rv = -1;
      }

      zdtun_conn_close(conn, status);
      return rv;
    } else {
      uint8_t addrtype = reply->bndaddr[0];
      uint8_t to_skip = 0;

      // DSTADDR
      if(addrtype == 1) // IPv4
        to_skip = 4;
      else if(addrtype == 4) // IPv6
        to_skip = 16;
      else {
        error("invalid SOCKS5 addr type: %d", addrtype);

        return close_with_proxy_error(conn, PROXY_ERR_INVALID_REPLY);
      }

      // DSTPORT
      to_skip += 2;

      if(conn->tuple.ipproto == IPPROTO_UDP)
        conn->udp.relay_ipver = (addrtype == 1) ? 4 : 6;

      // some proxies split the BND address and port in different messages,
      // use SOCKS5_SKIP_BND to skip such bytes
      conn->socks5.skip = to_skip;
      conn->socks5.status = SOCKS5_SKIP_BND;

      if(len > 4)
        return handle_socks5_reply(conn, data + 4, len - 4);

      return 0;
    }
  } else if((conn->socks5.status == SOCKS5_SKIP_BND) && (len <= conn->socks5.skip)) {
    if(conn->tuple.ipproto == IPPROTO_UDP) {
      // The BND address and port of the relay, where the datagrams must be sent
      int bnd_len = ((conn->udp.relay_ipver == 4) ? 4 : 16) + 2;

      memcpy(conn->udp.relay_bnd + bnd_len - conn->socks5.skip, data, len);
    }

    conn->socks5.skip -= len;

    if(conn->socks5.skip == 0) {
      //debug("SOCKS5 established");
      conn->socks5.status = SOCKS5_ESTABLISHED;
    }

    return 0;
  } else {
    error("invalid SOCKS5 status: %d", conn->socks5.status);

    return close_with_proxy_error(conn, PROXY_ERR_INVALID_REPLY);
  }
}

/* ******************************************************* */

// Returns how many of the len bytes received belong to the proxy reply
static int socks5_reply_len(const zdtun_conn_t *conn, const char *data, int len) {
  int reply_len = len;

  if(conn->socks5.status == SOCKS5_SKIP_BND)
    reply_len = conn->socks5.skip;
  else if((conn->socks5.status == SOCKS5_CONNECTING) && (len >= 4))
    reply_len = 4 + ((data[3] == 1) ? 4 : 16) + 2;

  return min(len, reply_len);
}

/* ******************************************************* */

static int recv_socks5_reply(zdtun_conn_t *conn) {
  char buf[64];

  // The reply can be followed by the server data, which must be left in the socket
  int len = recv(conn->sock, buf, sizeof(buf), MSG_PEEK);

  conn->tstamp = zdtun_now(conn->tun);

  if(len == SOCKET_ERROR)
    return close_with_socket_error(conn, "SOCKS5 TCP recv");

  if(len == 0) {
    // A TCP client is still waiting for the SYN+ACK, so it only accepts a RST
    error("SOCKS5 server closed the connection during the handshake");
    return close_with_proxy_error(conn, PROXY_ERR_CONNECTION_CLOSED);
  }

  len = socks5_reply_len(conn, buf, len);

  if(recv(conn->sock, buf, len, 0) != len)
    return close_with_socket_error(conn, "SOCKS5 TCP recv");

  return handle_socks5_reply(conn, buf, len);
}

/* ******************************************************* */

int handle_socks5_tcp_reply(zdtun_conn_t *conn) {
  int rv = recv_socks5_reply(conn);

  if((rv != 0) || (conn->socks5.status != SOCKS5_ESTABLISHED))
    return rv;

  return send_syn_ack(conn);
}

/* ******************************************************* */

// See RFC 1928 7: each datagram carries a header with its destination
int send_socks5_udp(zdtun_conn_t *conn, const char *data, uint16_t len) {
  uint8_t hdr[SOCKS5_UDP_MAX_HEADER_LEN], *p;

  p = hdr;
  (*p++) = 0; // reserved
  (*p++) = 0;
  (*p++) = 0; // fragment number: standalone datagram
  p += socks5_put_dst(conn, p);

  if(send_with_header(conn->udp.relay_sock, hdr, p - hdr, data, len, 0) < 0) {
    // Reported after an ICMP fragmentation needed, only this datagram is lost
    if(socket_errno == socket_msg_size) {
      debug("SOCKS5 UDP datagram too big, dropping");
      return 0;
    }

    close_with_socket_error(conn, "SOCKS5 UDP send");
    return -1;
  }

  check_dns_request(conn, data, len);

  return 0;
}

/* ******************************************************* */

static int socks5_udp_established(zdtun_conn_t *conn) {
  zdtun_t *tun = conn->tun;
  static const uint8_t unspecified[16] = {0};
  uint8_t ipver = conn->udp.relay_ipver;
  int ip_len = (ipver == 4) ? 4 : 16;
  zdtun_ip_t relay_ip = {0};
  uint16_t relay_port;

  memcpy(&relay_ip, conn->udp.relay_bnd, ip_len);
  memcpy(&relay_port, conn->udp.relay_bnd + ip_len, 2);

  // An unspecified address means the address of the proxy
  if(!memcmp(&relay_ip, unspecified, ip_len)) {
    relay_ip = tun->proxy.ip;
    ipver = tun->proxy.ipver;
  }

  struct sockaddr_in6 relay_addr = {0};
  socklen_t addrlen;
  fill_sockaddr(ipver, &relay_ip, relay_port, &relay_addr, &addrlen);

  release_relay_socket(conn);
  socket_t sock = open_socket(tun, (ipver == 4) ? PF_INET : PF_INET6, SOCK_DGRAM, IPPROTO_UDP);

  if(sock == INVALID_SOCKET) {
    error("Cannot create SOCKS5 UDP socket[%d]", socket_errno);
    zdtun_conn_close(conn, CONN_STATUS_SOCKET_ERROR);
    return -1;
  }

  conn->udp.relay_sock = sock;

  if(connect(sock, (struct sockaddr *) &relay_addr, addrlen) == SOCKET_ERROR)
    return close_with_socket_error(conn, "SOCKS5 UDP connect");

  return flush_proxied_udp(conn);
}

/* ******************************************************* */

int handle_socks5_udp_ctrl(zdtun_conn_t *conn) {
  if(socks5_in_progress(conn)) {
    int rv = recv_socks5_reply(conn);

    if((rv != 0) || (conn->socks5.status != SOCKS5_ESTABLISHED))
      return rv;

    return conn->udp.dns_over_tcp ? flush_proxied_udp(conn) : socks5_udp_established(conn);
  }

  char buf[64];
  int len = recv(conn->sock, buf, sizeof(buf), 0);

  if(len == SOCKET_ERROR)
    return close_with_socket_error(conn, "SOCKS5 TCP recv");

  if(len == 0) {
    // The UDP association terminates with the TCP connection (RFC 1928 7)
    debug("SOCKS5 server closed the UDP association");
    zdtun_conn_close(conn, CONN_STATUS_CLOSED);
    return 0;
  }

  debug("Ignoring %d bytes from the SOCKS5 TCP connection", len);
  return 0;
}

/* ******************************************************* */

// Returns the size of the header of a datagram received from the relay, -1 if invalid
static int socks5_udp_header_len(const uint8_t *hdr, int len) {
  int hdr_len;

  // fragmentation is not currently supported
  if((len < 5) || (hdr[2] != 0))
    return -1;

  switch(hdr[3]) {
    case 1: // IPv4 address
      hdr_len = 4 + 4 + 2;
      break;
    case 3: // domain name
      hdr_len = 4 + 1 + hdr[4] + 2;
      break;
    case 4: // IPv6 address
      hdr_len = 4 + 16 + 2;
      break;
    default:
      return -1;
  }

  return (hdr_len <= len) ? hdr_len : -1;
}

/* ******************************************************* */

// src starts at the ATYP of the relay datagram header
static int socks5_udp_src_matches(const zdtun_conn_t *conn, const uint8_t *src, int src_len) {
  static const uint8_t ipv4_mapped_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  uint8_t expected_src[SOCKS5_UDP_MAX_HEADER_LEN];
  int expected_len = socks5_put_dst(conn, expected_src);

  // Relays using a dual-stack socket may report an IPv4 source as IPv4-mapped IPv6
  if((expected_src[0] == 1) && (src[0] == 4) && (src_len == (1 + 16 + 2)) &&
      !memcmp(src + 1, ipv4_mapped_prefix, sizeof(ipv4_mapped_prefix)))
    return !memcmp(src + 1 + sizeof(ipv4_mapped_prefix), expected_src + 1, 4 + 2);

  return (src_len == expected_len) && !memcmp(src, expected_src, expected_len);
}

/* ******************************************************* */

int handle_socks5_udp_reply(zdtun_conn_t *conn) {
  int iphdr_len = zdtun_iphdr_len(conn);
  char *payload_ptr = conn->tun->reply_buf + iphdr_len + sizeof(struct udphdr);
  int len = recv(conn->udp.relay_sock, payload_ptr, REPLY_BUF_SIZE-iphdr_len-sizeof(struct udphdr), 0);

  if(len == SOCKET_ERROR) {
    // A pending ICMP "fragmentation needed" error, the socket is still usable
    if(socket_errno == socket_msg_size)
      return 0;

    close_with_socket_error(conn, "SOCKS5 UDP recv");
    return -1;
  }

  int hdr_len = socks5_udp_header_len((uint8_t*) payload_ptr, len);

  if(hdr_len < 0) {
    debug("Dropping invalid SOCKS5 UDP datagram (%d bytes)", len);
    return 0;
  }

  // Many relays forward the datagrams of any remote host; verify them before delivery
  if(!socks5_udp_src_matches(conn, (uint8_t*) payload_ptr + 3, hdr_len - 3)) {
    debug("Dropping SOCKS5 UDP datagram from an unexpected source");
    return 0;
  }

  memmove(payload_ptr, payload_ptr + hdr_len, len - hdr_len);

  return send_udp_reply(conn, len - hdr_len);
}
