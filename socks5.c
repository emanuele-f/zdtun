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
#define SOCKS5_UDP_MAX_QUEUED 16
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

int close_with_socks5_error(zdtun_t *tun, zdtun_conn_t *conn, zdtun_socks5_error_t err) {
  conn->socks5_error = err;
  zdtun_conn_close(tun, conn, CONN_STATUS_SOCKS5_ERROR);
  return -1;
}

/* ******************************************************* */

int socks5_connect(zdtun_t *tun, zdtun_conn_t *conn) {
  // ver, nauth, no_auth|username_password
  uint8_t hello[] = {5, 1, tun->socks5_user ? SOCKS5_AUTH_USERNAME_PASSWORD : 0};

  if(send(conn->sock, hello, 3, 0) < 0)
    return close_with_socket_error(tun, conn, "SOCKS5_HELLO send");

  //debug("SOCKS5_HELLO sent");

  conn->socks5_status = SOCKS5_HELLO;

  return 0;
}

/* ******************************************************* */

// Client auth request - https://datatracker.ietf.org/doc/html/rfc1929
static int socks5_auth(zdtun_t *tun, zdtun_conn_t *conn) {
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
    return close_with_socket_error(tun, conn, "SOCKS5_AUTH send");

  //debug("SOCKS5_AUTH sent");

  conn->socks5_status = SOCKS5_AUTH;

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

static int socks5_req(zdtun_t *tun, zdtun_conn_t *conn) {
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
    return close_with_socket_error(tun, conn, "SOCKS5_CONNECTING send");

  //debug("SOCKS5_CONNECTING sent");

  conn->socks5_status = SOCKS5_CONNECTING;
  return 0;
}

/* ******************************************************* */

int handle_socks5_reply(zdtun_t *tun, zdtun_conn_t *conn, char *data, int len) {
  if(conn->socks5_status == SOCKS5_HELLO) {
    struct socks5_srv_choice *reply = (struct socks5_srv_choice*) data;

    if((len != 2) || (reply->ver != 5))
      return close_with_socks5_error(tun, conn, SOCKS5_ERR_INVALID_REPLY);

    if(reply->cauth != 0) {
      if((reply->cauth == SOCKS5_AUTH_USERNAME_PASSWORD) && tun->socks5_user)
        return socks5_auth(tun, conn);

      error("SOCKS5 bad auth: %d", reply->cauth);
      return close_with_socks5_error(tun, conn, SOCKS5_ERR_AUTH_METHOD_REJECTED);
    }

    return socks5_req(tun, conn);
  } else if(conn->socks5_status == SOCKS5_AUTH) {
    struct socks5_auth_response *reply = (struct socks5_auth_response*) data;

    if((len < sizeof(*reply)) || (reply->ver != 1) || (reply->status != 0)) {
      error("SOCKS5 bad auth reply[v%d]: %d", reply->ver, reply->status);
      return close_with_socks5_error(tun, conn, SOCKS5_ERR_AUTH_FAILED);
    }

    return socks5_req(tun, conn);
  } else if(conn->socks5_status == SOCKS5_CONNECTING) {
    struct socks5_connect_reply *reply = (struct socks5_connect_reply*) data;

    if((len < 4) || (reply->ver != 5))
      return close_with_socks5_error(tun, conn, SOCKS5_ERR_INVALID_REPLY);

    if(reply->status != 0) {
      zdtun_conn_status_t status;
      int rv;

      debug("SOCKS5 connect failed with code %d", reply->status);

      conn->socks5_error = (reply->status <= SOCKS5_ERR_ADDRTYPE_UNSUPPORTED) ?
        reply->status : SOCKS5_ERR_INVALID_REPLY;

      switch(reply->status) {
        case SOCKS5_ERR_HOST_UNREACHABLE:
        case SOCKS5_ERR_NETWORK_UNREACHABLE:
          status = CONN_STATUS_UNREACHABLE;
          rv = 0;
          break;
        case SOCKS5_ERR_CONNECTION_REFUSED:
          status = CONN_STATUS_SOCKET_ERROR;
          rv = 0;
          break;
        default:
          status = CONN_STATUS_SOCKS5_ERROR;
          rv = -1;
      }

      zdtun_conn_close(tun, conn, status);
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

        return close_with_socks5_error(tun, conn, SOCKS5_ERR_INVALID_REPLY);
      }

      // DSTPORT
      to_skip += 2;

      if(conn->tuple.ipproto == IPPROTO_UDP)
        conn->udp.relay_ipver = (addrtype == 1) ? 4 : 6;

      // some proxies split the BND address and port in different messages,
      // use SOCKS5_SKIP_BND to skip such bytes
      conn->socks5_skip = to_skip;
      conn->socks5_status = SOCKS5_SKIP_BND;

      if(len > 4)
        return handle_socks5_reply(tun, conn, data + 4, len - 4);

      return 0;
    }
  } else if((conn->socks5_status == SOCKS5_SKIP_BND) && (len <= conn->socks5_skip)) {
    if(conn->tuple.ipproto == IPPROTO_UDP) {
      // The BND address and port of the relay, where the datagrams must be sent
      int bnd_len = ((conn->udp.relay_ipver == 4) ? 4 : 16) + 2;

      memcpy(conn->udp.relay_bnd + bnd_len - conn->socks5_skip, data, len);
    }

    conn->socks5_skip -= len;

    if(conn->socks5_skip == 0) {
      //debug("SOCKS5 established");
      conn->socks5_status = SOCKS5_ESTABLISHED;
    }

    return 0;
  } else {
    error("invalid SOCKS5 status: %d", conn->socks5_status);

    return close_with_socks5_error(tun, conn, SOCKS5_ERR_INVALID_REPLY);
  }
}

/* ******************************************************* */

// See RFC 1928 7: each datagram carries a header with its destination
static int send_socks5_udp(zdtun_t *tun, zdtun_conn_t *conn, const char *data, uint16_t len) {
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

    close_with_socket_error(tun, conn, "SOCKS5 UDP send");
    return -1;
  }

  check_dns_request(conn, data, len);

  return 0;
}

/* ******************************************************* */

static int send_proxied_udp(zdtun_t *tun, zdtun_conn_t *conn, const char *data, uint16_t len) {
  return conn->udp.dns_over_tcp ? send_dns_over_tcp(tun, conn, data, len) :
    send_socks5_udp(tun, conn, data, len);
}

/* ******************************************************* */

static int enqueue_socks5_udp(zdtun_t *tun, zdtun_conn_t *conn, const char *data, uint16_t len) {
  udp_data_t *item;

  item = calloc(1, sizeof(udp_data_t) + len);
  if(!item) {
    error("calloc(udp_data_t) failed");
    zdtun_conn_close(tun, conn, CONN_STATUS_ERROR);
    return -1;
  }

  item->len = len;
  memcpy(item->data, data, len);

  // append
  if(conn->udp.tx_queue) {
    udp_data_t *cur = conn->udp.tx_queue;
    while(cur->next)
      cur = cur->next;
    cur->next = item;
  } else
    conn->udp.tx_queue = item;

  conn->udp.tx_queue_len++;

  return 0;
}

/* ******************************************************* */

// The UDP association is kept alive by a TCP connection to the proxy (conn->sock),
// which is established first. Meanwhile, the client datagrams are queued.
int handle_socks5_udp_fwd(zdtun_t *tun, const zdtun_pkt_t *pkt, zdtun_conn_t *conn) {
  if(conn->status == CONN_STATUS_NEW) {
    int family = (tun->socks5.ipver == 4) ? PF_INET : PF_INET6;
    int rv;

    debug("Allocating new SOCKS5 connection for UDP port %d", ntohs(conn->tuple.src_port));

    // protocol 0, so that it is not accounted as a TCP connection
    socket_t sock = open_socket(tun, family, SOCK_STREAM, 0);

    if(sock == INVALID_SOCKET) {
      error("Cannot create SOCKS5 TCP socket[%d]", socket_errno);
      zdtun_conn_close(tun, conn, CONN_STATUS_SOCKET_ERROR);
      return -1;
    }

    conn->sock = sock;

    if(conn->udp.dns_over_tcp) {
      // Send subsequent DNS queries without waiting for the server ACK
      int val = 1;
      if(setsockopt(sock, SOL_TCP, TCP_NODELAY, &val, sizeof(val)) < 0)
        error("setsockopt TCP_NODELAY failed");
    } else {
      // The relay socket is opened later, so its socket must not be taken by other connections
      conn->udp.relay_reserved = 1;
      tun->reserved_sockets++;
    }

    if((rv = connect_tcp_socket(tun, conn)) != 0)
      return rv;

    if(conn->status >= CONN_STATUS_CLOSED)
      return 0;
  }

  if(tun->callbacks.account_packet)
    tun->callbacks.account_packet(tun, pkt, 1 /* to zdtun */, conn);

  if(socks5_in_progress(conn)) {
    if(conn->udp.tx_queue_len >= SOCKS5_UDP_MAX_QUEUED) {
      debug("SOCKS5 UDP queue full, dropping datagram");
      return 0;
    }

    return enqueue_socks5_udp(tun, conn, pkt->l7, pkt->l7_len);
  }

  send_proxied_udp(tun, conn, pkt->l7, pkt->l7_len);

  return 0;
}

/* ******************************************************* */

static int flush_udp_queue(zdtun_t *tun, zdtun_conn_t *conn) {
  while(conn->udp.tx_queue) {
    udp_data_t *item = conn->udp.tx_queue;
    int rv;

    conn->udp.tx_queue = item->next;
    conn->udp.tx_queue_len--;

    rv = send_proxied_udp(tun, conn, item->data, item->len);
    free(item);

    if(rv != 0)
      return rv;
  }

  return 0;
}

/* ******************************************************* */

static int socks5_udp_established(zdtun_t *tun, zdtun_conn_t *conn) {
  static const uint8_t unspecified[16] = {0};
  uint8_t ipver = conn->udp.relay_ipver;
  int ip_len = (ipver == 4) ? 4 : 16;
  zdtun_ip_t relay_ip = {0};
  uint16_t relay_port;

  memcpy(&relay_ip, conn->udp.relay_bnd, ip_len);
  memcpy(&relay_port, conn->udp.relay_bnd + ip_len, 2);

  // An unspecified address means the address of the proxy
  if(!memcmp(&relay_ip, unspecified, ip_len)) {
    relay_ip = tun->socks5.ip;
    ipver = tun->socks5.ipver;
  }

  struct sockaddr_in6 relay_addr = {0};
  socklen_t addrlen;
  fill_sockaddr(ipver, &relay_ip, relay_port, &relay_addr, &addrlen);

  release_relay_socket(tun, conn);
  socket_t sock = open_socket(tun, (ipver == 4) ? PF_INET : PF_INET6, SOCK_DGRAM, IPPROTO_UDP);

  if(sock == INVALID_SOCKET) {
    error("Cannot create SOCKS5 UDP socket[%d]", socket_errno);
    zdtun_conn_close(tun, conn, CONN_STATUS_SOCKET_ERROR);
    return -1;
  }

  conn->udp.relay_sock = sock;

  if(connect(sock, (struct sockaddr *) &relay_addr, addrlen) == SOCKET_ERROR)
    return close_with_socket_error(tun, conn, "SOCKS5 UDP connect");

  return flush_udp_queue(tun, conn);
}

/* ******************************************************* */

static int handle_socks5_udp_ctrl(zdtun_t *tun, zdtun_conn_t *conn) {
  char buf[64];
  int len = recv(conn->sock, buf, sizeof(buf), 0);

  if(len == SOCKET_ERROR)
    return close_with_socket_error(tun, conn, "SOCKS5 TCP recv");

  if(len == 0) {
    // The UDP association terminates with the TCP connection (RFC 1928 7)
    debug("SOCKS5 server closed the UDP association");

    if(socks5_in_progress(conn))
      close_with_socks5_error(tun, conn, SOCKS5_ERR_CONNECTION_CLOSED);
    else
      zdtun_conn_close(tun, conn, CONN_STATUS_CLOSED);

    return 0;
  }

  if(!socks5_in_progress(conn)) {
    debug("Ignoring %d bytes from the SOCKS5 TCP connection", len);
    return 0;
  }

  int rv = handle_socks5_reply(tun, conn, buf, len);

  if((rv != 0) || (conn->socks5_status != SOCKS5_ESTABLISHED))
    return rv;

  return conn->udp.dns_over_tcp ? flush_udp_queue(tun, conn) : socks5_udp_established(tun, conn);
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

static int handle_socks5_udp_reply(zdtun_t *tun, zdtun_conn_t *conn) {
  int iphdr_len = zdtun_iphdr_len(tun, conn);
  char *payload_ptr = tun->reply_buf + iphdr_len + sizeof(struct udphdr);
  int len = recv(conn->udp.relay_sock, payload_ptr, REPLY_BUF_SIZE-iphdr_len-sizeof(struct udphdr), 0);

  if(len == SOCKET_ERROR) {
    // A pending ICMP "fragmentation needed" error, the socket is still usable
    if(socket_errno == socket_msg_size)
      return 0;

    close_with_socket_error(tun, conn, "SOCKS5 UDP recv");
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

  return send_udp_reply(tun, conn, len - hdr_len);
}

/* ******************************************************* */

int handle_socks5_udp_fd(zdtun_t *tun, zdtun_conn_t *conn, const fd_set *rd_fds, const fd_set *wr_fds) {
  // The relay socket may be changed below, only handle reads for the current one
  socket_t relay_sock = conn->udp.relay_sock;
  int rv = 0;

  if(conn->status == CONN_STATUS_CONNECTING)
    return FD_ISSET(conn->sock, wr_fds) ? handle_tcp_connect_async(tun, conn) : 0;

  if(FD_ISSET(conn->sock, rd_fds)) {
    if(conn->udp.dns_over_tcp && !socks5_in_progress(conn))
      return handle_dns_over_tcp_reply(tun, conn);

    rv = handle_socks5_udp_ctrl(tun, conn);

    if((rv != 0) || (conn->status >= CONN_STATUS_CLOSED))
      return rv;
  }

  if((relay_sock != INVALID_SOCKET) && FD_ISSET(relay_sock, rd_fds))
    rv = handle_socks5_udp_reply(tun, conn);

  return rv;
}
