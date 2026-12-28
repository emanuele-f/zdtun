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

// Proxied UDP connections: DNS over TCP (SOCKS5 and HTTP) or SOCKS5 UDP relay

#define PROXY_UDP_MAX_QUEUED 16

/* ******************************************************* */

static int send_proxied_udp(zdtun_t *tun, zdtun_conn_t *conn, const char *data, uint16_t len) {
  return conn->udp.dns_over_tcp ? send_dns_over_tcp(tun, conn, data, len) :
    send_socks5_udp(tun, conn, data, len);
}

/* ******************************************************* */

static int enqueue_proxied_udp(zdtun_t *tun, zdtun_conn_t *conn, const char *data, uint16_t len) {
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

// The TCP connection to the proxy (conn->sock) is established first, as it carries the
// DNS over TCP or keeps the SOCKS5 UDP association alive. Meanwhile, the client datagrams
// are queued.
int handle_proxied_udp_fwd(zdtun_t *tun, const zdtun_pkt_t *pkt, zdtun_conn_t *conn) {
  if(conn->status == CONN_STATUS_NEW) {
    int family = (tun->proxy.ipver == 4) ? PF_INET : PF_INET6;
    int rv;

    debug("Allocating new proxy connection for UDP port %d", ntohs(conn->tuple.src_port));

    // protocol 0, so that it is not accounted as a TCP connection
    socket_t sock = open_socket(tun, family, SOCK_STREAM, 0);

    if(sock == INVALID_SOCKET) {
      error("Cannot create proxy TCP socket[%d]", socket_errno);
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

  if(proxy_in_progress(conn)) {
    if(conn->udp.tx_queue_len >= PROXY_UDP_MAX_QUEUED) {
      debug("Proxied UDP queue full, dropping datagram");
      return 0;
    }

    return enqueue_proxied_udp(tun, conn, pkt->l7, pkt->l7_len);
  }

  send_proxied_udp(tun, conn, pkt->l7, pkt->l7_len);

  return 0;
}

/* ******************************************************* */

int flush_proxied_udp(zdtun_t *tun, zdtun_conn_t *conn) {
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

int handle_proxied_udp_fd(zdtun_t *tun, zdtun_conn_t *conn, const fd_set *rd_fds, const fd_set *wr_fds) {
  // The relay socket may be changed below, only handle reads for the current one
  socket_t relay_sock = conn->udp.relay_sock;
  int rv = 0;

  if(conn->status == CONN_STATUS_CONNECTING)
    return FD_ISSET(conn->sock, wr_fds) ? handle_tcp_connect_async(tun, conn) : 0;

  if(FD_ISSET(conn->sock, rd_fds)) {
    if(http_proxy_in_progress(conn))
      return handle_http_proxy_reply(tun, conn);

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
