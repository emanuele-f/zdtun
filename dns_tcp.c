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

// DNS over TCP, see RFC 7766

#define DNS_HEADER_LEN 12
#define DNS_MAX_NAME_LEN 255
#define DNS_FLAG_TRUNCATED 0x0200
#define DNS_TYPE_OPT 41
#define DNS_DEFAULT_MAX_REPLY 512 // RFC 1035 4.2.1

/* ******************************************************* */

// Returns the offset of the end of the question section, -1 if invalid
static int dns_question_end(const uint8_t *msg, int len) {
  int off = DNS_HEADER_LEN;
  int max_off = min(len, DNS_HEADER_LEN + DNS_MAX_NAME_LEN);

  if((len < DNS_HEADER_LEN) || (msg[4] != 0) || (msg[5] != 1)) // exactly 1 question
    return -1;

  while((off < max_off) && (msg[off] != 0)) {
    if(msg[off] & 0xC0) // compression is not expected here
      return -1;

    off += 1 + msg[off];
  }

  if(off >= max_off)
    return -1;

  off += 1 + 4; // terminator, type and class
  return (off <= len) ? off : -1;
}

/* ******************************************************* */

// The client may advertise its max UDP reply size via the EDNS OPT record (RFC 6891 6.1.2)
static uint16_t dns_max_reply_size(const uint8_t *query, int len) {
  int off = dns_question_end(query, len);

  // The OPT record has an empty name, followed by the type and the UDP size
  if((off > 0) && ((len - off) >= 5) && (query[off] == 0) &&
      (query[off + 1] == 0) && (query[off + 2] == DNS_TYPE_OPT)) {
    uint16_t max_size = (query[off + 3] << 8) | query[off + 4];

    return max(max_size, DNS_DEFAULT_MAX_REPLY);
  }

  return DNS_DEFAULT_MAX_REPLY;
}

/* ******************************************************* */

// Only keeps the header and the question, returning the new size. The truncated
// flag tells the client to retry via TCP
static int dns_truncate_reply(uint8_t *reply, int len) {
  struct dns_packet *dns = (struct dns_packet*) reply;
  int question_end = dns_question_end(reply, len);

  dns->flags |= htons(DNS_FLAG_TRUNCATED);
  dns->answ_rrs = dns->auth_rrs = dns->additional_rrs = 0;

  if(question_end < 0) {
    dns->questions = 0;
    return DNS_HEADER_LEN;
  }

  return question_end;
}

/* ******************************************************* */

int send_dns_over_tcp(zdtun_t *tun, zdtun_conn_t *conn, const char *data, uint16_t len) {
  uint16_t msg_len = htons(len);

  if(len < DNS_HEADER_LEN) {
    debug("Dropping invalid DNS message (%d bytes)", len);
    return 0;
  }

  conn->udp.dns_max_reply = dns_max_reply_size((const uint8_t*) data, len);

  // Each message is preceded by its size (RFC 1035 4.2.2)
  int rv = send_with_header(conn->sock, &msg_len, sizeof(msg_len), data, len, MSG_DONTWAIT);
  if(rv < 0) {
    close_with_socket_error(tun, conn, "DNS over TCP send");
    return -1;
  }

  if(rv != (int)(sizeof(msg_len) + len)) {
    error("DNS over TCP partial send");
    zdtun_conn_close(tun, conn, CONN_STATUS_SOCKET_ERROR);
    return -1;
  }

  check_dns_request(conn, data, len);

  return 0;
}

/* ******************************************************* */

int handle_dns_over_tcp_reply(zdtun_t *tun, zdtun_conn_t *conn) {
  char *buf = conn->udp.dns_rx_buf ? conn->udp.dns_rx_buf : (char*) &conn->udp.dns_rx_len;
  int size = conn->udp.dns_rx_buf ? conn->udp.dns_rx_len : sizeof(conn->udp.dns_rx_len);
  int len = recv(conn->sock, buf + conn->udp.dns_rx_sofar, size - conn->udp.dns_rx_sofar, 0);

  if(len == SOCKET_ERROR)
    return close_with_socket_error(tun, conn, "DNS over TCP recv");

  if(len == 0) {
    debug("DNS over TCP connection closed by the server");
    zdtun_conn_close(tun, conn, CONN_STATUS_CLOSED);
    return 0;
  }

  conn->udp.dns_rx_sofar += len;

  if(conn->udp.dns_rx_sofar < size)
    return 0;

  conn->udp.dns_rx_sofar = 0;

  if(!conn->udp.dns_rx_buf) {
    conn->udp.dns_rx_len = ntohs(conn->udp.dns_rx_len);

    if(conn->udp.dns_rx_len >= DNS_HEADER_LEN)
      conn->udp.dns_rx_buf = malloc(conn->udp.dns_rx_len);

    if(!conn->udp.dns_rx_buf) {
      error("Cannot receive DNS over TCP message (%d bytes)", conn->udp.dns_rx_len);
      zdtun_conn_close(tun, conn, CONN_STATUS_ERROR);
      return -1;
    }

    return 0;
  }

  int hdrs_len = zdtun_iphdr_len(tun, conn) + UDP_HEADER_LEN;
  int max_len = min(conn->udp.dns_max_reply, REPLY_BUF_SIZE - hdrs_len);

  if(size > max_len)
    size = dns_truncate_reply((uint8_t*) buf, size);

  memcpy(tun->reply_buf + hdrs_len, buf, size);

  free(buf);
  conn->udp.dns_rx_buf = NULL;

  return send_udp_reply(tun, conn, size);
}
