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

/*
 * General tests of the zdtun TCP/IP stack.
 *
 * The test acts as the client, by crafting the IP packets and capturing the
 * zdtun replies, and as the server, via a loopback socket.
 */

#include "test_utils.h"

#define CLIENT_IP6 "fd00::2"
#define SERVER_IP6 "fd00::1"
#define IPV4_TCP_HEADERS_LEN (sizeof(struct iphdr) + sizeof(struct tcphdr))
#define TCP_OPT_MSS 2
#define TCP_OPT_MSS_LEN 4
#define TCP_OPT_END 0
#define TCP_OPT_NOP 1
#define TCP_OPT_WSCALE 3
#define TCP_OPT_WSCALE_LEN 3
#define MAX_WINDOW_SCALE 14
#define DEFAULT_MTU 1500
#define POLL_TIMEOUT_USEC 100000
#define SOCKS5_REQ_LEN 10
#define SOCKS5_REQ6_LEN 22
#define SOCKS5_UDP_HDR_LEN 10
#define SOCKS5_UDP_HDR6_LEN 22
#define SOCKS5_CMD_NOT_SUPPORTED 7
#define DNAT_IP "192.0.2.53"
#define DNS_HDR_LEN 12
#define DNS_MAX_QUERY_LEN 64

static char client_rx[STREAM_SIZE];
static uint8_t force_connect_in_progress;
static int force_connect_error;
static int force_socket_error;
static int force_sendmsg_error;

/* ******************************************************* */

int __real_connect(int sock, const struct sockaddr *addr, socklen_t addr_len);

// A loopback connect normally completes immediately
int __wrap_connect(int sock, const struct sockaddr *addr, socklen_t addr_len) {
  if(force_connect_error) {
    errno = force_connect_error;
    return -1;
  }

  int rv = __real_connect(sock, addr, addr_len);

  if(force_connect_in_progress && (rv == 0)) {
    errno = EINPROGRESS;
    return -1;
  }

  return rv;
}

/* ******************************************************* */

int __real_socket(int domain, int type, int protocol);

int __wrap_socket(int domain, int type, int protocol) {
  if(force_socket_error) {
    errno = force_socket_error;
    return -1;
  }

  return __real_socket(domain, type, protocol);
}

/* ******************************************************* */

ssize_t __real_sendmsg(int sock, const struct msghdr *msg, int flags);

ssize_t __wrap_sendmsg(int sock, const struct msghdr *msg, int flags) {
  if(force_sendmsg_error) {
    errno = force_sendmsg_error;
    return -1;
  }

  return __real_sendmsg(sock, msg, flags);
}

/* ******************************************************* */

static uint32_t checksum_add(uint32_t sum, const void *data, int len) {
  const uint8_t *p = (const uint8_t*) data;

  for(int i = 0; i < len; i++)
    sum += (i & 1) ? p[i] : (p[i] << 8);

  return sum;
}

/* ******************************************************* */

// Verifies that the reply is addressed to the client and has a valid L4 checksum
static void verify_reply(test_ctx_t *ctx, zdtun_pkt_t *pkt) {
  uint16_t l4_len = pkt->len - pkt->ip_hdr_len;
  uint8_t ipproto = pkt->tuple.ipproto;
  uint8_t pseudo[4] = {0, ipproto, l4_len >> 8, l4_len & 0xFF};
  uint32_t sum = 0;

  assert(pkt->tuple.ipver == ctx->ipver);
  assert(zdtun_cmp_ip(ctx->ipver, &pkt->tuple.src_ip, &ctx->server_ip) == 0);
  assert(zdtun_cmp_ip(ctx->ipver, &pkt->tuple.dst_ip, &ctx->client_ip) == 0);

  if((ipproto == IPPROTO_UDP) && (pkt->udp->uh_sum == 0)) {
    // the UDP checksum is optional on IPv4, while on IPv6 0 is invalid (RFC 8200 8.1)
    assert(ctx->ipver == 4);
    return;
  }

  if(ctx->ipver == 4) {
    sum = checksum_add(sum, &pkt->ip4->saddr, 4);
    sum = checksum_add(sum, &pkt->ip4->daddr, 4);
  } else {
    sum = checksum_add(sum, &pkt->ip6->saddr, 16);
    sum = checksum_add(sum, &pkt->ip6->daddr, 16);
  }

  sum = checksum_add(sum, pseudo, sizeof(pseudo));
  sum = checksum_add(sum, pkt->l4, l4_len);

  while(sum >> 16)
    sum = (sum & 0xFFFF) + (sum >> 16);

  assert(sum == 0xFFFF);
}

/* ******************************************************* */

// Returns the Window Scale option of the segment, -1 if missing
static int tcp_window_scale_opt(const struct tcphdr *tcp) {
  const uint8_t *opts = (const uint8_t*) tcp + sizeof(*tcp);
  int optslen = tcp->th_off * 4 - sizeof(*tcp);

  while(optslen > 0) {
    uint8_t kind = opts[0];

    if(kind == TCP_OPT_END)
      break;

    if(kind == TCP_OPT_NOP) {
      opts++;
      optslen--;
      continue;
    }

    assert((optslen >= 2) && (opts[1] >= 2) && (opts[1] <= optslen));

    if((kind == TCP_OPT_WSCALE) && (opts[1] == TCP_OPT_WSCALE_LEN))
      return opts[2];

    optslen -= opts[1];
    opts += opts[1];
  }

  return -1;
}

/* ******************************************************* */

static void store_client_rx(test_ctx_t *ctx, zdtun_pkt_t *pkt) {
  assert((ctx->rx_len + pkt->l7_len) <= STREAM_SIZE);
  memcpy(client_rx + ctx->rx_len, pkt->l7, pkt->l7_len);

  ctx->rx_len += pkt->l7_len;
}

/* ******************************************************* */

// Captures the packets sent to the client
static int on_send_client(zdtun_t *tun, zdtun_pkt_t *pkt, const zdtun_conn_t *conn_info) {
  test_ctx_t *ctx = (test_ctx_t*) zdtun_userdata(tun);

  verify_reply(ctx, pkt);

  if(pkt->tuple.ipproto == IPPROTO_UDP) {
    store_client_rx(ctx, pkt);
    return 0;
  }

  // The client is in SYN_SENT until the SYN+ACK
  if(!(pkt->tcp->th_flags & (TH_SYN | TH_RST)))
    assert(ctx->syn_ack_received);

  // A RST is only accepted if its sequence number is exactly the next expected one
  // (RFC 5961 3.2), except in SYN_SENT, where only its ACK is checked (RFC 9293 3.10.7.3)
  if(!(pkt->tcp->th_flags & TH_SYN) && ctx->syn_ack_received)
    assert(ntohl(pkt->tcp->th_seq) == ctx->server_seq);

  if(pkt->tcp->th_flags & TH_RST) {
    ctx->num_rsts++;

    if(ctx->fail_rst)
      return -1;
  }

  if(pkt->len > ctx->max_pkt_len)
    ctx->max_pkt_len = pkt->len;

  if(pkt->tcp->th_flags & TH_ACK)
    ctx->last_ack = ntohl(pkt->tcp->th_ack);

  // The data is queued until the client ACKs the SYN+ACK (RFC 9293 3.10.2)
  if(pkt->l7_len > 0)
    assert(ctx->syn_ack_acked);

  if(pkt->tcp->th_flags & TH_SYN) {
    ctx->syn_ack_received = 1;
    ctx->server_seq = ntohl(pkt->tcp->th_seq) + 1;
    ctx->syn_ack_window = ntohs(pkt->tcp->th_win);
    ctx->syn_ack_wscale = tcp_window_scale_opt(pkt->tcp);
  } else {
    store_client_rx(ctx, pkt);
    ctx->server_seq += pkt->l7_len;
  }

  if(pkt->tcp->th_flags & TH_FIN) {
    ctx->num_server_fins++;
    ctx->server_seq += 1;
  }

  return 0;
}

/* ******************************************************* */

// Acknowledges the data only up to the ack sequence number
static void client_ack_up_to(test_ctx_t *ctx, uint32_t ack) {
  uint32_t server_seq = ctx->server_seq;

  ctx->server_seq = ack;
  client_ack(ctx);
  ctx->server_seq = server_seq;
}

/* ******************************************************* */

static void client_syn_with_window(test_ctx_t *ctx, uint16_t window) {
  ctx->client_seq = CLIENT_ISN;
  ctx->client_window = window;
  client_send(ctx, TH_SYN, NULL, 0);
}

/* ******************************************************* */

// Like process_events, for when the sockets are expected not to be polled
static void poll_events(test_ctx_t *ctx) {
  fd_set rd_fds;
  fd_set wr_fds;
  int max_fd = 0;
  struct timeval timeout = {.tv_usec = POLL_TIMEOUT_USEC};

  zdtun_fds(ctx->tun, &max_fd, &rd_fds, &wr_fds);

  assert(select(max_fd + 1, &rd_fds, &wr_fds, NULL, &timeout) >= 0);

  zdtun_handle_fd(ctx->tun, &rd_fds, &wr_fds);
}

/* ******************************************************* */

static void test_connect_with_mss(test_ctx_t *ctx, uint16_t mss) {
  uint8_t opts[TCP_OPT_MSS_LEN] = {TCP_OPT_MSS, TCP_OPT_MSS_LEN, mss >> 8, mss & 0xFF};

  test_connect(ctx, opts, sizeof(opts));
}

/* ******************************************************* */

static void test_setup_with_mss(test_ctx_t *ctx, uint16_t mss) {
  test_init(ctx, on_send_client);
  test_connect_with_mss(ctx, mss);
}

/* ******************************************************* */

// Sends the first len bytes of the stream from the server, with the client
// ACKing the data, until it has been fully delivered to the client
static void transfer_stream(test_ctx_t *ctx, int len) {
  int sent = 0;

  while(ctx->rx_len < len) {
    if(sent < len) {
      // Non blocking, as this thread is also the one reading from the socket
      int rv = send(ctx->server_sock, stream + sent, len - sent, MSG_DONTWAIT);

      assert((rv > 0) || (errno == EAGAIN));

      if(rv > 0)
        sent += rv;
    }

    process_events(ctx);
    client_ack(ctx);
  }
}

/* ******************************************************* */

static int client_received_stream(test_ctx_t *ctx, int len) {
  return((ctx->rx_len == len) && (memcmp(client_rx, stream, len) == 0));
}

/* ******************************************************* */

static void test_large_mss_clamped_to_mtu() {
  test_ctx_t ctx;
  test_setup_with_mss(&ctx, 65535);

  transfer_stream(&ctx, STREAM_SIZE);

  assert(ctx.max_pkt_len <= DEFAULT_MTU);
  assert(client_received_stream(&ctx, STREAM_SIZE));

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_mss_clamped_to_configured_mtu() {
  int mtu = 1000;
  test_ctx_t ctx;

  test_init(&ctx, on_send_client);
  zdtun_set_mtu(ctx.tun, mtu);
  test_connect_with_mss(&ctx, DEFAULT_MTU - IPV4_TCP_HEADERS_LEN);

  transfer_stream(&ctx, STREAM_SIZE);

  assert(ctx.max_pkt_len <= mtu);
  assert(client_received_stream(&ctx, STREAM_SIZE));

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_small_mss_honored() {
  int mss = 536;
  test_ctx_t ctx;

  test_setup_with_mss(&ctx, mss);

  transfer_stream(&ctx, STREAM_SIZE);

  assert(ctx.max_pkt_len <= (int)(mss + IPV4_TCP_HEADERS_LEN));
  assert(client_received_stream(&ctx, STREAM_SIZE));

  test_teardown(&ctx);
}

/* ******************************************************* */

// A 0 bytes recv would be mistaken for the server closing the connection
static void test_zero_mss_ignored() {
  test_ctx_t ctx;
  test_setup_with_mss(&ctx, 0);

  assert(send(ctx.server_sock, stream, PAYLOAD_SIZE, 0) == PAYLOAD_SIZE);
  process_events(&ctx);

  assert(ctx.num_server_fins == 0);
  assert(client_received_stream(&ctx, PAYLOAD_SIZE));

  test_teardown(&ctx);
}

/* ******************************************************* */

// The buffer has the exact size of the headers, for ASan to detect reads past the packet
static char* alloc_syn(test_ctx_t *ctx, uint8_t ihl, uint8_t th_off) {
  char *buf = calloc(1, IPV4_TCP_HEADERS_LEN);
  assert(buf != NULL);

  struct iphdr *ip = (struct iphdr*) buf;
  struct tcphdr *tcp = (struct tcphdr*) (buf + sizeof(struct iphdr));

  ip->version = 4;
  ip->ihl = ihl;
  ip->tot_len = htons(IPV4_TCP_HEADERS_LEN);
  ip->ttl = 64;
  ip->protocol = IPPROTO_TCP;
  ip->saddr = inet_addr(CLIENT_IP);
  ip->daddr = inet_addr(SERVER_IP);

  tcp->th_sport = htons(CLIENT_PORT);
  tcp->th_dport = htons(ctx->server_port);
  tcp->th_seq = htonl(CLIENT_ISN);
  tcp->th_off = th_off;
  tcp->th_flags = TH_SYN;
  tcp->th_win = htons(CLIENT_WINDOW);

  return buf;
}

/* ******************************************************* */

static int parse_syn(test_ctx_t *ctx, uint8_t ihl, uint8_t th_off) {
  char *buf = alloc_syn(ctx, ihl, th_off);
  zdtun_pkt_t pkt;
  int rv = zdtun_parse_pkt(ctx->tun, buf, IPV4_TCP_HEADERS_LEN, &pkt);

  free(buf);
  return rv;
}

/* ******************************************************* */

static void test_short_tcp_data_offset_rejected() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  for(uint8_t th_off = 0; th_off < 5; th_off++)
    assert(parse_syn(&ctx, 5, th_off) == -1);

  assert(parse_syn(&ctx, 5, 5) == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_short_ipv4_ihl_rejected() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  for(uint8_t ihl = 0; ihl < 5; ihl++)
    assert(parse_syn(&ctx, ihl, 5) == -1);

  assert(parse_syn(&ctx, 5, 5) == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The options length would underflow, reading the options past the end of the packet
static void test_syn_short_data_offset_not_forwarded() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  char *buf = alloc_syn(&ctx, 5, 0);

  assert(zdtun_easy_forward(ctx.tun, buf, IPV4_TCP_HEADERS_LEN) == NULL);
  assert(!ctx.syn_ack_received);

  free(buf);
  test_teardown(&ctx);
}

/* ******************************************************* */

static zdtun_conn_t* lookup_client_conn(test_ctx_t *ctx, uint8_t create) {
  char *buf = alloc_syn(ctx, 5, 5);
  zdtun_pkt_t pkt;

  assert(zdtun_parse_pkt(ctx->tun, buf, IPV4_TCP_HEADERS_LEN, &pkt) == 0);

  zdtun_conn_t *conn = zdtun_lookup(ctx->tun, &pkt.tuple, create);
  assert(conn != NULL);

  free(buf);
  return conn;
}

/* ******************************************************* */

static void test_rst_delivered_on_close() {
  test_ctx_t ctx;
  test_setup_with_mss(&ctx, 1000);

  zdtun_conn_t *conn = lookup_client_conn(&ctx, 0);
  zdtun_conn_close(conn, CONN_STATUS_SOCKET_ERROR);

  assert(ctx.num_rsts == 1);
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_SOCKET_ERROR);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_failed_rst_closes_once() {
  test_ctx_t ctx;
  test_setup_with_mss(&ctx, 1000);

  ctx.fail_rst = 1;

  zdtun_conn_t *conn = lookup_client_conn(&ctx, 0);
  zdtun_conn_close(conn, CONN_STATUS_SOCKET_ERROR);

  assert(ctx.num_rsts == 1);
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_SOCKET_ERROR);
  assert(zdtun_conn_get_status(conn) == CONN_STATUS_SOCKET_ERROR);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_failed_rst_on_destroy_closes_once() {
  test_ctx_t ctx;
  test_setup_with_mss(&ctx, 1000);

  ctx.fail_rst = 1;

  test_teardown(&ctx);

  assert(ctx.num_rsts == 1);
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_CLOSED);
}

/* ******************************************************* */

// A client in SYN_SENT only accepts a RST which acknowledges its SYN
static void test_connect_error_rst_acks_syn() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  force_connect_error = ENETUNREACH;
  client_syn_with_window(&ctx, CLIENT_WINDOW);
  force_connect_error = 0;

  assert(!ctx.syn_ack_received);
  assert(ctx.num_rsts == 1);
  assert(ctx.last_ack == (CLIENT_ISN + 1));
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_UNREACHABLE);

  test_teardown(&ctx);
}

/* ******************************************************* */

// Like a connection blocked by the integrator, which is created but never forwarded
static void test_unforwarded_conn_close_sends_no_rst() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  zdtun_conn_t *conn = lookup_client_conn(&ctx, 1);
  zdtun_conn_close(conn, CONN_STATUS_CLOSED);

  assert(ctx.num_rsts == 0);
  assert(ctx.num_closes == 1);

  test_teardown(&ctx);

  assert(ctx.num_rsts == 0);
  assert(ctx.num_closes == 1);
}

/* ******************************************************* */

static void test_unforwarded_conn_destroy_sends_no_rst() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  zdtun_conn_t *conn = lookup_client_conn(&ctx, 1);
  assert(zdtun_conn_get_status(conn) == CONN_STATUS_NEW);

  test_teardown(&ctx);

  assert(ctx.num_rsts == 0);
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_CLOSED);
}

/* ******************************************************* */

// Like PCAPdroid, which closes the connection when zdtun_forward fails
static void forward_with_socket_error(test_ctx_t *ctx, const char *buf, int len) {
  zdtun_pkt_t pkt;

  assert(zdtun_parse_pkt(ctx->tun, buf, len, &pkt) == 0);

  zdtun_conn_t *conn = zdtun_lookup(ctx->tun, &pkt.tuple, 1);
  assert(conn != NULL);

  force_socket_error = EMFILE;
  assert(zdtun_forward(conn, &pkt) != 0);
  force_socket_error = 0;

  assert(zdtun_conn_get_status(conn) == CONN_STATUS_SOCKET_ERROR);
  zdtun_conn_close(conn, CONN_STATUS_ERROR);
}

/* ******************************************************* */

static void test_tcp_socket_error_closes_conn() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  char *buf = alloc_syn(&ctx, 5, 5);
  forward_with_socket_error(&ctx, buf, IPV4_TCP_HEADERS_LEN);
  free(buf);

  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_SOCKET_ERROR);
  assert(ctx.num_rsts == 1);
  assert(ctx.last_ack == (CLIENT_ISN + 1));

  test_teardown(&ctx);

  assert(ctx.num_closes == 1);
  assert(ctx.num_rsts == 1);
}

/* ******************************************************* */

static void test_icmp_socket_error_closes_conn() {
  char buf[sizeof(struct iphdr) + sizeof(struct icmphdr)] __attribute__((aligned(4)));
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  int iphdr_len = client_iphdr(&ctx, buf, IPPROTO_ICMP, sizeof(struct icmphdr));
  struct icmphdr *icmp = (struct icmphdr*) (buf + iphdr_len);

  memset(icmp, 0, sizeof(*icmp));
  icmp->type = ICMP_ECHO;
  icmp->un.echo.id = htons(CLIENT_PORT);

  forward_with_socket_error(&ctx, buf, sizeof(buf));

  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_SOCKET_ERROR);

  test_teardown(&ctx);

  assert(ctx.num_closes == 1);
}

/* ******************************************************* */

static void server_send(test_ctx_t *ctx, int len) {
  assert(send(ctx->server_sock, stream, len, 0) == len);
}

/* ******************************************************* */

static void assert_connection_alive(test_ctx_t *ctx) {
  assert(ctx->num_server_fins == 0);
  assert(ctx->num_closes == 0);
}

/* ******************************************************* */

// Reopens the window, then expects the pending server data to be delivered
static void assert_data_flows_after_window_update(test_ctx_t *ctx, int total_len) {
  ctx->client_window = CLIENT_WINDOW;
  client_ack(ctx);

  while(ctx->rx_len < total_len) {
    process_events(ctx);
    client_ack(ctx);
  }

  assert_connection_alive(ctx);
  assert(client_received_stream(ctx, total_len));
}

/* ******************************************************* */

static void test_zero_window_ack_keeps_connection() {
  test_ctx_t ctx;
  test_setup_with_mss(&ctx, PAYLOAD_SIZE);

  server_send(&ctx, 2 * PAYLOAD_SIZE);

  ctx.client_window = 0;
  client_ack(&ctx);

  poll_events(&ctx);

  assert_connection_alive(&ctx);
  assert(ctx.rx_len == 0);
  assert(!zdtun_polls_reads(&ctx));

  assert_data_flows_after_window_update(&ctx, 2 * PAYLOAD_SIZE);

  // The server EOF must still be detected
  assert(shutdown(ctx.server_sock, SHUT_WR) == 0);
  process_events(&ctx);

  assert(ctx.num_server_fins == 1);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_window_filled_by_in_flight_keeps_connection() {
  test_ctx_t ctx;
  test_setup_with_mss(&ctx, PAYLOAD_SIZE);

  uint32_t first_ack = ctx.server_seq;

  server_send(&ctx, 2 * PAYLOAD_SIZE);
  process_events(&ctx);

  assert(ctx.rx_len == PAYLOAD_SIZE);

  ctx.client_window = PAYLOAD_SIZE;
  client_ack_up_to(&ctx, first_ack);

  poll_events(&ctx);

  assert_connection_alive(&ctx);
  assert(ctx.rx_len == PAYLOAD_SIZE);
  assert(!zdtun_polls_reads(&ctx));

  assert_data_flows_after_window_update(&ctx, 2 * PAYLOAD_SIZE);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_window_shrink_not_overrun() {
  test_ctx_t ctx;
  test_setup_with_mss(&ctx, PAYLOAD_SIZE);

  uint32_t first_ack = ctx.server_seq;

  server_send(&ctx, 3 * PAYLOAD_SIZE);
  process_events(&ctx);

  assert(ctx.rx_len == PAYLOAD_SIZE);

  // Smaller than the bytes in flight
  ctx.client_window = PAYLOAD_SIZE / 2;
  client_ack_up_to(&ctx, first_ack);

  poll_events(&ctx);

  assert_connection_alive(&ctx);
  assert(ctx.rx_len == PAYLOAD_SIZE);

  // Only the advertised window can be used
  client_ack(&ctx);
  poll_events(&ctx);
  poll_events(&ctx);

  assert_connection_alive(&ctx);
  assert(ctx.rx_len == (PAYLOAD_SIZE + (PAYLOAD_SIZE / 2)));

  assert_data_flows_after_window_update(&ctx, 3 * PAYLOAD_SIZE);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_zero_window_syn_keeps_connection() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  client_syn_with_window(&ctx, 0);

  // A loopback connect can either complete immediately or be in progress
  while(!ctx.syn_ack_received)
    process_events(&ctx);

  accept_server_sock(&ctx);
  server_send(&ctx, PAYLOAD_SIZE);

  poll_events(&ctx);

  assert_connection_alive(&ctx);
  assert(ctx.rx_len == 0);

  assert_data_flows_after_window_update(&ctx, PAYLOAD_SIZE);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The connect result must not be hidden by the readable event of the server data
static void test_zero_window_syn_connect_in_progress() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  force_connect_in_progress = 1;
  client_syn_with_window(&ctx, 0);
  assert(!ctx.syn_ack_received);

  accept_server_sock(&ctx);
  server_send(&ctx, PAYLOAD_SIZE);

  process_events(&ctx);

  assert(ctx.syn_ack_received);
  assert_connection_alive(&ctx);
  assert(!zdtun_polls_reads(&ctx));

  assert_data_flows_after_window_update(&ctx, PAYLOAD_SIZE);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The client can reduce the window after zdtun_fds has reported the socket as readable
static void test_stale_read_event_with_zero_window() {
  test_ctx_t ctx;
  fd_set rd_fds;
  fd_set wr_fds;
  int max_fd = 0;
  struct timeval timeout = {.tv_sec = IO_TIMEOUT_SEC};

  test_setup_with_mss(&ctx, PAYLOAD_SIZE);
  server_send(&ctx, PAYLOAD_SIZE);

  zdtun_fds(ctx.tun, &max_fd, &rd_fds, &wr_fds);
  assert(select(max_fd + 1, &rd_fds, &wr_fds, NULL, &timeout) == 1);

  ctx.client_window = 0;
  client_ack(&ctx);

  zdtun_handle_fd(ctx.tun, &rd_fds, &wr_fds);

  assert_connection_alive(&ctx);
  assert(ctx.rx_len == 0);

  assert_data_flows_after_window_update(&ctx, PAYLOAD_SIZE);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_zero_window_upload_delivered() {
  test_ctx_t ctx;
  test_setup_with_mss(&ctx, PAYLOAD_SIZE);
  server_send(&ctx, PAYLOAD_SIZE);

  ctx.client_window = 0;
  client_send(&ctx, TH_ACK | TH_PUSH, stream, PAYLOAD_SIZE);

  process_events(&ctx);

  assert_connection_alive(&ctx);
  assert(ctx.rx_len == 0);

  assert(server_received_stream(&ctx, PAYLOAD_SIZE));

  assert_data_flows_after_window_update(&ctx, PAYLOAD_SIZE);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The SOCKS5 handshake is not delivered to the client, so its window does not apply
static void test_zero_window_syn_socks5_handshake() {
  test_ctx_t ctx;
  zdtun_ip_t proxy_ip = {0};
  char rx[16];
  const char srv_choice[] = {5, 0};
  const char connect_reply[SOCKS5_REQ_LEN] = {5, 0, 0, 1};

  test_init(&ctx, on_send_client);

  proxy_ip.ip4 = inet_addr(SERVER_IP);
  zdtun_proxy_t *proxy = zdtun_add_socks5_proxy(ctx.tun, &proxy_ip, htons(ctx.server_port), 4);
  zdtun_conn_set_proxy(lookup_client_conn(&ctx, 1), proxy, 0);

  client_syn_with_window(&ctx, 0);
  accept_server_sock(&ctx);

  // Completes the connect, if in progress
  poll_events(&ctx);

  assert(recv(ctx.server_sock, rx, sizeof(rx), 0) == 3);
  assert(send(ctx.server_sock, srv_choice, sizeof(srv_choice), 0) == sizeof(srv_choice));
  process_events(&ctx);

  assert(recv(ctx.server_sock, rx, sizeof(rx), 0) == SOCKS5_REQ_LEN);
  assert(send(ctx.server_sock, connect_reply, sizeof(connect_reply), 0) == sizeof(connect_reply));
  process_events(&ctx);

  assert(ctx.syn_ack_received);
  assert_connection_alive(&ctx);
  assert(!zdtun_polls_reads(&ctx));

  server_send(&ctx, PAYLOAD_SIZE);
  poll_events(&ctx);

  assert_connection_alive(&ctx);
  assert(ctx.rx_len == 0);

  assert_data_flows_after_window_update(&ctx, PAYLOAD_SIZE);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The server data in the same segment of the proxy reply must reach the client
static void test_socks5_data_after_reply() {
  const char srv_choice[] = {5, 0};
  const char banner[] = "SSH-2.0\r\n";
  int banner_len = sizeof(banner) - 1;

  // the size of the first segment: whole reply, split before and inside the BND address
  const int first_len[] = {0, 4, 6};

  // IPv4 and IPv6 BND address
  for(int i = 0; i < 6; i++) {
    test_ctx_t ctx;
    zdtun_ip_t proxy_ip = {0};
    char rx[16];
    char reply[64] = {5, 0, 0, (i < 3) ? 1 : 4};
    int bnd_len = ((i < 3) ? 4 : 16) + 2;
    int reply_len = 4 + bnd_len + banner_len;
    int first = first_len[i % 3];

    memcpy(reply + 4 + bnd_len, banner, banner_len);

    test_init(&ctx, on_send_client);

    proxy_ip.ip4 = inet_addr(SERVER_IP);
    zdtun_proxy_t *proxy = zdtun_add_socks5_proxy(ctx.tun, &proxy_ip, htons(ctx.server_port), 4);
    zdtun_conn_set_proxy(lookup_client_conn(&ctx, 1), proxy, 0);

    client_syn_with_window(&ctx, CLIENT_WINDOW);
    accept_server_sock(&ctx);

    // Completes the connect, if in progress
    poll_events(&ctx);

    assert(recv(ctx.server_sock, rx, sizeof(rx), 0) == 3);
    assert(send(ctx.server_sock, srv_choice, sizeof(srv_choice), 0) == sizeof(srv_choice));
    process_events(&ctx);
    assert(recv(ctx.server_sock, rx, sizeof(rx), 0) == SOCKS5_REQ_LEN);

    if(first > 0) {
      assert(send(ctx.server_sock, reply, first, 0) == first);
      process_events(&ctx);
      assert(!ctx.syn_ack_received);
    }

    assert(send(ctx.server_sock, reply + first, reply_len - first, 0) == (reply_len - first));
    process_events(&ctx);
    assert(ctx.syn_ack_received);
    assert(ctx.rx_len == 0);

    client_ack(&ctx);
    process_events(&ctx);
    assert(ctx.rx_len == banner_len);
    assert(memcmp(client_rx, banner, banner_len) == 0);

    test_teardown(&ctx);
  }
}

/* ******************************************************* */

// The client is still waiting for the SYN+ACK, so it only accepts a RST
static void test_socks5_server_close_during_handshake() {
  test_ctx_t ctx;
  zdtun_ip_t proxy_ip = {0};
  char rx[16];

  test_init(&ctx, on_send_client);

  proxy_ip.ip4 = inet_addr(SERVER_IP);
  zdtun_proxy_t *proxy = zdtun_add_socks5_proxy(ctx.tun, &proxy_ip, htons(ctx.server_port), 4);
  zdtun_conn_set_proxy(lookup_client_conn(&ctx, 1), proxy, 0);

  client_syn_with_window(&ctx, CLIENT_WINDOW);
  accept_server_sock(&ctx);

  // Completes the connect, if in progress
  poll_events(&ctx);

  assert(recv(ctx.server_sock, rx, sizeof(rx), 0) == 3);
  close_server_socket(&ctx);

  assert(!ctx.syn_ack_received);
  assert(ctx.num_rsts == 1);
  assert(ctx.last_ack == (CLIENT_ISN + 1));
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_PROXY_ERROR);

  test_teardown(&ctx);
}

/* ******************************************************* */

// Sends a SYN with the Window Scale option, then waits for the SYN+ACK
static void connect_with_window_scale(test_ctx_t *ctx, uint16_t window, uint8_t scale) {
  uint8_t opts[] = {
    TCP_OPT_MSS, TCP_OPT_MSS_LEN, 0xFF, 0xFF,
    TCP_OPT_NOP, TCP_OPT_WSCALE, TCP_OPT_WSCALE_LEN, scale,
  };

  ctx->client_seq = CLIENT_ISN;
  ctx->client_window = window;
  client_send_opts(ctx, TH_SYN, opts, sizeof(opts), NULL, 0);

  while(!ctx->syn_ack_received)
    process_events(ctx);

  accept_server_sock(ctx);
}

/* ******************************************************* */

static void test_large_window_scale_clamped() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  connect_with_window_scale(&ctx, 1, 200);

  // The scale advertised by zdtun is independent, it only has to be valid
  assert((ctx.syn_ack_wscale >= 0) && (ctx.syn_ack_wscale <= MAX_WINDOW_SCALE));

  // The client window must be interpreted with a shift of 14 (RFC 7323 2.3)
  client_ack(&ctx);
  server_send(&ctx, 20 * PAYLOAD_SIZE);

  for(int i = 0; i < 32; i++)
    poll_events(&ctx);

  assert_connection_alive(&ctx);
  assert(ctx.rx_len == (1 << MAX_WINDOW_SCALE));

  assert_data_flows_after_window_update(&ctx, 20 * PAYLOAD_SIZE);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_syn_ack_window_not_scaled() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  connect_with_window_scale(&ctx, CLIENT_WINDOW, 7);
  assert(ctx.syn_ack_wscale == 7);

  // Nothing has been sent yet, so the whole send buffer is available
  int sndbuf = 0;
  socklen_t len = sizeof(sndbuf);

  assert(getsockopt(ctx.zdtun_sock, SOL_SOCKET, SO_SNDBUF, &sndbuf, &len) == 0);
  assert(ctx.syn_ack_window == ((sndbuf < 0xFFFF) ? sndbuf : 0xFFFF));

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_window_scale_not_sent_unsolicited() {
  test_ctx_t ctx;
  test_setup_with_mss(&ctx, PAYLOAD_SIZE);

  assert(ctx.syn_ack_wscale == -1);

  transfer_stream(&ctx, PAYLOAD_SIZE);
  assert(client_received_stream(&ctx, PAYLOAD_SIZE));

  test_teardown(&ctx);
}

/* ******************************************************* */

// Waits for the socket to become readable, so that the server data or EOF is
// already there when zdtun handles the connect completion
static void select_when_readable(test_ctx_t *ctx, fd_set *rd_fds, fd_set *wr_fds) {
  int max_fd = 0;
  struct timeval timeout = {.tv_sec = IO_TIMEOUT_SEC};

  zdtun_fds(ctx->tun, &max_fd, rd_fds, wr_fds);
  assert(select(max_fd + 1, rd_fds, NULL, NULL, &timeout) == 1);

  zdtun_fds(ctx->tun, &max_fd, rd_fds, wr_fds);
  assert(select(max_fd + 1, rd_fds, wr_fds, NULL, &timeout) == 2);
}

/* ******************************************************* */

static void process_events_when_readable(test_ctx_t *ctx) {
  fd_set rd_fds;
  fd_set wr_fds;

  select_when_readable(ctx, &rd_fds, &wr_fds);
  zdtun_handle_fd(ctx->tun, &rd_fds, &wr_fds);
}

/* ******************************************************* */

static void connect_in_progress(test_ctx_t *ctx) {
  force_connect_in_progress = 1;
  client_syn_with_window(ctx, CLIENT_WINDOW);
  assert(!ctx->syn_ack_received);

  accept_server_sock(ctx);
}

/* ******************************************************* */

static void test_server_data_before_connect_handled() {
  test_ctx_t ctx;

  test_init(&ctx, on_send_client);
  connect_in_progress(&ctx);
  server_send(&ctx, PAYLOAD_SIZE);

  process_events_when_readable(&ctx);

  assert(ctx.syn_ack_received);
  client_ack(&ctx);

  while(ctx.rx_len < PAYLOAD_SIZE) {
    process_events(&ctx);
    client_ack(&ctx);
  }

  assert_connection_alive(&ctx);
  assert(client_received_stream(&ctx, PAYLOAD_SIZE));
  assert(ctx.last_ack == ctx.client_seq);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_server_eof_before_connect_handled() {
  test_ctx_t ctx;

  test_init(&ctx, on_send_client);
  connect_in_progress(&ctx);

  close(ctx.server_sock);
  ctx.server_sock = -1;

  process_events_when_readable(&ctx);

  assert(ctx.syn_ack_received);
  client_ack(&ctx);

  while(ctx.num_server_fins == 0)
    process_events(&ctx);

  assert(ctx.num_server_fins == 1);
  assert(ctx.rx_len == 0);
  assert(ctx.num_rsts == 0);
  assert(ctx.num_closes == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_server_reset_before_connect_handled() {
  test_ctx_t ctx;
  struct linger linger = {.l_onoff = 1, .l_linger = 0};

  test_init(&ctx, on_send_client);
  connect_in_progress(&ctx);

  zdtun_conn_t *conn = lookup_client_conn(&ctx, 0);

  assert(setsockopt(ctx.server_sock, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == 0);
  close(ctx.server_sock);
  ctx.server_sock = -1;

  process_events_when_readable(&ctx);

  assert(!ctx.syn_ack_received);
  assert(ctx.num_rsts == 1);
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_RESET);
  assert(zdtun_conn_get_error(conn) == ECONNRESET);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The data is queued until the client ACKs the SYN+ACK (RFC 9293 3.10.2)
static void test_server_data_queued_until_handshake_ack() {
  test_ctx_t ctx;
  test_init(&ctx, on_send_client);

  connect_with_window_scale(&ctx, CLIENT_WINDOW, 7);
  server_send(&ctx, 5 * PAYLOAD_SIZE);

  poll_events(&ctx);
  poll_events(&ctx);

  assert_connection_alive(&ctx);
  assert(ctx.rx_len == 0);
  assert(!zdtun_polls_reads(&ctx));

  assert_data_flows_after_window_update(&ctx, 5 * PAYLOAD_SIZE);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The read event reported with the connect completion must not deliver the data
static void test_stale_read_event_before_handshake_ack() {
  test_ctx_t ctx;
  fd_set rd_fds;
  fd_set wr_fds;

  test_init(&ctx, on_send_client);
  connect_in_progress(&ctx);
  server_send(&ctx, PAYLOAD_SIZE);

  select_when_readable(&ctx, &rd_fds, &wr_fds);
  zdtun_handle_fd(ctx.tun, &rd_fds, &wr_fds);
  assert(ctx.syn_ack_received);

  FD_ZERO(&wr_fds);
  zdtun_handle_fd(ctx.tun, &rd_fds, &wr_fds);

  assert_connection_alive(&ctx);
  assert(ctx.rx_len == 0);

  assert_data_flows_after_window_update(&ctx, PAYLOAD_SIZE);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void client_retransmit(test_ctx_t *ctx, uint8_t flags, uint32_t seq, const char *data, int len) {
  uint32_t client_seq = ctx->client_seq;

  ctx->client_seq = seq;
  client_send(ctx, flags, data, len);

  if(!(flags & TH_FIN))
    ctx->client_seq = client_seq;
}

/* ******************************************************* */

static void test_retransmitted_byte_delivered_once() {
  test_ctx_t ctx;
  char rx[PAYLOAD_SIZE];

  test_setup_with_mss(&ctx, PAYLOAD_SIZE);

  uint32_t data_seq = ctx.client_seq;

  client_send(&ctx, TH_ACK | TH_PUSH, stream, 1);
  process_events(&ctx);

  assert(ctx.last_ack == ctx.client_seq);

  client_retransmit(&ctx, TH_ACK | TH_PUSH, data_seq, stream, 1);

  assert(ctx.last_ack == ctx.client_seq);

  client_send(&ctx, TH_ACK | TH_PUSH, stream + 1, PAYLOAD_SIZE - 1);
  process_events(&ctx);

  assert(ctx.last_ack == ctx.client_seq);

  assert(server_received_stream(&ctx, PAYLOAD_SIZE));
  assert(recv(ctx.server_sock, rx, sizeof(rx), MSG_DONTWAIT) < 0);

  assert_connection_alive(&ctx);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The FIN is new, while the byte is a retransmission
static void test_retransmitted_byte_with_fin_delivered_once() {
  test_ctx_t ctx;
  char rx[2];

  test_setup_with_mss(&ctx, PAYLOAD_SIZE);

  uint32_t data_seq = ctx.client_seq;

  client_send(&ctx, TH_ACK | TH_PUSH, stream, 1);
  process_events(&ctx);

  client_retransmit(&ctx, TH_FIN | TH_ACK | TH_PUSH, data_seq, stream, 1);

  assert(ctx.client_seq == (data_seq + 2));
  assert(ctx.last_ack == ctx.client_seq);

  assert(recv(ctx.server_sock, rx, sizeof(rx), MSG_WAITALL) == 1);
  assert(rx[0] == stream[0]);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_retransmitted_byte_delivered_once_after_server_eof() {
  test_ctx_t ctx;

  test_setup_with_mss(&ctx, PAYLOAD_SIZE);

  // The server half closes the connection, but keeps reading
  assert(shutdown(ctx.server_sock, SHUT_WR) == 0);
  process_events(&ctx);

  assert(ctx.num_server_fins == 1);

  uint32_t data_seq = ctx.client_seq;

  client_send(&ctx, TH_ACK | TH_PUSH, stream, 1);
  process_events(&ctx);

  assert(ctx.last_ack == ctx.client_seq);

  client_retransmit(&ctx, TH_ACK | TH_PUSH, data_seq, stream, 1);

  assert(ctx.last_ack == ctx.client_seq);

  client_send(&ctx, TH_ACK | TH_PUSH, stream + 1, PAYLOAD_SIZE - 1);
  process_events(&ctx);

  assert(ctx.last_ack == ctx.client_seq);
  assert(ctx.num_closes == 0);
  assert(server_received_stream(&ctx, PAYLOAD_SIZE));

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_init_ipv6(test_ctx_t *ctx) {
  test_init(ctx, on_send_client);

  ctx->ipver = 6;
  assert(inet_pton(AF_INET6, CLIENT_IP6, &ctx->client_ip.ip6) == 1);
  assert(inet_pton(AF_INET6, SERVER_IP6, &ctx->server_ip.ip6) == 1);
}

/* ******************************************************* */

static zdtun_conn_t* create_client_conn(test_ctx_t *ctx, uint8_t ipproto) {
  zdtun_5tuple_t tuple;

  memset(&tuple, 0, sizeof(tuple));
  tuple.src_ip = ctx->client_ip;
  tuple.dst_ip = ctx->server_ip;
  tuple.src_port = htons(CLIENT_PORT);
  tuple.dst_port = htons(ctx->server_port);
  tuple.ipver = ctx->ipver;
  tuple.ipproto = ipproto;

  zdtun_conn_t *conn = zdtun_lookup(ctx->tun, &tuple, 1);
  assert(conn != NULL);

  return conn;
}

/* ******************************************************* */

static void dnat_to_ipv4_server(test_ctx_t *ctx, uint8_t ipproto) {
  zdtun_ip_t server_ip = {0};

  server_ip.ip4 = inet_addr(SERVER_IP);
  zdtun_conn_dnat(create_client_conn(ctx, ipproto), &server_ip, htons(ctx->server_port), 4);
}

/* ******************************************************* */

static void assert_upload_delivered(test_ctx_t *ctx) {
  client_send(ctx, TH_ACK | TH_PUSH, stream, PAYLOAD_SIZE);
  process_events(ctx);

  assert(ctx->last_ack == ctx->client_seq);
  assert(server_received_stream(ctx, PAYLOAD_SIZE));
}

/* ******************************************************* */

static void test_ipv6_client_tcp_dnat_to_ipv4() {
  test_ctx_t ctx;

  test_init_ipv6(&ctx);
  dnat_to_ipv4_server(&ctx, IPPROTO_TCP);
  test_connect_with_mss(&ctx, 65535);

  transfer_stream(&ctx, STREAM_SIZE);

  assert(ctx.max_pkt_len <= DEFAULT_MTU);
  assert(client_received_stream(&ctx, STREAM_SIZE));

  assert_upload_delivered(&ctx);
  assert_connection_alive(&ctx);

  test_teardown(&ctx);
}

/* ******************************************************* */

static int open_udp_socket(uint16_t *port) {
  struct sockaddr_in addr = {0};
  socklen_t addr_len = sizeof(addr);

  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = inet_addr(SERVER_IP);

  int sock = socket(AF_INET, SOCK_DGRAM, 0);
  assert(sock >= 0);

  set_recv_timeout(sock);

  assert(bind(sock, (struct sockaddr*) &addr, sizeof(addr)) == 0);
  assert(getsockname(sock, (struct sockaddr*) &addr, &addr_len) == 0);

  *port = ntohs(addr.sin_port);
  return sock;
}

/* ******************************************************* */

static void open_udp_server(test_ctx_t *ctx) {
  ctx->server_sock = open_udp_socket(&ctx->server_port);
}

/* ******************************************************* */

static void client_send_udp(test_ctx_t *ctx, const char *data, int len) {
  static char buf[sizeof(struct ipv6_hdr) + sizeof(struct udphdr) + PAYLOAD_SIZE] __attribute__((aligned(4)));
  int l4_len = sizeof(struct udphdr) + len;

  assert(len <= PAYLOAD_SIZE);

  int iphdr_len = client_iphdr(ctx, buf, IPPROTO_UDP, l4_len);
  struct udphdr *udp = (struct udphdr*) (buf + iphdr_len);

  udp->uh_sport = htons(CLIENT_PORT);
  udp->uh_dport = htons(ctx->server_port);
  udp->uh_ulen = htons(l4_len);
  udp->uh_sum = 0;

  memcpy(buf + iphdr_len + sizeof(struct udphdr), data, len);

  assert(zdtun_easy_forward(ctx->tun, buf, iphdr_len + l4_len) != NULL);
}

/* ******************************************************* */

static void test_ipv6_client_udp_dnat_to_ipv4() {
  test_ctx_t ctx;
  char rx[PAYLOAD_SIZE];
  struct sockaddr_in addr;
  socklen_t addr_len = sizeof(addr);

  test_init_ipv6(&ctx);
  open_udp_server(&ctx);
  dnat_to_ipv4_server(&ctx, IPPROTO_UDP);

  client_send_udp(&ctx, stream, PAYLOAD_SIZE);

  assert(recvfrom(ctx.server_sock, rx, sizeof(rx), 0, (struct sockaddr*) &addr, &addr_len) == PAYLOAD_SIZE);
  assert(memcmp(rx, stream, PAYLOAD_SIZE) == 0);

  assert(sendto(ctx.server_sock, stream, PAYLOAD_SIZE, 0, (struct sockaddr*) &addr, addr_len) == PAYLOAD_SIZE);
  process_events(&ctx);

  assert(client_received_stream(&ctx, PAYLOAD_SIZE));
  assert(ctx.num_closes == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

// Returns a payload word which makes the checksum of the UDP reply 0
static uint16_t zero_udp_checksum_word(test_ctx_t *ctx) {
  uint16_t l4_len = sizeof(struct udphdr) + 2;
  uint8_t pseudo[4] = {0, IPPROTO_UDP, l4_len >> 8, l4_len & 0xFF};
  uint8_t udp[8] = {ctx->server_port >> 8, ctx->server_port & 0xFF,
          CLIENT_PORT >> 8, CLIENT_PORT & 0xFF, l4_len >> 8, l4_len & 0xFF, 0, 0};
  uint32_t sum = 0;

  sum = checksum_add(sum, &ctx->server_ip.ip6, 16);
  sum = checksum_add(sum, &ctx->client_ip.ip6, 16);
  sum = checksum_add(sum, pseudo, sizeof(pseudo));
  sum = checksum_add(sum, udp, sizeof(udp));

  while(sum >> 16)
    sum = (sum & 0xFFFF) + (sum >> 16);

  return 0xFFFF - sum;
}

/* ******************************************************* */

static void test_ipv6_udp_zero_checksum_not_sent() {
  test_ctx_t ctx;
  char rx[PAYLOAD_SIZE];
  struct sockaddr_in addr;
  socklen_t addr_len = sizeof(addr);

  test_init_ipv6(&ctx);
  open_udp_server(&ctx);
  dnat_to_ipv4_server(&ctx, IPPROTO_UDP);

  client_send_udp(&ctx, stream, PAYLOAD_SIZE);
  assert(recvfrom(ctx.server_sock, rx, sizeof(rx), 0, (struct sockaddr*) &addr, &addr_len) == PAYLOAD_SIZE);

  uint16_t word = zero_udp_checksum_word(&ctx);
  uint8_t payload[2] = {word >> 8, word & 0xFF};

  assert(sendto(ctx.server_sock, payload, sizeof(payload), 0, (struct sockaddr*) &addr, addr_len) == sizeof(payload));
  process_events(&ctx);

  assert(ctx.rx_len == sizeof(payload));
  assert(memcmp(client_rx, payload, sizeof(payload)) == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void assert_udp_to_scoped_addr_dropped(const char *dst_ip) {
  test_ctx_t ctx;

  test_init_ipv6(&ctx);
  assert(inet_pton(AF_INET6, dst_ip, &ctx.server_ip.ip6) == 1);
  ctx.server_port = 5353;

  // the closed connection is replaced by a new one on the next packet
  for(int i = 1; i <= 2; i++) {
    client_send_udp(&ctx, stream, PAYLOAD_SIZE);
    assert(ctx.num_closes == i);
    assert(ctx.close_status == CONN_STATUS_UNREACHABLE);
  }

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_ipv6_udp_to_scoped_addr_dropped() {
  assert_udp_to_scoped_addr_dropped("ff02::fb");
  assert_udp_to_scoped_addr_dropped("ff01::1");
  assert_udp_to_scoped_addr_dropped("fe80::1");
}

/* ******************************************************* */

static void test_ipv6_client_ipv4_socks5_proxy() {
  test_ctx_t ctx;
  zdtun_ip_t proxy_ip = {0};
  uint8_t rx[32];
  const char srv_choice[] = {5, 0};
  const char connect_reply[SOCKS5_REQ_LEN] = {5, 0, 0, 1};

  test_init_ipv6(&ctx);

  proxy_ip.ip4 = inet_addr(SERVER_IP);
  zdtun_proxy_t *proxy = zdtun_add_socks5_proxy(ctx.tun, &proxy_ip, htons(ctx.server_port), 4);
  zdtun_conn_set_proxy(create_client_conn(&ctx, IPPROTO_TCP), proxy, 0);

  client_syn_with_window(&ctx, CLIENT_WINDOW);
  accept_server_sock(&ctx);

  // Completes the connect, if in progress
  poll_events(&ctx);

  assert(recv(ctx.server_sock, rx, sizeof(rx), 0) == 3);
  assert(send(ctx.server_sock, srv_choice, sizeof(srv_choice), 0) == sizeof(srv_choice));
  process_events(&ctx);

  // The proxy must connect to the original IPv6 destination
  assert(recv(ctx.server_sock, rx, sizeof(rx), 0) == SOCKS5_REQ6_LEN);
  assert(rx[3] == 4);
  assert(memcmp(rx + 4, &ctx.server_ip.ip6, 16) == 0);
  assert(((rx[20] << 8) | rx[21]) == ctx.server_port);

  assert(send(ctx.server_sock, connect_reply, sizeof(connect_reply), 0) == sizeof(connect_reply));
  process_events(&ctx);

  assert(ctx.syn_ack_received);
  client_ack(&ctx);

  transfer_stream(&ctx, STREAM_SIZE);

  assert(ctx.max_pkt_len <= DEFAULT_MTU);
  assert(client_received_stream(&ctx, STREAM_SIZE));

  assert_upload_delivered(&ctx);
  assert_connection_alive(&ctx);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The listening socket acts as the SOCKS5 proxy
static void socks5_udp_proxy(test_ctx_t *ctx) {
  zdtun_ip_t proxy_ip = {0};

  proxy_ip.ip4 = inet_addr(SERVER_IP);
  zdtun_proxy_t *proxy = zdtun_add_socks5_proxy(ctx->tun, &proxy_ip, htons(ctx->server_port), 4);
  zdtun_conn_set_proxy(create_client_conn(ctx, IPPROTO_UDP), proxy, 0);
}

/* ******************************************************* */

static void test_socks5_udp_to_scoped_addr_dropped() {
  test_ctx_t ctx;

  test_init_ipv6(&ctx);
  assert(inet_pton(AF_INET6, "fe80::1", &ctx.server_ip.ip6) == 1);

  // the closed connection is replaced by a new one on the next packet
  for(int i = 1; i <= 2; i++) {
    socks5_udp_proxy(&ctx);
    client_send_udp(&ctx, stream, PAYLOAD_SIZE);
    assert(ctx.num_closes == i);
    assert(ctx.close_status == CONN_STATUS_UNREACHABLE);
  }

  test_teardown(&ctx);
}

/* ******************************************************* */

// Accepts the SOCKS5 connection and replies to the UDP ASSOCIATE with the
// given status and relay address
static void socks5_udp_handshake(test_ctx_t *ctx, uint8_t status, const char *bnd_ip,
        uint16_t relay_port, uint8_t split_reply) {
  uint8_t rx[32];
  const char srv_choice[] = {5, 0};
  uint8_t reply[SOCKS5_REQ_LEN] = {5, status, 0, 1};
  const uint8_t any_addr[6] = {0};
  uint32_t bnd = inet_addr(bnd_ip);

  accept_server_sock(ctx);

  // Completes the connect, if in progress
  poll_events(ctx);

  assert(recv(ctx->server_sock, rx, sizeof(rx), 0) == 3);
  assert(send(ctx->server_sock, srv_choice, sizeof(srv_choice), 0) == sizeof(srv_choice));
  process_events(ctx);

  // The client address is not known in advance
  assert(recv(ctx->server_sock, rx, sizeof(rx), 0) == SOCKS5_REQ_LEN);
  assert((rx[0] == 5) && (rx[1] == 3) && (rx[3] == 1));
  assert(memcmp(rx + 4, any_addr, sizeof(any_addr)) == 0);

  memcpy(reply + 4, &bnd, 4);
  reply[8] = relay_port >> 8;
  reply[9] = relay_port & 0xFF;

  if(split_reply) {
    // some proxies send the BND address separately
    assert(send(ctx->server_sock, reply, 4, 0) == 4);
    process_events(ctx);

    assert(send(ctx->server_sock, reply + 4, sizeof(reply) - 4, 0) == sizeof(reply) - 4);
  } else
    assert(send(ctx->server_sock, reply, sizeof(reply), 0) == sizeof(reply));

  process_events(ctx);
}

/* ******************************************************* */

// Checks that the relay received the data, with a header addressed to dst_ip and dst_port
static void relay_recv_dst(int relay_sock, struct sockaddr_in *from, uint8_t ipver,
        const zdtun_ip_t *dst_ip, uint16_t dst_port, const char *data, int len) {
  uint8_t rx[SOCKS5_UDP_HDR6_LEN + PAYLOAD_SIZE];
  socklen_t from_len = sizeof(*from);
  int ip_len = (ipver == 4) ? 4 : 16;
  int hdr_len = (ipver == 4) ? SOCKS5_UDP_HDR_LEN : SOCKS5_UDP_HDR6_LEN;

  assert(recvfrom(relay_sock, rx, sizeof(rx), 0, (struct sockaddr*) from, &from_len) == (hdr_len + len));

  assert((rx[0] == 0) && (rx[1] == 0) && (rx[2] == 0));
  assert(rx[3] == ((ipver == 4) ? 1 : 4));
  assert(memcmp(rx + 4, dst_ip, ip_len) == 0);
  assert(((rx[hdr_len - 2] << 8) | rx[hdr_len - 1]) == dst_port);
  assert(memcmp(rx + hdr_len, data, len) == 0);
}

/* ******************************************************* */

static void relay_recv(test_ctx_t *ctx, int relay_sock, struct sockaddr_in *from,
        const char *data, int len) {
  relay_recv_dst(relay_sock, from, ctx->ipver, &ctx->server_ip, ctx->server_port, data, len);
}

/* ******************************************************* */

// Sends the data from the relay to zdtun, with a header from src_ip and src_port
static void relay_send_src(int relay_sock, const struct sockaddr_in *to, uint8_t frag,
        uint8_t ipver, const zdtun_ip_t *src_ip, uint16_t src_port, const char *data, int len) {
  uint8_t tx[SOCKS5_UDP_HDR6_LEN + PAYLOAD_SIZE] = {0};
  int ip_len = (ipver == 4) ? 4 : 16;
  int hdr_len = (ipver == 4) ? SOCKS5_UDP_HDR_LEN : SOCKS5_UDP_HDR6_LEN;

  tx[2] = frag;
  tx[3] = (ipver == 4) ? 1 : 4;
  memcpy(tx + 4, src_ip, ip_len);
  tx[hdr_len - 2] = src_port >> 8;
  tx[hdr_len - 1] = src_port & 0xFF;
  memcpy(tx + hdr_len, data, len);

  assert(sendto(relay_sock, tx, hdr_len + len, 0, (const struct sockaddr*) to, sizeof(*to)) == (hdr_len + len));
}

/* ******************************************************* */

// Sends the data from the relay to zdtun, as if it was sent by the server
static void relay_send(test_ctx_t *ctx, int relay_sock, const struct sockaddr_in *to,
        uint8_t frag, const char *data, int len) {
  relay_send_src(relay_sock, to, frag, ctx->ipver, &ctx->server_ip, ctx->server_port, data, len);
}

/* ******************************************************* */

// Checks that the datagrams flow via the proxy, whose relay has the bnd_ip BND address
// This works by simulating a SOCKS5 server
static void assert_socks5_udp_works(test_ctx_t *ctx, const char *bnd_ip, uint8_t split_reply) {
  struct sockaddr_in zdtun_addr;
  uint16_t relay_port;
  int relay_sock = open_udp_socket(&relay_port);

  socks5_udp_proxy(ctx);

  // Queued until the association is established
  client_send_udp(ctx, stream, 100);
  client_send_udp(ctx, stream + 100, 200);

  // Simulate a SOCKS5 server handshake
  socks5_udp_handshake(ctx, 0, bnd_ip, relay_port, split_reply);

  relay_recv(ctx, relay_sock, &zdtun_addr, stream, 100);
  relay_recv(ctx, relay_sock, &zdtun_addr, stream + 100, 200);

  client_send_udp(ctx, stream + 300, 300);
  relay_recv(ctx, relay_sock, &zdtun_addr, stream + 300, 300);

  relay_send(ctx, relay_sock, &zdtun_addr, 0, stream, PAYLOAD_SIZE);
  process_events(ctx);

  assert(client_received_stream(ctx, PAYLOAD_SIZE));
  assert(ctx->num_closes == 0);

  close(relay_sock);
}

/* ******************************************************* */

static void test_socks5_udp_associate() {
  test_ctx_t ctx;

  test_init(&ctx, on_send_client);
  assert_socks5_udp_works(&ctx, SERVER_IP, 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

// An unspecified BND.ADDR means that the relay has the address of the SOCKS5 proxy
static void test_socks5_udp_split_reply_unspecified_bnd() {
  test_ctx_t ctx;

  test_init(&ctx, on_send_client);
  assert_socks5_udp_works(&ctx, "0.0.0.0", 1);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_ipv6_client_ipv4_socks5_udp() {
  test_ctx_t ctx;

  test_init_ipv6(&ctx);
  assert_socks5_udp_works(&ctx, SERVER_IP, 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_socks5_udp_associate_refused() {
  test_ctx_t ctx;

  test_init(&ctx, on_send_client);
  socks5_udp_proxy(&ctx);

  client_send_udp(&ctx, stream, PAYLOAD_SIZE);
  socks5_udp_handshake(&ctx, SOCKS5_CMD_NOT_SUPPORTED, SERVER_IP, 0, 0);

  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_PROXY_ERROR);
  assert(ctx.rx_len == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The UDP association terminates with the TCP control connection (RFC 1928 7)
static void test_socks5_udp_closed_with_tcp_connection() {
  test_ctx_t ctx;
  struct sockaddr_in zdtun_addr;
  uint16_t relay_port;
  int relay_sock = open_udp_socket(&relay_port);

  test_init(&ctx, on_send_client);
  socks5_udp_proxy(&ctx);

  client_send_udp(&ctx, stream, PAYLOAD_SIZE);
  socks5_udp_handshake(&ctx, 0, SERVER_IP, relay_port, 0);
  relay_recv(&ctx, relay_sock, &zdtun_addr, stream, PAYLOAD_SIZE);

  close_server_socket(&ctx);

  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_CLOSED);

  close(relay_sock);
  test_teardown(&ctx);
}

/* ******************************************************* */

// Fragments from the relay are not supported by zdtun, so they must be dropped (RFC 1928)
static void test_socks5_udp_fragment_dropped() {
  test_ctx_t ctx;
  struct sockaddr_in zdtun_addr;
  uint16_t relay_port;
  int relay_sock = open_udp_socket(&relay_port);

  test_init(&ctx, on_send_client);
  socks5_udp_proxy(&ctx);

  client_send_udp(&ctx, stream, PAYLOAD_SIZE);
  socks5_udp_handshake(&ctx, 0, SERVER_IP, relay_port, 0);
  relay_recv(&ctx, relay_sock, &zdtun_addr, stream, PAYLOAD_SIZE);

  relay_send(&ctx, relay_sock, &zdtun_addr, 1 /* fragment */, stream + PAYLOAD_SIZE, PAYLOAD_SIZE);
  process_events(&ctx);

  assert(ctx.rx_len == 0);
  assert(ctx.num_closes == 0);

  relay_send(&ctx, relay_sock, &zdtun_addr, 0, stream, PAYLOAD_SIZE);
  process_events(&ctx);

  assert(client_received_stream(&ctx, PAYLOAD_SIZE));

  close(relay_sock);
  test_teardown(&ctx);
}

/* ******************************************************* */

// A relay may forward the datagrams of any remote host, which must not be
// delivered to the client as sent by the server
static void test_socks5_udp_unexpected_source_dropped() {
  test_ctx_t ctx;
  struct sockaddr_in zdtun_addr;
  zdtun_ip_t other_ip = {0};
  uint16_t relay_port;
  int relay_sock = open_udp_socket(&relay_port);

  test_init(&ctx, on_send_client);
  socks5_udp_proxy(&ctx);

  client_send_udp(&ctx, stream, PAYLOAD_SIZE);
  socks5_udp_handshake(&ctx, 0, SERVER_IP, relay_port, 0);
  relay_recv(&ctx, relay_sock, &zdtun_addr, stream, PAYLOAD_SIZE);

  other_ip.ip4 = inet_addr(DNAT_IP);
  relay_send_src(relay_sock, &zdtun_addr, 0, 4, &other_ip, ctx.server_port, stream, PAYLOAD_SIZE);
  process_events(&ctx);

  relay_send_src(relay_sock, &zdtun_addr, 0, 4, &ctx.server_ip, ctx.server_port + 1, stream, PAYLOAD_SIZE);
  process_events(&ctx);

  assert(ctx.rx_len == 0);
  assert(ctx.num_closes == 0);

  relay_send(&ctx, relay_sock, &zdtun_addr, 0, stream, PAYLOAD_SIZE);
  process_events(&ctx);

  assert(client_received_stream(&ctx, PAYLOAD_SIZE));

  close(relay_sock);
  test_teardown(&ctx);
}

/* ******************************************************* */

// Relays using a dual-stack socket may report an IPv4 source as IPv4-mapped IPv6
static void test_socks5_udp_ipv4_mapped_source() {
  test_ctx_t ctx;
  struct sockaddr_in zdtun_addr;
  zdtun_ip_t mapped_ip = {0};
  uint16_t relay_port;
  int relay_sock = open_udp_socket(&relay_port);

  test_init(&ctx, on_send_client);
  socks5_udp_proxy(&ctx);

  client_send_udp(&ctx, stream, PAYLOAD_SIZE);
  socks5_udp_handshake(&ctx, 0, SERVER_IP, relay_port, 0);
  relay_recv(&ctx, relay_sock, &zdtun_addr, stream, PAYLOAD_SIZE);

  mapped_ip.ip6.s6_addr[10] = 0xff;
  mapped_ip.ip6.s6_addr[11] = 0xff;
  *(uint32_t*) &mapped_ip.ip6.s6_addr[12] = inet_addr(DNAT_IP);
  relay_send_src(relay_sock, &zdtun_addr, 0, 6, &mapped_ip, ctx.server_port, stream, PAYLOAD_SIZE);
  process_events(&ctx);

  // different source, must be dropped
  assert(ctx.rx_len == 0);
  assert(ctx.num_closes == 0);

  memcpy(&mapped_ip.ip6.s6_addr[12], &ctx.server_ip.ip4, 4);
  relay_send_src(relay_sock, &zdtun_addr, 0, 6, &mapped_ip, ctx.server_port, stream, PAYLOAD_SIZE);
  process_events(&ctx);

  // same IPv4-mapped address, must be accepted
  assert(client_received_stream(&ctx, PAYLOAD_SIZE));

  close(relay_sock);
  test_teardown(&ctx);
}

/* ******************************************************* */

// With a DNATed connection + SOCKS5 proxy, check that packets are sent to
// the SOCKS5 proxy and still DNATed to the specified destination
static void test_ipv6_client_socks5_udp_dnat_to_ipv4() {
  test_ctx_t ctx;
  struct sockaddr_in zdtun_addr;
  zdtun_ip_t dnat_ip = {0};
  uint16_t relay_port;
  int relay_sock = open_udp_socket(&relay_port);

  test_init_ipv6(&ctx);
  socks5_udp_proxy(&ctx);

  dnat_ip.ip4 = inet_addr(DNAT_IP);
  zdtun_conn_dnat(create_client_conn(&ctx, IPPROTO_UDP), &dnat_ip, htons(53), 4);

  client_send_udp(&ctx, stream, PAYLOAD_SIZE);
  socks5_udp_handshake(&ctx, 0, SERVER_IP, relay_port, 0);
  relay_recv_dst(relay_sock, &zdtun_addr, 4, &dnat_ip, 53, stream, PAYLOAD_SIZE);

  relay_send_src(relay_sock, &zdtun_addr, 0, 4, &dnat_ip, 53, stream, PAYLOAD_SIZE);
  process_events(&ctx);

  assert(client_received_stream(&ctx, PAYLOAD_SIZE));
  assert(ctx.num_closes == 0);

  close(relay_sock);
  test_teardown(&ctx);
}

/* ******************************************************* */

// The dropped queries get no reply, so they must not keep the connection open
static void test_socks5_udp_dropped_dns_query_not_pending() {
  test_ctx_t ctx;
  struct sockaddr_in zdtun_addr;
  zdtun_ip_t proxy_ip = {0};
  const char query[32] = {0};
  const char reply[32] = {0, 0, (char) 0x80}; // only the QR flag, as RA is optional
  uint16_t relay_port;
  int relay_sock = open_udp_socket(&relay_port);

  test_init(&ctx, on_send_client);

  proxy_ip.ip4 = inet_addr(SERVER_IP);
  zdtun_proxy_t *proxy = zdtun_add_socks5_proxy(ctx.tun, &proxy_ip, htons(ctx.server_port), 4);
  ctx.server_port = 53;
  zdtun_conn_set_proxy(create_client_conn(&ctx, IPPROTO_UDP), proxy, 0);

  // The first query is dropped while flushing the queue, the second one when forwarded
  force_sendmsg_error = EMSGSIZE;
  client_send_udp(&ctx, query, sizeof(query));
  socks5_udp_handshake(&ctx, 0, SERVER_IP, relay_port, 0);
  client_send_udp(&ctx, query, sizeof(query));
  force_sendmsg_error = 0;

  client_send_udp(&ctx, query, sizeof(query));
  relay_recv(&ctx, relay_sock, &zdtun_addr, query, sizeof(query));
  assert(ctx.num_closes == 0);

  relay_send(&ctx, relay_sock, &zdtun_addr, 0, reply, sizeof(reply));
  process_events(&ctx);

  assert(ctx.rx_len == sizeof(reply));
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_CLOSED);

  close(relay_sock);
  test_teardown(&ctx);
}

/* ******************************************************* */

// Creates a client DNS connection, to be converted to TCP via the SOCKS5 proxy
static void socks5_dns_over_tcp_proxy(test_ctx_t *ctx) {
  zdtun_ip_t proxy_ip = {0};

  proxy_ip.ip4 = inet_addr(SERVER_IP);
  zdtun_proxy_t *proxy = zdtun_add_socks5_proxy(ctx->tun, &proxy_ip, htons(ctx->server_port), 4);
  ctx->server_port = 53;
  assert(zdtun_conn_set_proxy(create_client_conn(ctx, IPPROTO_UDP), proxy, 1) == 1);
}

/* ******************************************************* */

// Accepts the SOCKS5 connection and replies to the CONNECT to the given DNS server
static void socks5_dns_over_tcp_handshake(test_ctx_t *ctx, uint8_t status, const char *dns_ip) {
  uint8_t rx[32];
  const char srv_choice[] = {5, 0};
  const uint8_t reply[SOCKS5_REQ_LEN] = {5, status, 0, 1};
  uint8_t connect_req[SOCKS5_REQ_LEN] = {5, 1, 0, 1, 0, 0, 0, 0, 0, 53};
  uint32_t ip = inet_addr(dns_ip);

  memcpy(connect_req + 4, &ip, 4);

  accept_server_sock(ctx);
  poll_events(ctx);

  assert(recv(ctx->server_sock, rx, sizeof(rx), 0) == 3);
  assert(send(ctx->server_sock, srv_choice, sizeof(srv_choice), 0) == sizeof(srv_choice));
  process_events(ctx);

  assert(recv(ctx->server_sock, rx, sizeof(rx), 0) == SOCKS5_REQ_LEN);
  assert(memcmp(rx, connect_req, sizeof(connect_req)) == 0);

  assert(send(ctx->server_sock, reply, sizeof(reply), 0) == sizeof(reply));
  process_events(ctx);
}

/* ******************************************************* */

// Builds an A query for "a.b". With edns_size > 0, the EDNS OPT record is added
static int build_dns_query(uint8_t *buf, uint8_t id, uint16_t edns_size) {
  const uint8_t question[] = {1, 'a', 1, 'b', 0, 0, 1, 0, 1};
  int len = DNS_HDR_LEN + sizeof(question);

  memset(buf, 0, DNS_MAX_QUERY_LEN);
  buf[1] = id;
  buf[2] = 1; // RD flag
  buf[5] = 1; // questions
  memcpy(buf + DNS_HDR_LEN, question, sizeof(question));

  if(edns_size > 0) {
    buf[11] = 1; // additional records
    buf[len + 2] = 41;
    buf[len + 3] = edns_size >> 8;
    buf[len + 4] = edns_size & 0xFF;
    len += 11;
  }

  return len;
}

/* ******************************************************* */

static void server_recv_dns_query(test_ctx_t *ctx, const uint8_t *query, int len) {
  uint8_t rx[2 + DNS_MAX_QUERY_LEN];

  assert(recv(ctx->server_sock, rx, 2 + len, MSG_WAITALL) == (2 + len));
  assert(((rx[0] << 8) | rx[1]) == len);
  assert(memcmp(rx + 2, query, len) == 0);
}

/* ******************************************************* */

// Builds a reply to the query, preceded by its size, padded with dummy data
static void build_dns_reply(uint8_t *buf, const uint8_t *query, int query_len, int reply_len) {
  buf[0] = reply_len >> 8;
  buf[1] = reply_len & 0xFF;
  memset(buf + 2, 0x55, reply_len);
  memcpy(buf + 2, query, query_len);
  buf[4] |= 0x80; // QR flag
  buf[9] = 1;     // answers
}

/* ******************************************************* */

// The size of a DNS message and its payload are received with separate reads
static void process_all_events(test_ctx_t *ctx) {
  fd_set rd_fds;
  fd_set wr_fds;
  int max_fd = 0;

  while(1) {
    struct timeval timeout = {0};

    zdtun_fds(ctx->tun, &max_fd, &rd_fds, &wr_fds);

    if(select(max_fd + 1, &rd_fds, &wr_fds, NULL, &timeout) <= 0)
      break;

    zdtun_handle_fd(ctx->tun, &rd_fds, &wr_fds);
  }
}

/* ******************************************************* */

// Sends the data from the server in chunks, processing the events after each one
static void server_send_chunks(test_ctx_t *ctx, const uint8_t *data, int len, int chunk_size) {
  int val = 1;

  // Nagle would delay the small chunks
  assert(setsockopt(ctx->server_sock, SOL_TCP, TCP_NODELAY, &val, sizeof(val)) == 0);

  for(int sofar = 0; sofar < len; sofar += chunk_size) {
    int to_send = min(chunk_size, len - sofar);

    assert(send(ctx->server_sock, data + sofar, to_send, 0) == to_send);
    process_all_events(ctx);
  }
}

/* ******************************************************* */

static void test_socks5_dns_over_tcp() {
  test_ctx_t ctx;
  uint8_t query1[DNS_MAX_QUERY_LEN], query2[DNS_MAX_QUERY_LEN];
  uint8_t replies[2 * (2 + 100)];

  test_init(&ctx, on_send_client);
  socks5_dns_over_tcp_proxy(&ctx);

  // The first query is queued until the connection is established
  int len1 = build_dns_query(query1, 1, 0);
  int len2 = build_dns_query(query2, 2, 0);
  client_send_udp(&ctx, (char*) query1, len1);
  socks5_dns_over_tcp_handshake(&ctx, 0, SERVER_IP);
  client_send_udp(&ctx, (char*) query2, len2);

  server_recv_dns_query(&ctx, query1, len1);
  server_recv_dns_query(&ctx, query2, len2);

  // Both replies in the same segment
  build_dns_reply(replies, query1, len1, 100);
  build_dns_reply(replies + 102, query2, len2, 100);
  server_send_chunks(&ctx, replies, sizeof(replies), sizeof(replies));

  assert(ctx.rx_len == 200);
  assert(memcmp(client_rx, replies + 2, 100) == 0);
  assert(memcmp(client_rx + 100, replies + 104, 100) == 0);
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_CLOSED);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_socks5_dns_over_tcp_split_reply() {
  test_ctx_t ctx;
  uint8_t query[DNS_MAX_QUERY_LEN];
  uint8_t reply[2 + 50];

  test_init(&ctx, on_send_client);
  socks5_dns_over_tcp_proxy(&ctx);

  int len = build_dns_query(query, 1, 0);
  client_send_udp(&ctx, (char*) query, len);
  socks5_dns_over_tcp_handshake(&ctx, 0, SERVER_IP);
  server_recv_dns_query(&ctx, query, len);

  build_dns_reply(reply, query, len, 50);
  server_send_chunks(&ctx, reply, sizeof(reply) - 1, 1);
  assert(ctx.rx_len == 0);

  server_send_chunks(&ctx, reply + sizeof(reply) - 1, 1, 1);
  assert(ctx.rx_len == 50);
  assert(memcmp(client_rx, reply + 2, 50) == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The client DNS server is replaced by the DNAT one, as done with a virtual DNS server
static void test_ipv6_client_socks5_dns_over_tcp_dnat_to_ipv4() {
  test_ctx_t ctx;
  zdtun_ip_t dnat_ip = {0};
  uint8_t query[DNS_MAX_QUERY_LEN];
  uint8_t reply[2 + 100];

  test_init_ipv6(&ctx);
  socks5_dns_over_tcp_proxy(&ctx);

  dnat_ip.ip4 = inet_addr(DNAT_IP);
  zdtun_conn_dnat(create_client_conn(&ctx, IPPROTO_UDP), &dnat_ip, htons(53), 4);

  int len = build_dns_query(query, 1, 0);
  client_send_udp(&ctx, (char*) query, len);
  socks5_dns_over_tcp_handshake(&ctx, 0, DNAT_IP);
  server_recv_dns_query(&ctx, query, len);

  build_dns_reply(reply, query, len, 100);
  server_send_chunks(&ctx, reply, sizeof(reply), sizeof(reply));

  assert(ctx.rx_len == 100);
  assert(memcmp(client_rx, reply + 2, 100) == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

// Sends a query with the given EDNS size, whose reply has reply_len bytes
static void dns_over_tcp_query(test_ctx_t *ctx, uint16_t edns_size, int reply_len) {
  uint8_t query[DNS_MAX_QUERY_LEN];
  uint8_t *reply = malloc(2 + reply_len);
  assert(reply);

  socks5_dns_over_tcp_proxy(ctx);

  int len = build_dns_query(query, 1, edns_size);
  client_send_udp(ctx, (char*) query, len);
  socks5_dns_over_tcp_handshake(ctx, 0, SERVER_IP);
  server_recv_dns_query(ctx, query, len);

  build_dns_reply(reply, query, len, reply_len);
  server_send_chunks(ctx, reply, 2 + reply_len, 2 + reply_len);

  free(reply);
}

/* ******************************************************* */

// A reply which exceeds the size accepted by the client must be truncated, with the TC flag set
static void test_socks5_dns_over_tcp_big_reply_truncated() {
  test_ctx_t ctx;
  uint8_t query[DNS_MAX_QUERY_LEN];
  int question_end = build_dns_query(query, 1, 0);
  const uint16_t edns_sizes[] = {0, 100 /* lower than the minimum */, 1232};
  const int reply_sizes[] = {513, 513, 1233};

  for(int i = 0; i < 3; i++) {
    test_init(&ctx, on_send_client);
    dns_over_tcp_query(&ctx, edns_sizes[i], reply_sizes[i]);

    assert(ctx.rx_len == question_end);
    assert((uint8_t) client_rx[2] == (0x80 /* QR */ | 0x02 /* TC */ | 0x01 /* RD */));
    assert((client_rx[5] == 1) && (client_rx[7] == 0) && (client_rx[11] == 0));
    assert(memcmp(client_rx + DNS_HDR_LEN, query + DNS_HDR_LEN, question_end - DNS_HDR_LEN) == 0);
    assert(ctx.num_closes == 1);

    test_teardown(&ctx);
  }
}

/* ******************************************************* */

static void test_socks5_dns_over_tcp_edns_size_honored() {
  test_ctx_t ctx;

  test_init(&ctx, on_send_client);
  dns_over_tcp_query(&ctx, 1232, 1232);

  assert(ctx.rx_len == 1232);
  assert((client_rx[2] & 0x02) == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_socks5_dns_over_tcp_refused() {
  test_ctx_t ctx;
  uint8_t query[DNS_MAX_QUERY_LEN];

  test_init(&ctx, on_send_client);
  socks5_dns_over_tcp_proxy(&ctx);

  client_send_udp(&ctx, (char*) query, build_dns_query(query, 1, 0));
  socks5_dns_over_tcp_handshake(&ctx, SOCKS5_CMD_NOT_SUPPORTED, SERVER_IP);

  assert(ctx.rx_len == 0);
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_PROXY_ERROR);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_socks5_dns_over_tcp_server_close() {
  test_ctx_t ctx;
  uint8_t query[DNS_MAX_QUERY_LEN];
  uint8_t reply[2 + 100];

  test_init(&ctx, on_send_client);
  socks5_dns_over_tcp_proxy(&ctx);

  int len = build_dns_query(query, 1, 0);
  client_send_udp(&ctx, (char*) query, len);
  socks5_dns_over_tcp_handshake(&ctx, 0, SERVER_IP);
  server_recv_dns_query(&ctx, query, len);

  // Close in the middle of a reply
  build_dns_reply(reply, query, len, 100);
  server_send_chunks(&ctx, reply, 50, 2);
  close_server_socket(&ctx);

  assert(ctx.rx_len == 0);
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_CLOSED);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_socks5_dns_over_tcp_invalid_messages() {
  test_ctx_t ctx;
  uint8_t query[DNS_MAX_QUERY_LEN];
  const uint8_t short_reply[] = {0, DNS_HDR_LEN - 1};

  test_init(&ctx, on_send_client);
  socks5_dns_over_tcp_proxy(&ctx);

  // Too short to be a DNS message, must not be sent to the server
  client_send_udp(&ctx, stream, DNS_HDR_LEN - 1);

  int len = build_dns_query(query, 1, 0);
  client_send_udp(&ctx, (char*) query, len);
  socks5_dns_over_tcp_handshake(&ctx, 0, SERVER_IP);
  server_recv_dns_query(&ctx, query, len);

  server_send_chunks(&ctx, short_reply, sizeof(short_reply), sizeof(short_reply));

  assert(ctx.rx_len == 0);
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_ERROR);

  test_teardown(&ctx);
}

/* ******************************************************* */

// Creates a client connection via HTTP proxy. The user is NULL if there is no authentication
static zdtun_conn_t* http_proxy_conn(test_ctx_t *ctx, uint8_t ipproto, const char *user, const char *pass) {
  zdtun_ip_t proxy_ip = {0};

  proxy_ip.ip4 = inet_addr(SERVER_IP);
  zdtun_proxy_t *proxy = zdtun_add_http_proxy(ctx->tun, &proxy_ip, htons(ctx->server_port), 4);

  if(user)
    zdtun_proxy_set_credentials(proxy, user, pass);

  if(ipproto == IPPROTO_UDP)
    ctx->server_port = 53;

  zdtun_conn_t *conn = create_client_conn(ctx, ipproto);
  assert(zdtun_conn_set_proxy(conn, proxy, (ipproto == IPPROTO_UDP)));

  return conn;
}

/* ******************************************************* */

// Accepts the HTTP proxy connection and verifies the CONNECT request
static void http_proxy_accept(test_ctx_t *ctx, const char *dst, const char *headers) {
  char expected[512], rx[512];
  int len = snprintf(expected, sizeof(expected), "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", dst, dst, headers);

  accept_server_sock(ctx);
  poll_events(ctx);

  assert(recv(ctx->server_sock, rx, sizeof(rx), 0) == len);
  assert(memcmp(rx, expected, len) == 0);
}

/* ******************************************************* */

static void http_proxy_tcp_connect(test_ctx_t *ctx, const char *user, const char *pass, const char *headers) {
  char dst[64];

  http_proxy_conn(ctx, IPPROTO_TCP, user, pass);
  client_syn_with_window(ctx, CLIENT_WINDOW);

  snprintf(dst, sizeof(dst), (ctx->ipver == 4) ? "%s:%u" : "[%s]:%u",
    (ctx->ipver == 4) ? SERVER_IP : SERVER_IP6, ctx->server_port);
  http_proxy_accept(ctx, dst, headers);
}

/* ******************************************************* */

static void assert_http_proxy_tcp_works(test_ctx_t *ctx) {
  const char reply[] = "HTTP/1.1 200 Connection established\r\nVia: test\r\n\r\n";

  http_proxy_tcp_connect(ctx, NULL, NULL, "");
  server_send_chunks(ctx, (const uint8_t*) reply, sizeof(reply) - 2, sizeof(reply) - 2);
  assert(!ctx->syn_ack_received);

  server_send_chunks(ctx, (const uint8_t*) reply + sizeof(reply) - 2, 1, 1);
  assert(ctx->syn_ack_received);
  client_ack(ctx);

  transfer_stream(ctx, STREAM_SIZE);
  assert(client_received_stream(ctx, STREAM_SIZE));

  assert_upload_delivered(ctx);
  assert_connection_alive(ctx);

  test_teardown(ctx);
}

/* ******************************************************* */

static void test_http_proxy_connect() {
  test_ctx_t ctx;

  test_init(&ctx, on_send_client);
  assert_http_proxy_tcp_works(&ctx);
}

/* ******************************************************* */

static void test_ipv6_client_ipv4_http_proxy() {
  test_ctx_t ctx;

  test_init_ipv6(&ctx);
  assert_http_proxy_tcp_works(&ctx);
}

/* ******************************************************* */

static void test_http_proxy_split_reply() {
  test_ctx_t ctx;
  const char reply[] = "HTTP/1.0 200 OK\r\n\r\n";

  test_init(&ctx, on_send_client);
  http_proxy_tcp_connect(&ctx, NULL, NULL, "");

  server_send_chunks(&ctx, (const uint8_t*) reply, sizeof(reply) - 2, 1);
  assert(!ctx.syn_ack_received);

  server_send_chunks(&ctx, (const uint8_t*) reply + sizeof(reply) - 2, 1, 1);
  assert(ctx.syn_ack_received);
  assert_connection_alive(&ctx);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The server data in the same segment of the proxy reply must reach the client
static void test_http_proxy_data_after_reply() {
  test_ctx_t ctx;
  const char reply[] = "HTTP/1.1 200 OK\r\n\r\nSSH-2.0\r\n\r\n";

  test_init(&ctx, on_send_client);
  http_proxy_tcp_connect(&ctx, NULL, NULL, "");

  assert(send(ctx.server_sock, reply, sizeof(reply) - 1, 0) == (sizeof(reply) - 1));
  process_events(&ctx);
  assert(ctx.syn_ack_received);
  assert(ctx.rx_len == 0);

  client_ack(&ctx);
  process_events(&ctx);
  assert(ctx.rx_len == 11);
  assert(memcmp(client_rx, "SSH-2.0\r\n\r\n", 11) == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

// The interim 1xx responses must be skipped
static void test_http_proxy_interim_replies() {
  const char reply[] = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: a\r\n\r\n"
    "HTTP/1.1 200 OK\r\n\r\nSSH-2.0\r\n";
  int reply_len = sizeof(reply) - 1;

  // both in a single segment and split
  for(int i = 0; i < 2; i++) {
    test_ctx_t ctx;

    test_init(&ctx, on_send_client);
    http_proxy_tcp_connect(&ctx, NULL, NULL, "");

    if(i == 0) {
      assert(send(ctx.server_sock, reply, reply_len, 0) == reply_len);
      process_all_events(&ctx);
    } else
      server_send_chunks(&ctx, (const uint8_t*) reply, reply_len - 9, 1);

    assert(ctx.syn_ack_received);
    client_ack(&ctx);

    if(i == 0) {
      process_events(&ctx);
      assert(ctx.rx_len == 9);
      assert(memcmp(client_rx, "SSH-2.0\r\n", 9) == 0);
    }

    assert(ctx.num_closes == 0);
    test_teardown(&ctx);
  }
}

/* ******************************************************* */

static void test_http_proxy_auth() {
  // the credentials cover all the base64 padding lengths
  const char *credentials[][3] = {
    {"user", "pass", "dXNlcjpwYXNz"},
    {"user", "pass1", "dXNlcjpwYXNzMQ=="},
    {"user", "pass12", "dXNlcjpwYXNzMTI="},
  };

  for(int i = 0; i < 3; i++) {
    test_ctx_t ctx;
    char header[128];

    test_init(&ctx, on_send_client);

    snprintf(header, sizeof(header), "Proxy-Authorization: Basic %s\r\n", credentials[i][2]);
    http_proxy_tcp_connect(&ctx, credentials[i][0], credentials[i][1], header);

    test_teardown(&ctx);
  }
}

/* ******************************************************* */

static void assert_http_proxy_error(const char *user, const char *reply,
        zdtun_conn_status_t status, zdtun_proxy_error_t err) {
  test_ctx_t ctx;

  test_init(&ctx, on_send_client);

  zdtun_conn_t *conn = http_proxy_conn(&ctx, IPPROTO_TCP, user, "");
  client_syn_with_window(&ctx, CLIENT_WINDOW);
  accept_server_sock(&ctx);
  poll_events(&ctx);

  // avoid a TCP reset, which would be caused by the unread request
  char rx[512];
  assert(recv(ctx.server_sock, rx, sizeof(rx), 0) > 0);

  if(reply) {
    assert(send(ctx.server_sock, reply, strlen(reply), 0) == strlen(reply));
    process_all_events(&ctx);
  } else
    close_server_socket(&ctx);

  assert(!ctx.syn_ack_received);
  assert(ctx.num_rsts == 1);
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == status);
  assert(zdtun_conn_get_proxy_error(conn) == err);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_http_proxy_errors() {
  assert_http_proxy_error(NULL, "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno",
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_NOT_ALLOWED_BY_RULESET);
  assert_http_proxy_error(NULL, "HTTP/1.1 407 Auth\r\n\r\n",
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_AUTH_METHOD_REJECTED);
  assert_http_proxy_error("user", "HTTP/1.1 407 Auth\r\n\r\n",
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_AUTH_FAILED);
  assert_http_proxy_error(NULL, "HTTP/1.1 502 Bad Gateway\r\n\r\n",
    CONN_STATUS_UNREACHABLE, PROXY_ERR_HOST_UNREACHABLE);
  assert_http_proxy_error(NULL, "HTTP/1.1 500 Error\r\n\r\n",
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_GENERAL_FAILURE);
  assert_http_proxy_error(NULL, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 403 Forbidden\r\n\r\n",
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_NOT_ALLOWED_BY_RULESET);
  assert_http_proxy_error(NULL, "HTTP/1.1 101 Switching Protocols\r\n\r\n",
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_GENERAL_FAILURE);
  assert_http_proxy_error(NULL, "\x05\xff",
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_INVALID_REPLY);
  assert_http_proxy_error(NULL, "HTTP/1.1\r\n\r\n",
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_INVALID_REPLY);
  assert_http_proxy_error(NULL, "HTTP/1.1x200 OK\r\n\r\n",
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_INVALID_REPLY);
  assert_http_proxy_error(NULL, "HTTP/1.1 2000 OK\r\n\r\n",
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_INVALID_REPLY);
  // no reason phrase
  assert_http_proxy_error(NULL, "HTTP/1.1 403\r\n\r\n",
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_NOT_ALLOWED_BY_RULESET);
  assert_http_proxy_error(NULL, NULL,
    CONN_STATUS_PROXY_ERROR, PROXY_ERR_CONNECTION_CLOSED);
}

/* ******************************************************* */

static void test_http_proxy_endless_reply() {
  test_ctx_t ctx;
  char data[1000];

  test_init(&ctx, on_send_client);
  http_proxy_tcp_connect(&ctx, NULL, NULL, "");

  assert(send(ctx.server_sock, "HTTP/1.1 200 OK\r\n", 17, 0) == 17);
  memset(data, 'a', sizeof(data));

  for(int i = 0; (i < 20) && (ctx.num_closes == 0); i++) {
    assert(send(ctx.server_sock, data, sizeof(data), 0) == sizeof(data));
    process_all_events(&ctx);
  }

  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_PROXY_ERROR);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_http_proxy_udp_not_proxied() {
  test_ctx_t ctx;
  zdtun_ip_t proxy_ip = {0};

  test_init(&ctx, on_send_client);

  proxy_ip.ip4 = inet_addr(SERVER_IP);
  zdtun_proxy_t *proxy = zdtun_add_http_proxy(ctx.tun, &proxy_ip, htons(ctx.server_port), 4);
  assert(zdtun_conn_set_proxy(create_client_conn(&ctx, IPPROTO_UDP), proxy, 0) == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_http_proxy_dns_over_tcp_dnat() {
  test_ctx_t ctx;
  zdtun_ip_t dnat_ip = {0};
  const char proxy_reply[] = "HTTP/1.1 200 OK\r\n\r\n";
  uint8_t query[DNS_MAX_QUERY_LEN];
  uint8_t reply[2 + 100];

  test_init(&ctx, on_send_client);

  dnat_ip.ip4 = inet_addr(DNAT_IP);
  zdtun_conn_dnat(http_proxy_conn(&ctx, IPPROTO_UDP, NULL, NULL), &dnat_ip, htons(53), 4);

  int len = build_dns_query(query, 1, 0);
  client_send_udp(&ctx, (char*) query, len);
  http_proxy_accept(&ctx, DNAT_IP ":53", "");

  server_send_chunks(&ctx, (const uint8_t*) proxy_reply, sizeof(proxy_reply) - 1, sizeof(proxy_reply) - 1);
  server_recv_dns_query(&ctx, query, len);

  build_dns_reply(reply, query, len, 100);
  server_send_chunks(&ctx, reply, sizeof(reply), sizeof(reply));

  assert(ctx.rx_len == 100);
  assert(memcmp(client_rx, reply + 2, 100) == 0);

  test_teardown(&ctx);
}

/* ******************************************************* */

static void test_http_proxy_dns_over_tcp_refused() {
  test_ctx_t ctx;
  const char proxy_reply[] = "HTTP/1.1 403 Forbidden\r\n\r\n";
  uint8_t query[DNS_MAX_QUERY_LEN];

  test_init(&ctx, on_send_client);
  zdtun_conn_t *conn = http_proxy_conn(&ctx, IPPROTO_UDP, NULL, NULL);

  // both queries are queued during the handshake
  for(int i = 1; i <= 2; i++) {
    int len = build_dns_query(query, i, 0);
    client_send_udp(&ctx, (char*) query, len);
  }

  http_proxy_accept(&ctx, SERVER_IP ":53", "");
  assert(send(ctx.server_sock, proxy_reply, sizeof(proxy_reply) - 1, 0) == (sizeof(proxy_reply) - 1));
  process_all_events(&ctx);

  assert(ctx.rx_len == 0);
  assert(ctx.num_closes == 1);
  assert(ctx.close_status == CONN_STATUS_PROXY_ERROR);
  assert(zdtun_conn_get_proxy_error(conn) == PROXY_ERR_NOT_ALLOWED_BY_RULESET);

  test_teardown(&ctx);
}

/* ******************************************************* */

// Adds proxies which must not be used, as nothing listens on their port
static void add_unused_proxies(test_ctx_t *ctx) {
  zdtun_ip_t proxy_ip = {0};
  proxy_ip.ip4 = inet_addr(SERVER_IP);

  zdtun_proxy_set_credentials(zdtun_add_socks5_proxy(ctx->tun, &proxy_ip, htons(1), 4), "unused", "unused");
  zdtun_proxy_set_credentials(zdtun_add_http_proxy(ctx->tun, &proxy_ip, htons(1), 4), "unused", "unused");
}

/* ******************************************************* */

// Each connection must use the address, protocol and credentials of its own proxy
static void test_multiple_proxies() {
  const char srv_choice[] = {5, 2};
  const char auth_req[] = "\x01\x04user\x04pass";
  int auth_len = sizeof(auth_req) - 1;
  zdtun_ip_t proxy_ip = {0};
  test_ctx_t ctx;
  uint8_t rx[32];

  test_init(&ctx, on_send_client);
  add_unused_proxies(&ctx);
  proxy_ip.ip4 = inet_addr(SERVER_IP);
  zdtun_proxy_t *proxy = zdtun_add_socks5_proxy(ctx.tun, &proxy_ip, htons(ctx.server_port), 4);
  zdtun_proxy_set_credentials(proxy, "user", "pass");
  add_unused_proxies(&ctx);

  assert(zdtun_conn_set_proxy(create_client_conn(&ctx, IPPROTO_TCP), proxy, 0) == 1);
  client_syn_with_window(&ctx, CLIENT_WINDOW);
  accept_server_sock(&ctx);
  poll_events(&ctx);

  assert(recv(ctx.server_sock, rx, sizeof(rx), 0) == 3);
  assert(rx[2] == 2);
  assert(send(ctx.server_sock, srv_choice, sizeof(srv_choice), 0) == sizeof(srv_choice));
  process_events(&ctx);
  assert(recv(ctx.server_sock, rx, sizeof(rx), 0) == auth_len);
  assert(memcmp(rx, auth_req, auth_len) == 0);
  test_teardown(&ctx);

  test_init(&ctx, on_send_client);
  add_unused_proxies(&ctx);
  http_proxy_tcp_connect(&ctx, "user", "pass", "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n");
  test_teardown(&ctx);

  test_init(&ctx, on_send_client);
  add_unused_proxies(&ctx);
  assert_http_proxy_tcp_works(&ctx);
}

/* ******************************************************* */

static const test_t tests[] = {
  {"large_mss_clamped_to_mtu", test_large_mss_clamped_to_mtu},
  {"mss_clamped_to_configured_mtu", test_mss_clamped_to_configured_mtu},
  {"small_mss_honored", test_small_mss_honored},
  {"zero_mss_ignored", test_zero_mss_ignored},
  {"short_tcp_data_offset_rejected", test_short_tcp_data_offset_rejected},
  {"short_ipv4_ihl_rejected", test_short_ipv4_ihl_rejected},
  {"syn_short_data_offset_not_forwarded", test_syn_short_data_offset_not_forwarded},
  {"rst_delivered_on_close", test_rst_delivered_on_close},
  {"failed_rst_closes_once", test_failed_rst_closes_once},
  {"failed_rst_on_destroy_closes_once", test_failed_rst_on_destroy_closes_once},
  {"connect_error_rst_acks_syn", test_connect_error_rst_acks_syn},
  {"unforwarded_conn_close_sends_no_rst", test_unforwarded_conn_close_sends_no_rst},
  {"unforwarded_conn_destroy_sends_no_rst", test_unforwarded_conn_destroy_sends_no_rst},
  {"tcp_socket_error_closes_conn", test_tcp_socket_error_closes_conn},
  {"icmp_socket_error_closes_conn", test_icmp_socket_error_closes_conn},
  {"zero_window_ack_keeps_connection", test_zero_window_ack_keeps_connection},
  {"window_filled_by_in_flight_keeps_connection", test_window_filled_by_in_flight_keeps_connection},
  {"window_shrink_not_overrun", test_window_shrink_not_overrun},
  {"zero_window_syn_keeps_connection", test_zero_window_syn_keeps_connection},
  {"zero_window_syn_connect_in_progress", test_zero_window_syn_connect_in_progress},
  {"stale_read_event_with_zero_window", test_stale_read_event_with_zero_window},
  {"zero_window_upload_delivered", test_zero_window_upload_delivered},
  {"zero_window_syn_socks5_handshake", test_zero_window_syn_socks5_handshake},
  {"socks5_data_after_reply", test_socks5_data_after_reply},
  {"socks5_server_close_during_handshake", test_socks5_server_close_during_handshake},
  {"large_window_scale_clamped", test_large_window_scale_clamped},
  {"syn_ack_window_not_scaled", test_syn_ack_window_not_scaled},
  {"window_scale_not_sent_unsolicited", test_window_scale_not_sent_unsolicited},
  {"server_data_before_connect_handled", test_server_data_before_connect_handled},
  {"server_eof_before_connect_handled", test_server_eof_before_connect_handled},
  {"server_reset_before_connect_handled", test_server_reset_before_connect_handled},
  {"server_data_queued_until_handshake_ack", test_server_data_queued_until_handshake_ack},
  {"stale_read_event_before_handshake_ack", test_stale_read_event_before_handshake_ack},
  {"retransmitted_byte_delivered_once", test_retransmitted_byte_delivered_once},
  {"retransmitted_byte_with_fin_delivered_once", test_retransmitted_byte_with_fin_delivered_once},
  {"retransmitted_byte_delivered_once_after_server_eof", test_retransmitted_byte_delivered_once_after_server_eof},
  {"ipv6_client_tcp_dnat_to_ipv4", test_ipv6_client_tcp_dnat_to_ipv4},
  {"ipv6_client_udp_dnat_to_ipv4", test_ipv6_client_udp_dnat_to_ipv4},
  {"ipv6_udp_zero_checksum_not_sent", test_ipv6_udp_zero_checksum_not_sent},
  {"ipv6_udp_to_scoped_addr_dropped", test_ipv6_udp_to_scoped_addr_dropped},
  {"ipv6_client_ipv4_socks5_proxy", test_ipv6_client_ipv4_socks5_proxy},
  {"socks5_udp_associate", test_socks5_udp_associate},
  {"socks5_udp_split_reply_unspecified_bnd", test_socks5_udp_split_reply_unspecified_bnd},
  {"ipv6_client_ipv4_socks5_udp", test_ipv6_client_ipv4_socks5_udp},
  {"socks5_udp_to_scoped_addr_dropped", test_socks5_udp_to_scoped_addr_dropped},
  {"socks5_udp_associate_refused", test_socks5_udp_associate_refused},
  {"socks5_udp_closed_with_tcp_connection", test_socks5_udp_closed_with_tcp_connection},
  {"socks5_udp_fragment_dropped", test_socks5_udp_fragment_dropped},
  {"socks5_udp_unexpected_source_dropped", test_socks5_udp_unexpected_source_dropped},
  {"socks5_udp_ipv4_mapped_source", test_socks5_udp_ipv4_mapped_source},
  {"ipv6_client_socks5_udp_dnat_to_ipv4", test_ipv6_client_socks5_udp_dnat_to_ipv4},
  {"socks5_udp_dropped_dns_query_not_pending", test_socks5_udp_dropped_dns_query_not_pending},
  {"socks5_dns_over_tcp", test_socks5_dns_over_tcp},
  {"socks5_dns_over_tcp_split_reply", test_socks5_dns_over_tcp_split_reply},
  {"ipv6_client_socks5_dns_over_tcp_dnat_to_ipv4", test_ipv6_client_socks5_dns_over_tcp_dnat_to_ipv4},
  {"socks5_dns_over_tcp_big_reply_truncated", test_socks5_dns_over_tcp_big_reply_truncated},
  {"socks5_dns_over_tcp_edns_size_honored", test_socks5_dns_over_tcp_edns_size_honored},
  {"socks5_dns_over_tcp_refused", test_socks5_dns_over_tcp_refused},
  {"socks5_dns_over_tcp_server_close", test_socks5_dns_over_tcp_server_close},
  {"socks5_dns_over_tcp_invalid_messages", test_socks5_dns_over_tcp_invalid_messages},
  {"http_proxy_connect", test_http_proxy_connect},
  {"ipv6_client_ipv4_http_proxy", test_ipv6_client_ipv4_http_proxy},
  {"http_proxy_split_reply", test_http_proxy_split_reply},
  {"http_proxy_data_after_reply", test_http_proxy_data_after_reply},
  {"http_proxy_interim_replies", test_http_proxy_interim_replies},
  {"http_proxy_auth", test_http_proxy_auth},
  {"http_proxy_errors", test_http_proxy_errors},
  {"http_proxy_endless_reply", test_http_proxy_endless_reply},
  {"http_proxy_udp_not_proxied", test_http_proxy_udp_not_proxied},
  {"http_proxy_dns_over_tcp_dnat", test_http_proxy_dns_over_tcp_dnat},
  {"http_proxy_dns_over_tcp_refused", test_http_proxy_dns_over_tcp_refused},
  {"multiple_proxies", test_multiple_proxies},
};

/* ******************************************************* */

int main(int argc, char **argv) {
  return run_test(argc, argv, tests, sizeof(tests) / sizeof(tests[0]));
}
