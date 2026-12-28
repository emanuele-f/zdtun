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

#ifndef __ZDTUN_HTTP_PROXY_H__
#define __ZDTUN_HTTP_PROXY_H__

#define HTTP_PROXY_STATUS_LEN 13 // "HTTP/1.1 200 "

typedef struct {
  char status_line[HTTP_PROXY_STATUS_LEN];
  uint8_t status_len;
  uint8_t empty_line;   // no characters received yet in the current header line
  uint8_t established;
  uint16_t reply_len;
} http_proxy_state_t;

#define http_proxy_in_progress(c) ((c->proxy_mode == PROXY_HTTP)\
  && !c->http_proxy.established)

int http_proxy_connect(zdtun_t *tun, zdtun_conn_t *conn);
int handle_http_proxy_reply(zdtun_t *tun, zdtun_conn_t *conn);

#endif
