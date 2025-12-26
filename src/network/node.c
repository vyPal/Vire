#include "../vire_internal.h"
#include "vire/network.h"
#include "vire/vire.h"
#include <quiche.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#define MAX_DATAGRAM_SIZE 1350

vire_peer *find_peer_by_id(vire_node *node, const uint8_t *node_id) {
  for (vire_peer *p = node->peers; p; p = p->next) {
    if (memcmp(p->node_id, node_id, 32) == 0) {
      return p;
    }
  }
  return NULL;
}

vire_peer *find_peer_by_conn(vire_node *node, quiche_conn *conn) {
  for (vire_peer *p = node->peers; p; p = p->next) {
    if (p->conn == conn) {
      return p;
    }
  }
  return NULL;
}

vire_peer *add_peer(vire_node *node) {
  vire_peer *peer = calloc(1, sizeof(vire_peer));
  if (!peer)
    return NULL;

  peer->next = node->peers;
  node->peers = peer;
  node->peer_count++;

  return peer;
}

void remove_peer(vire_node *node, vire_peer *peer) {
  if (!peer)
    return;

  if (node->peers == peer) {
    node->peers = peer->next;
  } else {
    for (vire_peer *p = node->peers; p; p = p->next) {
      if (p->next == peer) {
        p->next = peer->next;
        break;
      }
    }
  }

  if (peer->conn) {
    quiche_conn_free(peer->conn);
  }

  free(peer);
  node->peer_count--;
}

int send_vire_hello(vire_node *node, vire_peer *peer) {
  vire_hello_packet hello;
  if (vire_hello_create(&hello, &node->identity) < 0) {
    fprintf(stderr, "Failed to create VireHello\n");
    return -1;
  }

  uint64_t error_code;
  ssize_t sent = quiche_conn_stream_send(peer->conn, 0, (uint8_t *)&hello,
                                         sizeof(hello), false, &error_code);
  if (sent < 0) {
    fprintf(stderr, "Failed to send VireHello: %zd\n", sent);
    return -1;
  }

  peer->state = VIRE_CONN_AWAITING_HELLO;
  return 0;
}

int handle_vire_hello(vire_node *node, vire_peer *peer, const uint8_t *data,
                      size_t len) {
  if (len != sizeof(vire_hello_packet)) {
    fprintf(stderr, "Invalid VireHello size: %zd\n", len);
    return -1;
  }

  vire_hello_packet *hello = (vire_hello_packet *)data;

  if (vire_hello_verify(hello) < 0) {
    fprintf(stderr, "VireHello verification failed\n");
    return -1;
  }

  uint8_t node_id[32];
  vire_hello_get_node_id(hello, node_id);

  if (find_peer_by_id(node, node_id)) {
    fprintf(stderr, "Duplicate node ID\n");
    return -1;
  }

  memcpy(peer->node_id, node_id, 32);
  memcpy(peer->pubkey, hello->pubkey, 32);
  peer->version = ntohl(hello->version);

  if (!peer->is_initiator) {
    if (send_vire_hello(node, peer) < 0) {
      return -1;
    }
  }

  peer->state = VIRE_CONN_ESTABLISHED;

  if (node->on_connected) {
    node->on_connected(node, peer->node_id);
  }

  return 0;
}

void udp_debug_log(uv_udp_send_t *req, int status) {
  if (status < 0) {
    fprintf(stderr, "UDP send failed: %s\n", uv_strerror(status));
  }
  free(req);
}

void flush_egress(vire_node *node, vire_peer *peer) {
  static uint8_t out[MAX_DATAGRAM_SIZE];
  quiche_send_info send_info;

  while (1) {
    ssize_t written =
        quiche_conn_send(peer->conn, out, sizeof(out), &send_info);

    if (written == QUICHE_ERR_DONE)
      break;
    if (written < 0) {
      fprintf(stderr, "quiche_conn_send failed: %zd\n", written);
      break;
    }

    uv_buf_t b = uv_buf_init((char *)out, written);
    uv_udp_send_t *req = malloc(sizeof(*req));
    req->data = peer;

    uv_udp_send(req, &node->udp, &b, 1, (const struct sockaddr *)&send_info.to,
                udp_debug_log);
  }
}

static void on_timeout(uv_timer_t *handle) {
  vire_node *node = handle->data;

  for (vire_peer *p = node->peers; p; p = p->next) {
    if (p->conn) {
      quiche_conn_on_timeout(p->conn);
      flush_egress(node, p);
    }
  }
}

static void update_timer(vire_node *node) {
  uint64_t min_timeout = UINT64_MAX;

  for (vire_peer *p = node->peers; p; p = p->next) {
    if (p->conn) {
      uint64_t timeout = quiche_conn_timeout_as_nanos(p->conn);
      if (timeout < min_timeout) {
        min_timeout = timeout;
      }
    }
  }

  if (min_timeout != UINT64_MAX) {
    uint64_t millis = min_timeout / 1000000;
    if (millis == 0)
      millis = 1;
    uv_timer_start(&node->timer, on_timeout, millis, 0);
  }
}

void on_alloc(uv_handle_t *handle, size_t suggested, uv_buf_t *buf) {
  buf->base = malloc(suggested);
  buf->len = suggested;
}

void on_recv(uv_udp_t *handle, ssize_t nread, const uv_buf_t *buf,
             const struct sockaddr *addr, unsigned flags) {
  vire_node *node = handle->data;

  if (nread <= 0) {
    if (buf->base)
      free(buf->base);
    return;
  }

  struct sockaddr_storage local_addr;
  int local_addr_len = sizeof(local_addr);
  uv_udp_getsockname(handle, (struct sockaddr *)&local_addr, &local_addr_len);

  vire_peer *peer = NULL;
  for (vire_peer *p = node->peers; p; p = p->next) {
    if (memcmp(&p->addr, addr, sizeof(struct sockaddr_storage)) == 0) {
      peer = p;
      break;
    }
  }

  if (!peer) {
    uint8_t ty;
    uint32_t version;
    uint8_t scid[QUICHE_MAX_CONN_ID_LEN], dcid[QUICHE_MAX_CONN_ID_LEN];
    uint8_t odcid[QUICHE_MAX_CONN_ID_LEN], token[128];
    size_t scid_len = sizeof(scid), dcid_len = sizeof(dcid);
    size_t odcid_len = sizeof(odcid), token_len = sizeof(token);

    if (quiche_header_info((uint8_t *)buf->base, nread, QUICHE_MAX_CONN_ID_LEN,
                           &version, &ty, scid, &scid_len, dcid, &dcid_len,
                           token, &token_len) == 0) {

      peer = add_peer(node);
      if (!peer) {
        free(buf->base);
        return;
      }

      memcpy(&peer->addr, addr, sizeof(struct sockaddr_storage));
      memcpy(odcid, dcid, dcid_len);
      odcid_len = dcid_len;

      peer->conn = quiche_accept(
          dcid, dcid_len, odcid, odcid_len, (struct sockaddr *)&local_addr,
          local_addr_len, (struct sockaddr *)addr,
          (addr->sa_family == AF_INET) ? sizeof(struct sockaddr_in)
                                       : sizeof(struct sockaddr_in6),
          node->quic_cfg);
      peer->is_initiator = 0;
      peer->state = VIRE_CONN_HANDSHAKE;
    }
  }

  if (!peer || !peer->conn) {
    free(buf->base);
    return;
  }

  quiche_recv_info recv_info = {.from = (struct sockaddr *)addr,
                                .from_len = (addr->sa_family == AF_INET)
                                                ? sizeof(struct sockaddr_in)
                                                : sizeof(struct sockaddr_in6),
                                .to = (struct sockaddr *)&local_addr,
                                .to_len = local_addr_len};

  ssize_t done =
      quiche_conn_recv(peer->conn, (uint8_t *)buf->base, nread, &recv_info);
  if (done < 0) {
    fprintf(stderr, "quiche_conn_recv failed: %zd\n", done);
    free(buf->base);
    return;
  }

  if (quiche_conn_is_established(peer->conn)) {
    if (peer->state == VIRE_CONN_HANDSHAKE) {
      if (peer->is_initiator) {
        send_vire_hello(node, peer);
      }
      peer->state = VIRE_CONN_AWAITING_HELLO;
    }

    uint8_t stream_buf[2048];
    bool fin;
    uint64_t error_code;
    ssize_t s_read = quiche_conn_stream_recv(
        peer->conn, 0, stream_buf, sizeof(stream_buf), &fin, &error_code);

    if (s_read > 0) {
      if (peer->state == VIRE_CONN_AWAITING_HELLO) {
        handle_vire_hello(node, peer, stream_buf, s_read);
      } else if (peer->state == VIRE_CONN_ESTABLISHED) {
        if (node->on_data) {
          node->on_data(node, peer->node_id, stream_buf, s_read);
        }
      }
    }
  }

  flush_egress(node, peer);
  update_timer(node);
  free(buf->base);
}

void on_timer(uv_timer_t *handle) {
  vire_node *node = handle->data;
  for (vire_peer *p = node->peers; p; p = p->next) {
    if (p->conn) {
      quiche_conn_on_timeout(p->conn);
      flush_egress(node, p);
    }
  }
}
