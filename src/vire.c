#include "vire/vire.h"
#include "./vire_internal.h"
#include "vire/config.h"
#include <sodium/core.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int vire_init(void) {
  if (sodium_init() < 0) {
    fprintf(stderr, "libsodium initialization failed\n");
    return VIRE_ERR_INIT;
  }
  srand(time(NULL));
  return VIRE_OK;
}

vire_node *vire_node_new(const vire_config *config) {
  if (!config)
    return NULL;

  vire_node *node = calloc(1, sizeof(vire_node));
  if (!node)
    return NULL;

  node->config = *config;

  if (config->data_dir) {
    strncpy(node->data_dir, config->data_dir, sizeof(node->data_dir) - 1);
  } else {
    const char *home = getenv("HOME");
    if (!home) {
      free(node);
      return NULL;
    }
    snprintf(node->data_dir, sizeof(node->data_dir), "%s/.vire", home);
  }

  if (vire_identity_load(&node->identity, node->data_dir) < 0) {
    free(node);
    return NULL;
  }

  if (vire_crypto_ensure_cert(node->data_dir) < 0) {
    free(node);
    return NULL;
  }

  return node;
}

const uint8_t *vire_node_get_id(vire_node *node) {
  return node ? node->identity.node_id : NULL;
}

void vire_node_set_peer_connected_cb(vire_node *node,
                                     vire_peer_connected_cb cb) {
  if (node)
    node->on_connected = cb;
}

void vire_node_set_peer_disconnected_cb(vire_node *node,
                                        vire_peer_disconnected_cb cb) {
  if (node)
    node->on_disconnected = cb;
}

void vire_node_set_data_received_cb(vire_node *node, vire_data_received_cb cb) {
  if (node)
    node->on_data = cb;
}

int vire_node_start(vire_node *node) {
  if (!node)
    return VIRE_ERR_INIT;

  node->quic_cfg = quiche_config_new(QUICHE_PROTOCOL_VERSION);
  if (!node->quic_cfg) {
    return VIRE_ERR_INIT;
  }

  quiche_config_set_initial_max_data(node->quic_cfg, 10000000);
  quiche_config_set_initial_max_stream_data_bidi_local(node->quic_cfg, 1000000);
  quiche_config_set_initial_max_stream_data_bidi_remote(node->quic_cfg,
                                                        1000000);
  quiche_config_set_initial_max_stream_data_uni(node->quic_cfg, 1000000);
  quiche_config_set_initial_max_streams_bidi(node->quic_cfg, 100);
  quiche_config_set_max_idle_timeout(node->quic_cfg, 30000);
  quiche_config_set_max_recv_udp_payload_size(node->quic_cfg, 1350);
  quiche_config_set_max_send_udp_payload_size(node->quic_cfg, 1350);
  quiche_config_set_application_protos(node->quic_cfg,
                                       (uint8_t *)"\x0avire-proto", 11);
  quiche_config_verify_peer(node->quic_cfg, false);
  quiche_config_grease(node->quic_cfg, false);

  char cert_path[PATH_MAX], key_path[PATH_MAX];
  snprintf(cert_path, sizeof(cert_path), "%s/cert.crt", node->data_dir);
  snprintf(key_path, sizeof(key_path), "%s/cert.key", node->data_dir);

  if (quiche_config_load_cert_chain_from_pem_file(node->quic_cfg, cert_path) <
          0 ||
      quiche_config_load_priv_key_from_pem_file(node->quic_cfg, key_path) < 0) {
    fprintf(stderr, "Failed to load certificates\n");
    quiche_config_free(node->quic_cfg);
    node->quic_cfg = NULL;
    return VIRE_ERR_CRYPTO;
  }

  node->loop = uv_default_loop();
  uv_udp_init(node->loop, &node->udp);
  uv_timer_init(node->loop, &node->timer);

  node->udp.data = node;
  node->timer.data = node;

  struct sockaddr_in addr;
  uv_ip4_addr("0.0.0.0", node->config.listen_port, &addr);

  if (uv_udp_bind(&node->udp, (const struct sockaddr *)&addr, 0) < 0) {
    fprintf(stderr, "Failed to bind to port %d\n", node->config.listen_port);
    return VIRE_ERR_NETWORK;
  }

  uv_udp_recv_start(&node->udp, on_alloc, on_recv);

  if (node->config.config_path) {
    vire_peer_list *peer_list =
        vire_config_load_peers(node->config.config_path);
    if (peer_list) {
      for (peer_addr *pa = peer_list->peers; pa; pa = pa->next) {
        printf("Connecting to peer: %s:%d\n", pa->ip, pa->port);

        vire_peer *peer = add_peer(node);
        if (!peer) {
          fprintf(stderr, "Warning: Failed to allocate peer for %s:%d\n",
                  pa->ip, pa->port);
          continue;
        }

        struct sockaddr_in peer_addr_in;
        if (uv_ip4_addr(pa->ip, pa->port, &peer_addr_in) != 0) {
          fprintf(stderr, "Warning: Invalid peer address %s:%d\n", pa->ip,
                  pa->port);
          remove_peer(node, peer);
          continue;
        }
        memcpy(&peer->addr, &peer_addr_in, sizeof(struct sockaddr_in));

        struct sockaddr_storage local_addr;
        int local_addr_len = sizeof(local_addr);
        uv_udp_getsockname(&node->udp, (struct sockaddr *)&local_addr,
                           &local_addr_len);

        uint8_t scid[QUICHE_MAX_CONN_ID_LEN];
        for (size_t i = 0; i < QUICHE_MAX_CONN_ID_LEN; i++) {
          scid[i] = rand() & 0xff;
        }

        peer->conn =
            quiche_connect(pa->ip, scid, QUICHE_MAX_CONN_ID_LEN,
                           (struct sockaddr *)&local_addr, local_addr_len,
                           (struct sockaddr *)&peer_addr_in,
                           sizeof(struct sockaddr_in), node->quic_cfg);

        if (!peer->conn) {
          fprintf(stderr, "Warning: Failed to create connection to %s:%d\n",
                  pa->ip, pa->port);
          remove_peer(node, peer);
          continue;
        }

        peer->is_initiator = 1;
        peer->state = VIRE_CONN_HANDSHAKE;

        flush_egress(node, peer);
      }
      vire_config_free_peers(peer_list);
    }
  }

  uint64_t millis = 1000;
  uv_timer_start(&node->timer, on_timer, millis, millis);

  node->running = 1;
  return VIRE_OK;
}

int vire_node_run(vire_node *node) {
  if (!node || !node->running)
    return VIRE_ERR_INIT;
  return uv_run(node->loop, UV_RUN_DEFAULT);
}

void vire_node_stop(vire_node *node) {
  if (!node)
    return;
  node->running = 0;
  uv_stop(node->loop);
}

static void signal_handler(uv_signal_t *handle, int signum) {
  vire_node *node = handle->data;
  if (node->on_signal) {
    node->on_signal(node, signum);
  } else {
    printf("\nReceived signal %d, shutting down...\n", signum);
    vire_node_stop(node);
  }
}

int vire_node_setup_signal_handler(vire_node *node, vire_signal_cb cb) {
  if (!node || !node->loop)
    return -1;

  node->on_signal = cb;

  uv_signal_init(node->loop, &node->sigint);
  uv_signal_init(node->loop, &node->sigterm);

  node->sigint.data = node;
  node->sigterm.data = node;

  if (uv_signal_start(&node->sigint, signal_handler, SIGINT) < 0) {
    return -1;
  }

  if (uv_signal_start(&node->sigterm, signal_handler, SIGTERM) < 0) {
    uv_signal_stop(&node->sigint);
    return -1;
  }

  return 0;
}

int vire_node_send(vire_node *node, const uint8_t *peer_id, const uint8_t *data,
                   size_t len) {
  if (!node || !peer_id || !data)
    return VIRE_ERR_INIT;

  vire_peer *peer = find_peer_by_id(node, peer_id);

  if (!peer || !peer->conn || peer->state != VIRE_CONN_ESTABLISHED) {
    return VIRE_ERR_NETWORK;
  }

  uint64_t error_code;
  ssize_t sent =
      quiche_conn_stream_send(peer->conn, 0, data, len, false, &error_code);
  if (sent < 0) {
    return VIRE_ERR_NETWORK;
  }

  flush_egress(node, peer);

  return VIRE_OK;
}

int vire_node_get_peers(vire_node *node, uint8_t **peer_ids, size_t *count) {
  if (!node || !peer_ids || !count)
    return VIRE_ERR_INIT;

  *count = 0;
  for (vire_peer *p = node->peers; p; p = p->next) {
    if (p->state == VIRE_CONN_ESTABLISHED) {
      (*count)++;
    }
  }

  if (*count == 0) {
    *peer_ids = NULL;
    return VIRE_OK;
  }

  *peer_ids = malloc((*count) * 32);
  if (!*peer_ids)
    return VIRE_ERR_INIT;

  size_t i = 0;
  for (vire_peer *p = node->peers; p; p = p->next) {
    if (p->state == VIRE_CONN_ESTABLISHED) {
      memcpy(*peer_ids + (i * 32), p->node_id, 32);
      i++;
    }
  }

  return VIRE_OK;
}

void vire_node_free(vire_node *node) {
  if (!node)
    return;

  while (node->peers) {
    vire_peer *next = node->peers->next;
    if (node->peers->conn) {
      quiche_conn_free(node->peers->conn);
    }
    free(node->peers);
    node->peers = next;
  }

  if (node->quic_cfg) {
    quiche_config_free(node->quic_cfg);
  }

  free(node);
}

void vire_cleanup(void) {}
