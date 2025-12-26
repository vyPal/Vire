#ifndef VIRE_INTERNAL_H
#define VIRE_INTERNAL_H

#include "vire/identity.h"
#include "vire/network.h"
#include "vire/vire.h"
#include <quiche.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <uv.h>
#include <uv/unix.h>

struct vire_node {
  vire_identity identity;
  vire_config config;

  uv_loop_t *loop;
  uv_udp_t udp;
  uv_timer_t timer;
  uv_signal_t sigint;
  uv_signal_t sigterm;

  quiche_config *quic_cfg;
  vire_peer *peers;
  int peer_count;

  vire_peer_connected_cb on_connected;
  vire_peer_disconnected_cb on_disconnected;
  vire_data_received_cb on_data;

  vire_signal_cb on_signal;

  int running;
  char data_dir[256];
};

int vire_crypto_ensure_cert(const char *data_dir);
int vire_crypto_generate_cert(const char *data_dir, const char *ip);

void flush_egress(vire_node *node, vire_peer *peer);
void on_recv(uv_udp_t *handle, ssize_t nread, const uv_buf_t *buf,
             const struct sockaddr *addr, unsigned flags);
void on_alloc(uv_handle_t *handle, size_t suggested, uv_buf_t *buf);
void on_timer(uv_timer_t *handle);

vire_peer *find_peer_by_id(vire_node *node, const uint8_t *node_id);
vire_peer *find_peer_by_conn(vire_node *node, quiche_conn *conn);
vire_peer *add_peer(vire_node *node);
void remove_peer(vire_node *node, vire_peer *peer);

int send_vire_hello(vire_node *node, vire_peer *peer);
int handle_vire_hello(vire_node *node, vire_peer *peer, const uint8_t *data,
                      size_t len);

#endif
