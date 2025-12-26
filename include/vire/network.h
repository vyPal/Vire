#ifndef VIRE_NETWORK_H
#define VIRE_NETWORK_H

#include "identity.h"

#include <quiche.h>
#include <stdint.h>
#include <sys/socket.h>

typedef struct {
  uint32_t magic;
  uint32_t version;
  uint8_t pubkey[32];
  uint8_t signature[64]; // Signature over (magic || version || pubkey)
} __attribute__((packed)) vire_hello_packet;

typedef enum {
  VIRE_CONN_IDLE,
  VIRE_CONN_HANDSHAKE,
  VIRE_CONN_AWAITING_HELLO,
  VIRE_CONN_ESTABLISHED,
  VIRE_CONN_FAILED,
  VIRE_CONN_CLOSED
} vire_conn_state;

typedef struct vire_peer {
  uint8_t node_id[32];
  uint8_t pubkey[32];
  uint32_t version;
  struct sockaddr_storage addr;
  quiche_conn *conn;
  vire_conn_state state;
  int is_initiator;
  struct vire_peer *next;
} vire_peer;

int vire_hello_create(vire_hello_packet *pkt, const vire_identity *id);

int vire_hello_verify(const vire_hello_packet *pkt);

void vire_hello_get_node_id(const vire_hello_packet *pkt, uint8_t *node_id);

#endif
