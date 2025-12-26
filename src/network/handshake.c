#include "vire/identity.h"
#include "vire/network.h"
#include <blake3.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int vire_hello_create(vire_hello_packet *pkt, const vire_identity *id) {
  if (!pkt || !id)
    return -1;

  memset(pkt, 0, sizeof(vire_hello_packet));

  pkt->magic = htonl(VIRE_MAGIC_NUMBER);
  pkt->version = htonl(VIRE_CURRENT_VERSION);
  memcpy(pkt->pubkey, id->pubkey, 32);

  uint8_t to_sign[40]; // magic || version || pubkey
  memcpy(to_sign, &pkt->magic, 4);
  memcpy(to_sign + 4, &pkt->version, 4);
  memcpy(to_sign + 8, pkt->pubkey, 32);

  if (vire_identity_sign(id, to_sign, 40, pkt->signature) < 0) {
    return -1;
  }

  return 0;
}

int vire_hello_verify(const vire_hello_packet *pkt) {
  if (!pkt)
    return -1;

  if (ntohl(pkt->magic) != VIRE_MAGIC_NUMBER) {
    fprintf(stderr, "Magic number mismatch\n");
    return -1;
  }

  uint32_t version = ntohl(pkt->version);
  if (version != VIRE_CURRENT_VERSION) {
    fprintf(stderr, "Version mismatch: got %u, expected %u\n", version,
            VIRE_CURRENT_VERSION);
    return -1;
  }

  uint8_t to_verify[40];
  memcpy(to_verify, &pkt->magic, 4);
  memcpy(to_verify + 4, &pkt->version, 4);
  memcpy(to_verify + 8, pkt->pubkey, 32);

  if (vire_identity_verify(pkt->pubkey, to_verify, 40, pkt->signature) < 0) {
    fprintf(stderr, "Signature verification failed\n");
    return -1;
  }

  return 0;
}

void vire_hello_get_node_id(const vire_hello_packet *pkt, uint8_t *node_id) {
  if (!pkt || !node_id)
    return;

  blake3_hasher h;
  blake3_hasher_init(&h);
  blake3_hasher_update(&h, pkt->pubkey, 32);
  blake3_hasher_finalize(&h, node_id, 32);
}
