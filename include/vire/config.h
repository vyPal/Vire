#ifndef VIRE_CONFIG_H
#define VIRE_CONFIG_H

#include <stdint.h>

typedef struct peer_addr {
  char ip[46]; // POSIX IPv6 max len
  uint16_t port;
  struct peer_addr *next;
} peer_addr;

typedef struct {
  peer_addr *peers;
  int peer_count;
} vire_peer_list;

vire_peer_list *vire_config_load_peers(const char *config_path);

void vire_config_free_peers(vire_peer_list *list);

#endif
