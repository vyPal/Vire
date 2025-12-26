#include "vire/config.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

vire_peer_list *vire_config_load_peers(const char *config_path) {
  FILE *fp = fopen(config_path, "r");
  if (!fp) {
    fprintf(stderr, "Could not open config file: %s\n", config_path);
    return NULL;
  }

  vire_peer_list *list = calloc(1, sizeof(vire_peer_list));
  if (!list) {
    fclose(fp);
    return NULL;
  }

  char line[256];
  while (fgets(line, sizeof(line), fp)) {
    if (line[0] == '#' || line[0] == '\n')
      continue;

    if (strncmp(line, "peer=", 5) == 0) {
      peer_addr *addr = calloc(1, sizeof(peer_addr));
      if (!addr)
        continue;

      char *peer_str = line + 5;
      char *colon = strchr(peer_str, ':');
      if (colon) {
        size_t ip_len = colon - peer_str;
        if (ip_len >= sizeof(addr->ip))
          ip_len = sizeof(addr->ip) - 1;

        strncpy(addr->ip, peer_str, ip_len);
        addr->ip[ip_len] = '\0';
        addr->port = atoi(colon + 1);

        addr->next = list->peers;
        list->peers = addr;
        list->peer_count++;
      } else {
        free(addr);
      }
    }
  }

  fclose(fp);
  return list;
}

void vire_config_free_peers(vire_peer_list *list) {
  if (!list)
    return;

  while (list->peers) {
    peer_addr *next = list->peers->next;
    free(list->peers);
    list->peers = next;
  }

  free(list);
}
