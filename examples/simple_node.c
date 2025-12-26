#include "vire/vire.h"
#include <stdio.h>
#include <stdlib.h>

static void print_hex(const uint8_t *data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    printf("%02x", data[i]);
  }
}

static void on_peer_connected(vire_node *node, const uint8_t *peer_id) {
  printf("Peer connected: ");
  print_hex(peer_id, 32);
  printf("\n");
}

static void on_peer_disconnected(vire_node *node, const uint8_t *peer_id) {
  printf("Peer disconnected: ");
  print_hex(peer_id, 32);
  printf("\n");
}

static void on_data_received(vire_node *node, const uint8_t *peer_id,
                             const uint8_t *data, size_t len) {
  printf("Data from ");
  print_hex(peer_id, 32);
  printf(": %.*s\n", (int)len, data);
}

static void on_signal(vire_node *node, int signum) {
  printf("\nReceived signal %d, gracefully shutting down...\n", signum);
  vire_node_stop(node);
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "Usage: %s <config_file>\n", argv[0]);
    return 1;
  }

  if (vire_init() != VIRE_OK) {
    fprintf(stderr, "Failed to initialize Vire\n");
    return 1;
  }

  vire_config config = {.config_path = argv[1],
                        .data_dir = NULL, // Will use ~/.vire
                        .listen_port = atoi(argv[2]),
                        .max_peers = 10};

  vire_node *node = vire_node_new(&config);
  if (!node) {
    fprintf(stderr, "Failed to create node\n");
    return 1;
  }

  const uint8_t *node_id = vire_node_get_id(node);
  printf("Node ID: ");
  print_hex(node_id, 32);
  printf("\n");

  vire_node_set_peer_connected_cb(node, on_peer_connected);
  vire_node_set_peer_disconnected_cb(node, on_peer_disconnected);
  vire_node_set_data_received_cb(node, on_data_received);

  if (vire_node_start(node) != VIRE_OK) {
    fprintf(stderr, "Failed to start node\n");
    vire_node_free(node);
    return 1;
  }

  if (vire_node_setup_signal_handler(node, on_signal) < 0) {
    fprintf(stderr, "Warning: Failed to setup signal handlers\n");
  }

  printf("Node started on port %d\n", config.listen_port);

  vire_node_run(node);

  vire_node_free(node);
  vire_cleanup();

  return 0;
}
