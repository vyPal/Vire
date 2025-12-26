#ifndef VIRE_H
#define VIRE_H

#include "vire/network.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vire_node vire_node;
typedef struct vire_peer vire_peer;

#define VIRE_OK 0
#define VIRE_ERR_INIT -1
#define VIRE_ERR_CONFIG -2
#define VIRE_ERR_IDENTITY -3
#define VIRE_ERR_NETWORK -4
#define VIRE_ERR_CRYPTO -5

typedef struct {
  const char *config_path;
  const char *data_dir;
  uint16_t listen_port;
  int max_peers;
} vire_config;

typedef void (*vire_peer_connected_cb)(vire_node *node, const uint8_t *peer_id);
typedef void (*vire_peer_disconnected_cb)(vire_node *node,
                                          const uint8_t *peer_id);
typedef void (*vire_data_received_cb)(vire_node *node, const uint8_t *peer_id,
                                      const uint8_t *data, size_t len);
typedef void (*vire_signal_cb)(vire_node *node, int signum);

int vire_init(void);

vire_node *vire_node_new(const vire_config *config);

void vire_node_set_peer_connected_cb(vire_node *node,
                                     vire_peer_connected_cb cb);
void vire_node_set_peer_disconnected_cb(vire_node *node,
                                        vire_peer_disconnected_cb cb);
void vire_node_set_data_received_cb(vire_node *node, vire_data_received_cb cb);

int vire_node_start(vire_node *node);
int vire_node_run(vire_node *node);
void vire_node_stop(vire_node *node);

int vire_node_setup_signal_handler(vire_node *node, vire_signal_cb cb);

int vire_node_send(vire_node *node, const uint8_t *peer_id, const uint8_t *data,
                   size_t len);

const uint8_t *vire_node_get_id(vire_node *node);
int vire_node_get_peers(vire_node *node, uint8_t **peer_ids, size_t *count);

void vire_node_free(vire_node *node);
void vire_cleanup(void);

#ifdef __cplusplus
}
#endif

#endif
