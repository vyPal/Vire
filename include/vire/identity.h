#ifndef VIRE_IDENTITY_H
#define VIRE_IDENTITY_H

#include <stddef.h>
#include <stdint.h>

#define VIRE_MAGIC_NUMBER 0x56495245
#define VIRE_CURRENT_VERSION 1

typedef struct {
  uint8_t pubkey[32];
  uint8_t seckey[64];
  uint8_t node_id[32];
} vire_identity;

typedef struct {
  uint32_t magic;
  uint32_t version;
  vire_identity ident;
} vire_identity_file;

int vire_identity_generate(vire_identity *id);

int vire_identity_load(vire_identity *id, const char *data_dir);

int vire_identity_save(const vire_identity *id, const char *data_dir);

int vire_identity_sign(const vire_identity *id, const uint8_t *data,
                       size_t data_len, uint8_t *signature);

int vire_identity_verify(const uint8_t *pubkey, const uint8_t *data,
                         size_t data_len, const uint8_t *signature);

#endif
