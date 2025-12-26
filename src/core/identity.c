#include "vire/identity.h"
#include <asm-generic/errno-base.h>
#include <blake3.h>
#include <errno.h>
#include <sodium.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

int vire_identity_generate(vire_identity *id) {
  if (!id)
    return -1;

  crypto_sign_keypair(id->pubkey, id->seckey);

  blake3_hasher h;
  blake3_hasher_init(&h);
  blake3_hasher_update(&h, id->pubkey, 32);
  blake3_hasher_finalize(&h, id->node_id, 32);

  return 0;
}

int vire_identity_load(vire_identity *id, const char *data_dir) {
  if (!id || !data_dir)
    return -1;

  if (mkdir(data_dir, 0700) == -1) {
    if (errno != EEXIST) {
      fprintf(stderr, "Error creating directory\n");
      return 1;
    }
  }

  char file_path[PATH_MAX];
  snprintf(file_path, sizeof(file_path), "%s/identity.bin", data_dir);

  FILE *fp = fopen(file_path, "rb");
  if (fp) {
    vire_identity_file file;
    if (fread(&file, sizeof(vire_identity_file), 1, fp) != 1) {
      fclose(fp);
      return 1;
    }

    fclose(fp);

    if (file.magic != VIRE_MAGIC_NUMBER) {
      fprintf(stderr, "Wrong magic number\n");
      return 1;
    }

    if (file.version > VIRE_CURRENT_VERSION) {
      fprintf(stderr, "Identity file made with newer version of program\n");
      return 1;
    }

    *id = file.ident;
    return 0;
  }

  if (vire_identity_generate(id) < 0) {
    fprintf(stderr, "Failed to generate identity\n");
    return -1;
  }

  return vire_identity_save(id, data_dir);
}

int vire_identity_save(const vire_identity *id, const char *data_dir) {
  if (!id || !data_dir)
    return -1;

  char file_path[PATH_MAX];
  snprintf(file_path, sizeof(file_path), "%s/identity.bin", data_dir);

  FILE *fp = fopen(file_path, "wb");
  if (!fp) {
    fprintf(stderr, "Error creating identity file: %s\n", strerror(errno));
    return -1;
  }

  vire_identity_file file = {.magic = VIRE_MAGIC_NUMBER,
                             .version = VIRE_CURRENT_VERSION,
                             .ident = *id};

  if (fwrite(&file, sizeof(vire_identity_file), 1, fp) != 1) {
    fclose(fp);
    fprintf(stderr, "Failed to write identity file\n");
    return -1;
  }

  fclose(fp);
  return 0;
}

int vire_identity_sign(const vire_identity *id, const uint8_t *data,
                       size_t data_len, uint8_t *signature) {
  if (!id || !data || !signature)
    return -1;

  unsigned long long sig_len;
  if (crypto_sign_detached(signature, &sig_len, data, data_len, id->seckey) !=
      0) {
    return -1;
  }

  return 0;
}

int vire_identity_verify(const uint8_t *pubkey, const uint8_t *data,
                         size_t data_len, const uint8_t *signature) {
  if (!pubkey || !data || !signature)
    return -1;

  return crypto_sign_verify_detached(signature, data, data_len, pubkey);
}
