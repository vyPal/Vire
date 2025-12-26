#include "../vire_internal.h"
#include <linux/limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

int vire_crypto_generate_cert(const char *data_dir, const char *ip) {
  if (!data_dir)
    return -1;

  char cert_path[PATH_MAX];
  char key_path[PATH_MAX];
  snprintf(cert_path, sizeof(cert_path), "%s/cert.crt", data_dir);
  snprintf(key_path, sizeof(key_path), "%s/cert.key", data_dir);

  if (access(cert_path, F_OK) == 0 && access(key_path, F_OK) == 0)
    return 0;

  char cmd[1024];
  if (ip) {
    snprintf(cmd, sizeof(cmd),
             "openssl req -x509 -newkey rsa:2048 -keyout %s -out %s "
             "-days 3650 -nodes -subj \"/CN=%s\" "
             "-addext \"subjectAltName=IP:%s\" 2>/dev/null",
             key_path, cert_path, ip, ip);
  } else {
    snprintf(cmd, sizeof(cmd),
             "openssl req -x509 -newkey rsa:2048 -keyout %s -out %s "
             "-days 3650 -nodes -subj \"/CN=localhost\" "
             "-addext \"subjectAltName=IP:127.0.0.1\" 2>/dev/null",
             key_path, cert_path);
  }

  int ret = system(cmd);
  if (ret != 0) {
    fprintf(stderr, "Failed to generate certificate\n");
    return -1;
  }

  chmod(key_path, 0600);
  chmod(cert_path, 0644);

  return 0;
}

int vire_crypto_ensure_cert(const char *data_dir) {
  return vire_crypto_generate_cert(data_dir, NULL);
}
