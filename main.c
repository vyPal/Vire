#include <asm-generic/errno-base.h>
#include <blake3.h>
#include <errno.h>
#include <linux/limits.h>
#include <netinet/in.h>
#include <quiche.h>
#include <sodium.h>
#include <sodium/crypto_sign.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <uv.h>
#include <uv/unix.h>

#define MAGIC_NUMBER 0x56495245
#define CURRENT_VERSION 1

#define LOCAL_PORT 4433
#define MAX_DATAGRAM_SIZE 1350

#define QCHECK(x)                                                              \
  do {                                                                         \
    ssize_t rc = (x);                                                          \
    if (rc < 0)                                                                \
      fprintf(stderr, "%s failed: %zd\n", #x, rc);                             \
  } while (0)

typedef struct {
  uint8_t pubkey[32];
  uint8_t seckey[64];
  uint8_t node_id[32];
} vire_identity;

int vire_identity_generate(vire_identity *id) {
  crypto_sign_keypair(id->pubkey, id->seckey);

  blake3_hasher h;
  blake3_hasher_init(&h);
  blake3_hasher_update(&h, id->pubkey, 32);
  blake3_hasher_finalize(&h, id->node_id, 32);

  return 0;
}

typedef struct {
  uint32_t magic;
  uint32_t version;
  vire_identity ident;
} vire_identity_file;

int get_identity(vire_identity *id) {
  const char *homedir = getenv("HOME");
  if (homedir == NULL) {
    fprintf(stderr, "Unable to find home directory\n");
    return 1;
  }

  char dir_path[PATH_MAX];
  snprintf(dir_path, sizeof(dir_path), "%s/.vire", homedir);

  if (mkdir(dir_path, 0700) == -1) {
    if (errno != EEXIST) {
      fprintf(stderr, "Error creating directory\n");
      return 1;
    }
  }

  char file_path[PATH_MAX];
  snprintf(file_path, sizeof(file_path), "%s/identity.bin", dir_path);

  FILE *fp = fopen(file_path, "rb");
  if (fp) {
    vire_identity_file file;
    if (fread(&file, sizeof(vire_identity_file), 1, fp) != 1) {
      fclose(fp);
      return 1;
    }

    fclose(fp);

    if (file.magic != MAGIC_NUMBER) {
      fprintf(stderr, "Wrong magic number\n");
      return 1;
    }

    if (file.version > CURRENT_VERSION) {
      fprintf(stderr, "Identity file made with newer version of program\n");
      return 1;
    }

    *id = file.ident;
  } else {
    fp = fopen(file_path, "wb");
    if (fp) {
      vire_identity_file file = {
          .magic = MAGIC_NUMBER,
          .version = CURRENT_VERSION,
      };

      vire_identity_generate(&file.ident);

      *id = file.ident;

      fwrite(&file, sizeof(vire_identity_file), 1, fp);

      fclose(fp);
    } else {
      fprintf(stderr, "Error creating identity file\n");
      return 1;
    }
  }

  return 0;
}

void byte_to_hex(const uint8_t *bytes, size_t len, char *output) {
  for (size_t i = 0; i < len; i++) {
    sprintf(output + (i * 2), "%02x", bytes[i]);
  }
  output[len * 2] = '\0';
}

typedef struct {
  uv_udp_t udp;
  uv_timer_t timer;
  quiche_conn *conn;
  struct sockaddr_storage peer_addr;
  quiche_config *cfg;
  int is_server;
  int sent;
} app_ctx_t;

void udp_debug_log(uv_udp_send_t *req, int status) {
  if (status < 0) {
    fprintf(stderr, "UDP send failed: %s\n", uv_strerror(status));
  }
  free(req);
}

void flush_egress(app_ctx_t *ctx) {
  static uint8_t out[MAX_DATAGRAM_SIZE];
  quiche_send_info send_info;

  while (1) {
    ssize_t written = quiche_conn_send(ctx->conn, out, sizeof(out), &send_info);

    if (written == QUICHE_ERR_DONE) {
      break;
    }

    if (written < 0) {
      fprintf(stderr, "quiche_conn_send failed: %zd\n", written);
      break;
    }

    struct sockaddr_in *addr_in = (struct sockaddr_in *)&send_info.to;
    printf("Sending to %s:%d\n", inet_ntoa(addr_in->sin_addr),
           ntohs(addr_in->sin_port));

    uv_buf_t b = uv_buf_init((char *)out, written);

    uv_udp_send_t *req = malloc(sizeof(*req));
    printf("Sending QUIC packet (%zd bytes)\n", written);
    int result =
        uv_udp_send(req, &ctx->udp, &b, 1,
                    (const struct sockaddr *)&send_info.to, udp_debug_log);
    if (result < 0) {
      fprintf(stderr, "uv_udp_send failed: %s\n", uv_strerror(result));
      free(req);
    }
  }
}

void update_timer(app_ctx_t *ctx);

void on_timeout(uv_timer_t *handle) {
  app_ctx_t *ctx = handle->data;

  if (!ctx->conn) {
    return;
  }

  quiche_conn_on_timeout(ctx->conn);
  flush_egress(ctx);
  update_timer(ctx);
}

void update_timer(app_ctx_t *ctx) {
  if (!ctx->conn) {
    return;
  }

  uint64_t nanos = quiche_conn_timeout_as_nanos(ctx->conn);
  if (nanos == UINT64_MAX) {
    return;
  }

  uint64_t millis = nanos / 1000000;
  if (millis == 0)
    millis = 1;

  uv_timer_start(&ctx->timer, on_timeout, millis, 0);
}

void on_alloc(uv_handle_t *handle, size_t suggested, uv_buf_t *buf) {
  buf->base = malloc(suggested);
  buf->len = suggested;
}

void on_recv(uv_udp_t *handle, ssize_t nread, const uv_buf_t *buf,
             const struct sockaddr *addr, unsigned flags) {
  app_ctx_t *ctx = handle->data;
  if (nread <= 0) {
    if (buf->base)
      free(buf->base);
    return;
  }

  struct sockaddr_storage local_addr;
  int local_addr_len = sizeof(local_addr);
  uv_udp_getsockname(handle, (struct sockaddr *)&local_addr, &local_addr_len);

  if (ctx->is_server && !ctx->conn) {
    uint8_t scid[QUICHE_MAX_CONN_ID_LEN];
    uint8_t dcid[QUICHE_MAX_CONN_ID_LEN];
    uint8_t odcid[QUICHE_MAX_CONN_ID_LEN];
    size_t scid_len = sizeof(scid), dcid_len = sizeof(dcid),
           odcid_len = sizeof(odcid);
    uint8_t token[128];
    size_t token_len = sizeof(token);
    uint32_t version;
    uint8_t ty;
    QCHECK(quiche_header_info((uint8_t *)buf->base, nread,
                              QUICHE_MAX_CONN_ID_LEN, &version, &ty, scid,
                              &scid_len, dcid, &dcid_len, token, &token_len));

    memcpy(odcid, dcid, dcid_len);
    odcid_len = dcid_len;

    printf("peer sa_family = %d\n", addr->sa_family);

    memcpy(&ctx->peer_addr, addr,
           (addr->sa_family == AF_INET) ? sizeof(struct sockaddr_in)
                                        : sizeof(struct sockaddr_in6));

    ctx->conn = quiche_accept(
        dcid, dcid_len, odcid, odcid_len, (struct sockaddr *)&local_addr,
        local_addr_len, (struct sockaddr *)addr,
        (addr->sa_family == AF_INET) ? sizeof(struct sockaddr_in)
                                     : sizeof(struct sockaddr_in6),
        ctx->cfg);
  }

  if (!ctx->conn) {
    free(buf->base);
    return;
  }

  quiche_recv_info recv_info = {.from = (struct sockaddr *)addr,
                                .from_len = (addr->sa_family == AF_INET)
                                                ? sizeof(struct sockaddr_in)
                                                : sizeof(struct sockaddr_in6),
                                .to = (struct sockaddr *)&local_addr,
                                .to_len = local_addr_len};

  ssize_t done =
      quiche_conn_recv(ctx->conn, (uint8_t *)buf->base, nread, &recv_info);
  if (done < 0) {
    fprintf(stderr, "quiche_conn_recv failed: %zd\n", done);
    free(buf->base);
    return;
  }

  printf("%s: processed QUIC packet (%zd bytes), is_established=%d, "
         "is_in_early_data=%d\n",
         ctx->is_server ? "Server" : "Client", done,
         quiche_conn_is_established(ctx->conn),
         quiche_conn_is_in_early_data(ctx->conn));

  if (quiche_conn_is_established(ctx->conn) && !ctx->sent) {
    printf("%s: handshake completed! Sending data...\n",
           ctx->is_server ? "Server" : "Client");
    uint64_t error_code;
    ssize_t sent = quiche_conn_stream_send(
        ctx->conn, 0, (uint8_t *)"Hello, World!", 13, true, &error_code);
    if (sent < 0) {
      fprintf(stderr, "quiche_conn_stream_send failed: %zd\n", sent);
    } else {
      printf("Queued %zd bytes on stream 0\n", sent);
      ctx->sent = 1;
    }
  }

  if (quiche_conn_is_established(ctx->conn)) {
    uint8_t stream_buf[1024];
    bool fin;
    uint64_t error_code;
    ssize_t s_read = quiche_conn_stream_recv(ctx->conn, 0, stream_buf, 1024,
                                             &fin, &error_code);
    if (s_read > 0) {
      if (ctx->is_server) {
        printf("Server: Received '%.*s', echoing...\n", (int)s_read,
               stream_buf);
        QCHECK(quiche_conn_stream_send(ctx->conn, 0, stream_buf, s_read, true,
                                       &error_code));
      } else {
        printf("Client: Received Echo: '%.*s'\n", (int)s_read, stream_buf);
        quiche_conn_close(ctx->conn, true, 0, (uint8_t *)"Done", 4);
      }
    }
  }

  flush_egress(ctx);
  update_timer(ctx);
  free(buf->base);
}

void debug_log(const char *line, void *argp) {
  fprintf(stderr, "quiche debug: %s\n", line);
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr,
            "Please specify whether to run as server (s) or client (c)");
    return 1;
  }

  if (sodium_init() < 0) {
    fprintf(stderr, "libsodium failed to init\n");
    return 1;
  }

  vire_identity identity;
  if (get_identity(&identity) != 0) {
    fprintf(stderr, "Failed to get identity\n");
  }

  char hex_str[65];
  byte_to_hex(identity.node_id, 32, hex_str);
  printf("NodeID: %s\n", hex_str);

  // quiche_enable_debug_logging(debug_log, NULL);

  quiche_config *cfg = quiche_config_new(QUICHE_PROTOCOL_VERSION);
  quiche_config_set_initial_max_data(cfg, 10000);
  quiche_config_set_initial_max_stream_data_bidi_local(cfg, 10000);
  quiche_config_set_initial_max_stream_data_bidi_remote(cfg, 10000);
  quiche_config_set_initial_max_stream_data_uni(cfg, 10000);
  quiche_config_set_max_recv_udp_payload_size(cfg, MAX_DATAGRAM_SIZE);
  quiche_config_set_max_send_udp_payload_size(cfg, MAX_DATAGRAM_SIZE);
  quiche_config_set_initial_max_streams_bidi(cfg, 1);
  quiche_config_set_application_protos(cfg, (uint8_t *)"\x0avire-proto", 11);
  quiche_config_enable_early_data(cfg);
  quiche_config_verify_peer(cfg, false);
  quiche_config_grease(cfg, false);

  if (argv[1][0] == 's') {
    int cert_result =
        quiche_config_load_cert_chain_from_pem_file(cfg, "cert.crt");
    int key_result = quiche_config_load_priv_key_from_pem_file(cfg, "cert.key");

    printf("Cert load result: %d, Key load result: %d\n", cert_result,
           key_result);
    if (cert_result < 0 || key_result < 0) {
      fprintf(stderr, "Failed to load certificate or key!\n");
      return 1;
    }
  }

  uv_loop_t *loop = uv_default_loop();
  app_ctx_t ctx = {
      .is_server = argv[1][0] == 's',
      .cfg = cfg,
  };
  loop->data = &ctx;

  uv_udp_init(loop, &ctx.udp);
  uv_timer_init(loop, &ctx.timer);

  ctx.udp.data = &ctx;
  ctx.timer.data = &ctx;

  struct sockaddr_in addr;
  if (argv[1][0] == 's') {
    uv_ip4_addr("0.0.0.0", LOCAL_PORT, &addr);
    uv_udp_bind(&ctx.udp, (const struct sockaddr *)&addr, 0);
  } else {
    uv_ip4_addr("127.0.0.1", LOCAL_PORT, &addr);
    struct sockaddr_in local_client;
    uv_ip4_addr("0.0.0.0", 0, &local_client);
    uv_udp_bind(&ctx.udp, (const struct sockaddr *)&local_client, 0);

    struct sockaddr_storage actual_local;
    int actual_local_len = sizeof(actual_local);
    uv_udp_getsockname(&ctx.udp, (struct sockaddr *)&actual_local,
                       &actual_local_len);

    uint8_t scid[QUICHE_MAX_CONN_ID_LEN];
    size_t scid_len = QUICHE_MAX_CONN_ID_LEN;
    for (size_t i = 0; i < scid_len; i++) {
      scid[i] = rand() & 0xff;
    }

    ctx.conn =
        quiche_connect("localhost", scid, scid_len,
                       (const struct sockaddr *)&actual_local, actual_local_len,
                       (const struct sockaddr *)&addr, sizeof(addr), ctx.cfg);

    flush_egress(&ctx);
    update_timer(&ctx);
  }

  uv_udp_recv_start(&ctx.udp, on_alloc, on_recv);

  return uv_run(loop, UV_RUN_DEFAULT);
}
