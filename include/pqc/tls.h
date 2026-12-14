#ifndef PQC_TLS_H
#define PQC_TLS_H
#include "pqc/identity.h"
#include "pqc/enrollment_wire.h"
#include <wolfssl/ssl.h>

#define PQC_LISTENER "enrollment.test"
typedef struct {
    WOLFSSL_CTX *ctx;
    WOLFSSL *ssl;
    int fd;
    int callback_id;
    TpmCryptoDevCtx callback;
    unsigned signs;
    PqcIdentity identity;
} PqcTls;

int pqc_anchor(byte *der, int capacity);
int pqc_listener_setup(void);
int pqc_listen(unsigned port);
int pqc_accept(PqcTls *tls, int server, int enrollment, int group);
int pqc_connect(PqcTls *tls, unsigned port, const char *name, int group);
void pqc_tls_close(PqcTls *tls);
int pqc_send(WOLFSSL *ssl, const byte *data, size_t length);
size_t pqc_receive(void *ssl, byte *data, size_t capacity);
#endif
