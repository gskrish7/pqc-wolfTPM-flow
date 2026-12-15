#ifndef PQC_IDENTITY_H
#define PQC_IDENTITY_H
#include "pqc/tpm_trace.h"
typedef struct {
    WOLFTPM2_DEV dev;
    PqcTpmTrace trace;
    WOLFTPM2_KEYBLOB blob;
    int active;
    int loaded;
} PqcIdentity;

int pqc_identity_open(PqcIdentity *id, const char *role_env, byte *encoded, int size);
int pqc_prove_auth(PqcIdentity *id);
void pqc_identity_close(PqcIdentity *id);
int pqc_role_dir(const char *role);
int pqc_read(int dir, const char *name, byte *data, size_t capacity);
int pqc_publish(int dir, const char *blob_name, const char *public_name,
    PqcIdentity *id, const byte *data, size_t size);
int pqc_write_public(int dir, const char *name, const byte *data, size_t size, int replace);
#endif
