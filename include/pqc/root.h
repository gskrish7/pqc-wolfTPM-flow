#ifndef PQC_ROOT_H
#define PQC_ROOT_H
#include <wolftpm/tpm2_wrap.h>

/* Caller owns the loaded key and exclusive use of the crypto callback slot.
 * Returns the DER length on success or a negative error. */
int pqc_root_der(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *root, byte *der, word32 capacity);
int pqc_verify_root(const WOLFTPM2_KEY *root, const byte *der, word32 length);
int pqc_csr_der(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *key, byte *der, word32 capacity);
int pqc_verify_csr(const WOLFTPM2_KEY *key, const byte *der, word32 length);
int pqc_issue_device(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *key,
    const byte *ca, int ca_len, const byte *csr, word32 csr_len,
    byte *out, word32 capacity);
int pqc_issue_listener(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *key,
    const byte *ca, int ca_len, WOLFTPM2_KEY *listener, byte *out, word32 capacity);
#endif
