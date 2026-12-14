#include "pqc/identity.h"
#include "pqc/root.h"
#include <wolfssl/wolfcrypt/asn_public.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int provision(int dir)
{
    PqcIdentity id;
    byte blob[sizeof(id.blob)+8], pem[12288], der[8192];
    int b = pqc_read(dir, "root.blob", blob, sizeof(blob));
    int p = pqc_read(dir, "root-ca.crt.pem", pem, sizeof(pem));
    if (b < 0 || p < 0 || !!b != !!p ||
        pqc_read(dir, ".pending", der, sizeof(der)) != 0 ||
        pqc_identity_open(&id, "PQC_ROOT_AUTH", blob, b))
        return -1;
    WOLFTPM2_KEY *key = (WOLFTPM2_KEY *)&id.blob;
    int rc = -1;
    if (!b) {
        int n = pqc_root_der(&id.dev, key, der, sizeof(der));
        if (n > 0)
            p = wc_DerToPem(der, n, pem, sizeof(pem), CERT_TYPE);
        if (p > 0)
            rc = pqc_publish(dir, "root.blob", "root-ca.crt.pem", &id, pem, p);
    }
    else {
        int n = wc_CertPemToDer(pem, p, der, sizeof(der), CERT_TYPE);
        byte canonical[sizeof(pem)];
        /* A successful Load alone does not authenticate the child. */
        if (n > 0 && wc_DerToPem(der, n, canonical, sizeof(canonical), CERT_TYPE) == p &&
            !memcmp(pem, canonical, p) && !pqc_verify_root(key, der, n)) {
            byte challenge[32], signature[2500];
            int len = sizeof(signature);
            TPM_HANDLE sequence = 0;
            if (!wolfTPM2_GetRandom(&id.dev, challenge, sizeof(challenge)) &&
                !wolfTPM2_SignSequenceStart(&id.dev, key, NULL, 0, &sequence) &&
                !wolfTPM2_SignSequenceComplete(&id.dev, sequence, key, challenge,
                    sizeof(challenge), signature, &len))
                rc = 0;
            else if (sequence) {
                WOLFTPM2_HANDLE h = {0};
                h.hndl = sequence;
                wolfTPM2_UnloadHandle(&id.dev, &h);
            }
        }
    }
    pqc_identity_close(&id);
    return rc;
}

int main(void)
{
    int dir = pqc_role_dir("pki-root");
    int rc = dir < 0 ? -1 : provision(dir);
    if (dir >= 0)
        close(dir);
    if (rc)
        fprintf(stderr, "Root provisioning failed. Check fwTPM, authorization and identity files.\n");
    else
        puts("Verified TPM-backed ML-DSA-44 root CA");
    return rc != 0;
}
