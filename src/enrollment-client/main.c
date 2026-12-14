#include "pqc/identity.h"
#include "pqc/root.h"
#include "pqc/enrollment_wire.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int prepare(int dir)
{
    PqcIdentity id;
    byte blob[sizeof(id.blob)+8], csr[PQC_CSR_MAX_DER];
    int b = pqc_read(dir, "device.blob", blob, sizeof(blob));
    int n = pqc_read(dir, "device.csr.der", csr, sizeof(csr));
    if (b < 0 || n < 0 || !!b != !!n ||
        pqc_read(dir, ".pending", csr, sizeof(csr)) != 0 ||
        pqc_identity_open(&id, "PQC_DEVICE_AUTH", blob, b))
        return -1;
    WOLFTPM2_KEY *key = (WOLFTPM2_KEY *)&id.blob;
    int rc = -1;
    if (!b) {
        n = pqc_csr_der(&id.dev, key, csr, sizeof(csr));
        if (n > 0)
            rc = pqc_publish(dir, "device.blob", "device.csr.der", &id, csr, n);
    }
    else if (!pqc_verify_csr(key, csr, n))
        rc = pqc_prove_auth(&id);
    pqc_identity_close(&id);
    return rc;
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "--csr-only")) {
        fprintf(stderr, "usage: enrollment-client --csr-only\n");
        return 2;
    }
    int dir = pqc_role_dir("enrollment-client");
    int rc = dir < 0 ? -1 : prepare(dir);
    if (dir >= 0)
        close(dir);
    if (rc)
        fprintf(stderr, "Device CSR failed. Check fwTPM, authorization and identity files.\n");
    else
        puts("Verified TPM-backed ML-DSA-44 CSR");
    return rc != 0;
}
