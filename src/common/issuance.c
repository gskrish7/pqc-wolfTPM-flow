#include "pqc/issuance.h"
#include "pqc/root.h"
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "pqc/api_trace.h"

int pqc_issuer_open(PqcIssuer *issuer)
{
    int dir = pqc_role_dir("pki-root");
    if (dir < 0)
        return -1;
    byte blob[sizeof(issuer->root.blob)+8], pem[12288];
    int b = pqc_read(dir, "root.blob", blob, sizeof(blob));
    int p = pqc_read(dir, "root-ca.crt.pem", pem, sizeof(pem));
    int partial = pqc_read(dir, ".pending", issuer->der, sizeof(issuer->der));
    close(dir);
    if (partial || b <= 0 || p <= 0)
        return -1;
    issuer->length = wc_CertPemToDer(pem, p, issuer->der, sizeof(issuer->der), CERT_TYPE);
    if (issuer->length <= 0 || pqc_identity_open(&issuer->root, "PQC_ROOT_AUTH", blob, b))
        return -1;
    if (pqc_verify_root((WOLFTPM2_KEY *)&issuer->root.blob, issuer->der, issuer->length) ||
        pqc_prove_auth(&issuer->root)) {
        pqc_identity_close(&issuer->root);
        return -1;
    }
    return 0;
}

int pqc_credentials(PqcEnrollmentRequest *request)
{
    const char *user = getenv("PQC_DEMO_USER");
    const char *pass = getenv("PQC_DEMO_PASSWORD");
    if (!user)
        user = "server-01";
    if (!pass)
        pass = "demo-only";
    if (!*user || !*pass || strlen(user) > PQC_USERNAME_MAX || strlen(pass) > PQC_PASSWORD_MAX)
        return -1;
    strcpy(request->username, user);
    strcpy(request->password, pass);
    return 0;
}

static int authorized(const PqcEnrollmentRequest *request)
{
    PqcEnrollmentRequest expected = {0};
    int ok = !pqc_credentials(&expected) &&
        !wc_ConstantCompare((const byte *)expected.username,
            (const byte *)request->username, sizeof(expected.username)) &&
        !wc_ConstantCompare((const byte *)expected.password,
            (const byte *)request->password, sizeof(expected.password));
    TPM2_ForceZero(&expected, sizeof(expected));
    return ok;
}

void pqc_issue(PqcIssuer *issuer, const PqcEnrollmentRequest *request,
    PqcEnrollmentResponse *response)
{
    memset(response, 0, sizeof(*response));
    response->protocol_version = PQC_ENROLLMENT_VERSION;
    response->result_code = PQC_RESULT_DENIED;
    if (request->protocol_version != PQC_ENROLLMENT_VERSION ||
        !request->csr_der_len || request->csr_der_len > PQC_CSR_MAX_DER)
        response->result_code = PQC_RESULT_INVALID;
    else if (authorized(request)) {
        int n = pqc_issue_device(&issuer->root.dev, (WOLFTPM2_KEY *)&issuer->root.blob,
            issuer->der, issuer->length, request->csr_der, (word32)request->csr_der_len,
            response->certificate_der, sizeof(response->certificate_der));
        if (n > 0) {
            response->result_code = PQC_RESULT_OK;
            response->certificate_der_len = (size_t)n;
        }
        else if (n < 0)
            response->result_code = PQC_RESULT_INTERNAL;
    }
    if (response->result_code)
        strcpy(response->diagnostic, "Enrollment rejected");
    fprintf(stderr, "Enrollment result %u\n", (unsigned)response->result_code);
}
