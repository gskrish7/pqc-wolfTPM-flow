#include "pqc/enroll.h"
#include "pqc/tls.h"
#include "pqc/issuance.h"
#include "pqc/peer.h"
#include <wolfssl/wolfcrypt/asn_public.h>
#include "pqc/identity.h"
#include "pqc/root.h"
#include "pqc/enrollment_wire.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "pqc/api_trace.h"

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

static int exchange(int dir, WOLFSSL *ssl)
{
    PqcEnrollmentRequest request = {.protocol_version=PQC_ENROLLMENT_VERSION};
    PqcEnrollmentResponse response;
    byte buffer[PQC_ENROLLMENT_MAX_FRAME], frame[sizeof(buffer)+4];
    byte ca[PQC_CERT_MAX_DER];
    PqcIdentity id;
    byte blob[sizeof(id.blob)+8];
    size_t length, size;
    int rc = -1;
    int n = pqc_read(dir,"device.csr.der",request.csr_der,sizeof(request.csr_der));
    if (n <= 0 || pqc_credentials(&request))
        goto done;
    request.csr_der_len = n;
    if (!pqc_enrollment_request_encode(&request,buffer,sizeof(buffer),&length) ||
        !pqc_frame_encode(buffer,length,frame,sizeof(frame),&size) ||
        pqc_send(ssl,frame,size) ||
        !pqc_frame_read(pqc_receive,ssl,buffer,sizeof(buffer),&length) ||
        !pqc_enrollment_response_decode(buffer,length,&response) ||
        response.result_code != PQC_RESULT_OK)
        goto done;
    int b = pqc_read(dir,"device.blob",blob,sizeof(blob));
    int anchor = pqc_anchor(ca,sizeof(ca));
    if (b <= 0 || anchor <= 0 || pqc_identity_open(&id,"PQC_DEVICE_AUTH",blob,b))
        goto done;
    if (!pqc_verify_peer(ca,anchor,response.certificate_der,response.certificate_der_len,
            "127.0.0.1",(WOLFTPM2_KEY *)&id.blob,time(NULL))) {
        int pem = wc_DerToPem(response.certificate_der,response.certificate_der_len,
            buffer,sizeof(buffer),CERT_TYPE);
        if (pem > 0)
            rc = pqc_write_public(dir,"device.crt.pem",buffer,pem,1);
    }
    pqc_identity_close(&id);
done:
    TPM2_ForceZero(&request,sizeof(request));
    TPM2_ForceZero(buffer,sizeof(buffer));
    TPM2_ForceZero(frame,sizeof(frame));
    return rc;
}

int pqc_enroll(int csr_only)
{
    int dir = pqc_role_dir("enrollment-client");
    if (dir < 0)
        return -1;
    int rc = prepare(dir);
    if (!rc && !csr_only) {
        PqcTls tls;
        rc = pqc_connect(&tls,PQC_ENROLL_PORT,PQC_LISTENER,WOLFSSL_ECC_SECP256R1);
        if (!rc) {
            rc = exchange(dir,tls.ssl);
            pqc_tls_close(&tls);
        }
    }
    close(dir);
    return rc;
}
