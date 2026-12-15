#include "pqc/enroll.h"
#include "pqc/tls.h"
#include "pqc/issuance.h"
#include <stdio.h>
#include <unistd.h>
#include "pqc/api_trace.h"

static int exchange(PqcTls *tls)
{
    PqcEnrollmentRequest request;
    PqcEnrollmentResponse response;
    PqcIssuer issuer;
    byte buffer[PQC_ENROLLMENT_MAX_FRAME], frame[sizeof(buffer)+4];
    size_t length, size;
    int rc = -1;
    if (!pqc_frame_read(pqc_receive,tls->ssl,buffer,sizeof(buffer),&length) ||
        !pqc_enrollment_request_decode(buffer,length,&request)) {
        fputs("Enrollment rejected: invalid frame or request\n",stderr);
        goto done;
    }
    /* TLS 1.3 CertificateVerify has finished. Release the listener slot
     * before loading the issuer for this one request. */
    wolfTPM2_ClearCryptoDevCb(&tls->identity.dev,tls->callback_id);
    tls->callback_id = INVALID_DEVID;
    pqc_identity_close(&tls->identity);
    if (pqc_issuer_open(&issuer))
        goto done;
    pqc_issue(&issuer,&request,&response);
    pqc_identity_close(&issuer.root);
    if (pqc_enrollment_response_encode(&response,buffer,sizeof(buffer),&length) &&
        pqc_frame_encode(buffer,length,frame,sizeof(frame),&size))
        rc = pqc_send(tls->ssl,frame,size);
done:
    TPM2_ForceZero(&request,sizeof(request));
    TPM2_ForceZero(buffer,sizeof(buffer));
    return rc;
}

int main(void)
{
    int fd = pqc_listen(PQC_ENROLL_PORT);
    PqcTls tls;
    if (fd < 0 || pqc_accept(&tls,fd,1,WOLFSSL_ECC_SECP256R1)) {
        fputs("Enrollment listener failed\n",stderr);
        return 1;
    }
    close(fd);
    int rc = exchange(&tls);
    pqc_tls_close(&tls);
    return rc != 0;
}
