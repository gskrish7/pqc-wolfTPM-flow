#include "pqc/tls.h"
#include "pqc/issuance.h"
#include "pqc/root.h"
#include "pqc/peer.h"
#include <wolfssl/wolfcrypt/asn_public.h>
#include <unistd.h>
#include "pqc/api_trace.h"

int pqc_anchor(byte *der, int capacity)
{
    int dir = pqc_role_dir("pki-root");
    if (dir < 0)
        return -1;
    byte pem[12288];
    int p = pqc_read(dir,"root-ca.crt.pem",pem,sizeof(pem));
    close(dir);
    return p > 0 ? wc_CertPemToDer(pem,p,der,capacity,CERT_TYPE) : -1;
}

int pqc_listener_setup(void)
{
    int dir = pqc_role_dir("enrollment-server");
    if (dir < 0)
        return -1;
    PqcIdentity listener;
    PqcIssuer issuer;
    byte blob[sizeof(listener.blob)+8], pem[12288], der[PQC_CERT_MAX_DER];
    int b = pqc_read(dir,"listener.blob",blob,sizeof(blob));
    int p = pqc_read(dir,"listener.crt.pem",pem,sizeof(pem));
    int rc = -1;
    if (b < 0 || p < 0 || !!p != !!b ||
        pqc_read(dir,".pending",der,sizeof(der)) ||
        pqc_identity_open(&listener,"PQC_LISTENER_AUTH",blob,b))
        goto done;
    WOLFTPM2_KEY *key = (WOLFTPM2_KEY *)&listener.blob;
    if (pqc_prove_auth(&listener))
        goto release;
    /* Only one active TPM context at a time. Keep the protected blob
     * and public part while the issuer owns the transport. */
    b = wolfTPM2_GetKeyBlobAsBuffer(blob,sizeof(blob),&listener.blob);
    pqc_identity_close(&listener);
    if (b <= 0 || wolfTPM2_SetKeyBlobFromBuffer(&listener.blob,blob,b) ||
        pqc_issuer_open(&issuer))
        goto done;
    int n = p ? wc_CertPemToDer(pem,p,der,sizeof(der),CERT_TYPE) :
        pqc_issue_listener(&issuer.root.dev,(WOLFTPM2_KEY *)&issuer.root.blob,
            issuer.der,issuer.length,key,der,sizeof(der));
    if (n > 0 && !pqc_verify_peer(issuer.der,issuer.length,der,n,PQC_LISTENER,key,time(NULL))) {
        if (p)
            rc = 0;
        else {
            p = wc_DerToPem(der,n,pem,sizeof(pem),CERT_TYPE);
            if (p > 0)
                rc = pqc_publish(dir,"listener.blob","listener.crt.pem",&listener,pem,p);
        }
    }
    pqc_identity_close(&issuer.root);
release:
    pqc_identity_close(&listener);
done:
    close(dir);
    return rc;
}
