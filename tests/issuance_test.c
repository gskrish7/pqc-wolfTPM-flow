#include "pqc/issuance.h"
#include "pqc/peer.h"
#include "pqc/lifecycle.h"
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"%d: %s\n",__LINE__,#x); return 1; } } while (0)

static int provision(const char *path, const char *arg)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        execl(path, path, arg, (char *)NULL);
        _exit(127);
    }
    int status;
    CHECK(waitpid(pid,&status,0)==pid && WIFEXITED(status));
    return WEXITSTATUS(status);
}

/* Real but untrusted external CSRs only for negative policy cases. */
static int forbidden(PqcEnrollmentRequest *r, int which)
{
    WC_RNG rng;
    wc_MlDsaKey key;
    Cert cert;
    DNS_entry extra = {.type=ASN_DNS_TYPE,.name="other",.len=5};
    DNS_entry ip = {.type=ASN_IP_TYPE,.name="\x7f\x00\x00\x01",.len=4};
    DNS_entry dns = {.type=ASN_DNS_TYPE,.name="localhost",.len=9,.next=&ip};
    if (which == 1)
        ip.next = &extra;
    CHECK(!wc_InitRng(&rng));
    CHECK(!wc_MlDsaKey_Init(&key,NULL,INVALID_DEVID));
    CHECK(!wc_MlDsaKey_SetParams(&key,which == 3 ? WC_ML_DSA_65 : WC_ML_DSA_44));
    CHECK(!wc_MlDsaKey_MakeKey(&key,&rng));
    CHECK(!wc_InitCert(&cert));
    cert.version = 0;
    cert.isCA = which == 2;
    int type = which == 3 ? ML_DSA_65_TYPE : ML_DSA_44_TYPE;
    cert.sigType = which == 3 ? CTC_ML_DSA_65 : CTC_ML_DSA_44;
    strcpy(cert.subject.commonName,which == 0 ? "server-02" : "server-01");
    CHECK(!wc_SetAltNamesFromList(&cert,&dns));
    int n = wc_MakeCertReq_ex(&cert,r->csr_der,sizeof(r->csr_der),type,&key);
    CHECK(n > 0);
    n = wc_SignCert_ex(n,cert.sigType,r->csr_der,sizeof(r->csr_der),type,&key,&rng);
    CHECK(n > 0);
    r->csr_der_len = n;
    wc_MlDsaKey_Free(&key);
    wc_FreeRng(&rng);
    return 0;
}

static byte other_ca[PQC_CERT_MAX_DER];
static int other_len;

static int peers(PqcIssuer *issuer, PqcEnrollmentResponse *response)
{
    WOLFTPM2_KEYBLOB device;
    byte encoded[sizeof(device)+8];
    int dir = pqc_role_dir("enrollment-client");
    CHECK(dir >= 0);
    int n = pqc_read(dir, "device.blob", encoded, sizeof(encoded));
    close(dir);
    CHECK(n > 0 && !wolfTPM2_SetKeyBlobFromBuffer(&device, encoded, n));
    byte *ca = issuer->der, *leaf = response->certificate_der;
    int size = response->certificate_der_len, len = issuer->length;
    time_t now = time(NULL);
    CHECK(!pqc_verify_peer(ca,len,leaf,size,"localhost",(WOLFTPM2_KEY *)&device,now));
    CHECK(!pqc_verify_peer(ca,len,leaf,size,"127.0.0.1",NULL,now));
    CHECK(pqc_verify_peer(ca,len,leaf,size,"server-01",NULL,now));
    CHECK(pqc_verify_peer(ca,len,leaf,size,"127.0.0.2",NULL,now));
    CHECK(pqc_verify_peer(ca,len,leaf,size,"localhost",NULL,now+40*86400));
    CHECK(pqc_verify_peer(ca,len,leaf,size,"localhost",(WOLFTPM2_KEY *)&issuer->root.blob,now));
    CHECK(pqc_verify_peer(other_ca,other_len,leaf,size,"localhost",NULL,now));
    leaf[size-1] ^= 1;
    CHECK(pqc_verify_peer(ca,len,leaf,size,"localhost",NULL,now));
    leaf[size-1] ^= 1;
    return 0;
}

static int run(void)
{
    PqcIssuer issuer;
    PqcEnrollmentRequest request = {.protocol_version=1};
    PqcEnrollmentResponse response;
    CHECK(!pqc_issuer_open(&issuer));
    int dir = pqc_role_dir("enrollment-client");
    CHECK(dir >= 0);
    int n = pqc_read(dir,"device.csr.der",request.csr_der,sizeof(request.csr_der));
    close(dir);
    CHECK(n > 0);
    request.csr_der_len = n;
    CHECK(!pqc_credentials(&request));
    WOLFSSL_CERT_MANAGER *cm = wolfSSL_CertManagerNew();
    CHECK(cm && wolfSSL_CertManagerLoadCABuffer(cm,issuer.der,issuer.length,
        WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS);
    byte serial[64];
    int serial_len = 0;
    for (int i=0; i<2; ++i) {
        pqc_issue(&issuer,&request,&response);
        CHECK(!response.result_code && response.certificate_der_len);
        CHECK(wolfSSL_CertManagerVerifyBuffer(cm,response.certificate_der,
            response.certificate_der_len,WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS);
        DecodedCert cert;
        wc_InitDecodedCert(&cert,response.certificate_der,response.certificate_der_len,NULL);
        CHECK(!wc_ParseCert(&cert,CERT_TYPE,NO_VERIFY,NULL));
        CHECK(!cert.isCA && cert.extKeyUsage == KEYUSE_DIGITAL_SIG &&
            cert.extExtKeyUsage == EXTKEYUSE_SERVER_AUTH);
        CHECK(cert.serialSz > 0 && cert.serialSz <= (int)sizeof(serial));
        CHECK(serial_len != cert.serialSz || memcmp(serial,cert.serial,serial_len));
        serial_len = cert.serialSz;
        memcpy(serial,cert.serial,serial_len);
        wc_FreeDecodedCert(&cert);
    }
    wolfSSL_CertManagerFree(cm);
    if (other_len)
        CHECK(!peers(&issuer,&response));
    request.password[0] ^= 1;
    pqc_issue(&issuer,&request,&response);
    CHECK(response.result_code == PQC_RESULT_DENIED && !response.certificate_der_len);
    request.password[0] ^= 1;
    request.csr_der[n-1] ^= 1;
    pqc_issue(&issuer,&request,&response);
    CHECK(response.result_code == PQC_RESULT_DENIED && !response.certificate_der_len);
    for (int i=0; i<4; ++i) {
        CHECK(!forbidden(&request,i));
        pqc_issue(&issuer,&request,&response);
        CHECK(response.result_code == PQC_RESULT_DENIED && !response.certificate_der_len);
    }
    pqc_identity_close(&issuer.root);
    return 0;
}

static int fixture(char **argv)
{
    const char *names[] = {"PQC_PARENT_AUTH","PQC_ROOT_AUTH","PQC_DEVICE_AUTH"};
    for (int i=0; i<3; ++i) {
        byte random[32];
        char value[65];
        CHECK(getrandom(random,sizeof(random),0) == sizeof(random));
        for (int j=0; j<32; ++j)
            snprintf(value+2*j,3,"%02x",random[j]);
        CHECK(!setenv(names[i],value,1));
    }
    CHECK(!setenv("PQC_DEMO_USER","fixture",1));
    CHECK(!setenv("PQC_DEMO_PASSWORD","fixture-only",1));
    CHECK(!pqc_clean() && !pqc_start(true));
    CHECK(!provision(argv[1],NULL));
    if (argv[3]) {
        int dir = pqc_role_dir("pki-root");
        CHECK(dir >= 0);
        byte pem[12288];
        int n = pqc_read(dir,"root-ca.crt.pem",pem,sizeof(pem));
        close(dir);
        CHECK(n > 0);
        other_len = wc_CertPemToDer(pem,n,other_ca,sizeof(other_ca),CERT_TYPE);
        CHECK(other_len > 0 && !pqc_clean() && !provision(argv[1],NULL));
    }
    CHECK(!provision(argv[2],"--csr-only"));
    return run();
}

int main(int argc, char **argv)
{
    CHECK((argc == 3 || argc == 4) && !pqc_claim());
    int rc = fixture(argv);
    if (pqc_clean())
        rc = 1;
    pqc_release();
    return rc;
}
