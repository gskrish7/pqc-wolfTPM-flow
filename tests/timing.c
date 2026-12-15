#include "pqc/issuance.h"
#include "pqc/root.h"
#include "pqc/tls.h"
#include <hal/tpm_io.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define SAMPLES 20
#define REQUIRE(x) do { if (!(x)) { fprintf(stderr,"%d: %s\n",__LINE__,#x); return 1; } } while (0)

static double milliseconds(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t))
        abort();
    return t.tv_sec * 1000.0 + t.tv_nsec / 1e6;
}

static int compare(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void report(const char *name, double *values)
{
    qsort(values,SAMPLES,sizeof(double),compare);
    fprintf(stderr,"Timing %s n=%d median=%.3f ms p95=%.3f ms\n",
        name,SAMPLES,(values[9]+values[10])/2,values[18]);
}

int timing(const char *server_path, pid_t (*start)(const char *,const char *),
    int (*finish)(pid_t))
{
    double create[SAMPLES], issue[SAMPLES], handshake[SAMPLES];
    PqcEnrollmentRequest request = {.protocol_version=1};
    PqcEnrollmentResponse response;
    REQUIRE(!pqc_credentials(&request));
    for (int i=0; i<SAMPLES; ++i) {
        PqcIdentity key;
        double t = milliseconds();
        REQUIRE(!pqc_identity_open(&key,"PQC_DEVICE_AUTH",NULL,0));
        create[i] = milliseconds()-t;
        int n = pqc_csr_der(&key.dev,(WOLFTPM2_KEY *)&key.blob,
            request.csr_der,sizeof(request.csr_der));
        REQUIRE(n > 0);
        request.csr_der_len = n;
        pqc_identity_close(&key);
        PqcIssuer issuer;
        REQUIRE(!pqc_issuer_open(&issuer));
        t = milliseconds();
        pqc_issue(&issuer,&request,&response);
        issue[i] = milliseconds()-t;
        REQUIRE(response.result_code == PQC_RESULT_OK);
        request.csr_der_len = 3;
        pqc_issue(&issuer,&request,&response);
        REQUIRE(response.result_code == PQC_RESULT_DENIED);
        pqc_identity_close(&issuer.root);
    }
    report("key-create-load",create);
    report("policy-and-issuance",issue);
    const char *mode[] = {"ecdhe","ml-kem-512"};
    for (int g=0; g<2; ++g) {
        for (int i=0; i<SAMPLES; ++i) {
            pid_t pid = start(server_path,mode[g]);
            REQUIRE(pid > 0);
            PqcTls tls;
            double t = milliseconds();
            REQUIRE(!pqc_connect(&tls,18444,"127.0.0.1",
                g ? WOLFSSL_ML_KEM_512 : WOLFSSL_ECC_SECP256R1));
            handshake[i] = milliseconds()-t;
            static const byte get[] = "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            REQUIRE(!pqc_send(tls.ssl,get,sizeof(get)-1));
            byte data[1024];
            REQUIRE(pqc_receive(tls.ssl,data,sizeof(data)) > 0);
            while (pqc_receive(tls.ssl,data,sizeof(data))) {}
            pqc_tls_close(&tls);
            REQUIRE(!finish(pid));
        }
        report(mode[g],handshake);
    }
    WOLFTPM2_DEV dev = {0};
    REQUIRE(!wolfTPM2_Init(&dev,TPM2_IoCb,NULL));
    int handles = wolfTPM2_GetHandles(TRANSIENT_FIRST,NULL);
    fprintf(stderr,"Transient handles after timing: %d\n",handles);
    REQUIRE(!wolfTPM2_Cleanup_ex(&dev,0));
    REQUIRE(handles == 0);
    return 0;
}
