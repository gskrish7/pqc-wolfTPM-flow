#include "pqc/tls.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "pqc/api_trace.h"

#ifdef PQC_SERVER
static const char get[] = "GET /index.html HTTP/1.1\r\n";
#else
static const char request[] = "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
#endif

static int transact(PqcTls *tls, const byte *body, int length)
{
    char header[256], received[8193];
    int h = snprintf(header,sizeof(header),"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        "Content-Length: %d\r\nConnection: close\r\n\r\n",length);
    if (h < 0 || h >= (int)sizeof(header))
        return 1;
#ifdef PQC_SERVER
    for (size_t i=0; i<sizeof(received)-1; ++i) {
        if (pqc_receive(tls->ssl,(byte *)received+i,1) != 1 || !received[i])
            return 1;
        if (i >= 3 && !memcmp(received+i-3,"\r\n\r\n",4)) {
            if (i+1 < sizeof(get)-1 || memcmp(received,get,sizeof(get)-1))
                return 1;
            return pqc_send(tls->ssl,(const byte *)header,h) ||
                pqc_send(tls->ssl,body,length);
        }
    }
    return 1;
#else
    if (pqc_send(tls->ssl,(const byte *)request,sizeof(request)-1))
        return 1;
    size_t total = (size_t)length+h, used = 0;
    while (used < total) {
        size_t n = pqc_receive(tls->ssl,(byte *)received+used,total-used);
        if (!n)
            return 1;
        used += n;
    }
    if (memcmp(received,header,h) || memcmp(received+h,body,length))
        return 1;
    return fwrite(received+h,1,length,stdout) != (size_t)length;
#endif
}

int main(int argc, char **argv)
{
    if (argc != 3 || strcmp(argv[1],"--key-exchange") ||
        (strcmp(argv[2],"ml-kem-512") && strcmp(argv[2],"ecdhe"))) {
        fputs("usage: --key-exchange ml-kem-512|ecdhe\n",stderr);
        return 2;
    }
    int group = !strcmp(argv[2],"ecdhe") ? WOLFSSL_ECC_SECP256R1 : WOLFSSL_ML_KEM_512;
    unsigned port = 443;
    const char *setting = getenv("PQC_HTTPS_PORT");
    if (setting) {
        char *end;
        long value = strtol(setting,&end,10);
        if (*end || value < 1 || value > 65535)
            return 2;
        port = (unsigned)value;
    }
    FILE *page = fopen(PQC_PAGE,"rb");
    if (!page)
        return 1;
    byte body[7680];
    size_t n = fread(body,1,sizeof(body),page);
    int invalid = !n || !feof(page) || ferror(page);
    fclose(page);
    if (invalid)
        return 1;
    PqcTls tls;
#ifdef PQC_SERVER
    int fd = pqc_listen(port);
    if (fd < 0 || pqc_accept(&tls,fd,0,group))
        return 1;
    close(fd);
#else
    if (pqc_connect(&tls,port,"127.0.0.1",group))
        return 1;
#endif
    int rc = transact(&tls,body,(int)n);
    wolfSSL_shutdown(tls.ssl);
    pqc_tls_close(&tls);
    return rc;
}
