#include "pqc/tls.h"
#include "pqc/enroll.h"
#include "pqc/peer.h"
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "pqc/api_trace.h"

static int sign_tls(int id, wc_CryptoInfo *info, void *ctx)
{
    if (info->algo_type != WC_ALGO_TYPE_PK ||
        info->pk.type != WC_PK_TYPE_PQC_SIG_SIGN ||
        info->pk.pqc_sign.type != WC_PQC_SIG_TYPE_MLDSA)
        return CRYPTOCB_UNAVAILABLE;
    PqcTls *tls = (PqcTls *)((byte *)ctx - offsetof(PqcTls, callback));
    static const char purpose[] = "TLS 1.3, server CertificateVerify";
    if (!info->pk.pqc_sign.in || info->pk.pqc_sign.inlen < 64 + sizeof(purpose) ||
        memcmp(info->pk.pqc_sign.in + 64, purpose, sizeof(purpose)))
        return WC_HW_E;
    if (wolfTPM2_CryptoDevCb(id,info,ctx))
        return WC_HW_E;
    ++tls->signs;
    return 0;
}

static struct sockaddr_in loopback(unsigned port)
{
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons((uint16_t)port);
    return address;
}

int pqc_listen(unsigned port)
{
    struct sockaddr_in address = loopback(port);
    int fd = socket(AF_INET,SOCK_STREAM,0);
    int yes = 1;
    if (fd < 0) perror("loopback socket");
    if (fd < 0)
        return -1;
    if (setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof(yes)) ||
        bind(fd,(struct sockaddr *)&address,sizeof(address)) || listen(fd,4)) {
        perror("loopback bind or listen");
        close(fd);
        return -1;
    }
    return fd;
}

static int attach(PqcTls *tls)
{
    struct timeval timeout = {.tv_sec=8};
    signal(SIGPIPE,SIG_IGN);
    return tls->fd >= 0 &&
        !setsockopt(tls->fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)) &&
        !setsockopt(tls->fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)) &&
        wolfSSL_set_fd(tls->ssl,tls->fd) == WOLFSSL_SUCCESS;
}

void pqc_tls_close(PqcTls *tls)
{
    if (tls->ssl)
        wolfSSL_free(tls->ssl);
    if (tls->ctx)
        wolfSSL_CTX_free(tls->ctx);
    if (tls->fd >= 0)
        close(tls->fd);
    if (tls->callback_id != INVALID_DEVID)
        wolfTPM2_ClearCryptoDevCb(&tls->identity.dev,tls->callback_id);
    pqc_identity_close(&tls->identity);
    *tls = (PqcTls){.fd=-1,.callback_id=INVALID_DEVID};
}

static int server_identity(PqcTls *tls, int enrollment)
{
    int dir = pqc_role_dir(enrollment ? "enrollment-server" : "enrollment-client");
    if (dir < 0)
        return -1;
    byte blob[sizeof(tls->identity.blob)+8], pem[24576];
    byte ca[PQC_CERT_MAX_DER], der[PQC_CERT_MAX_DER];
    int b = pqc_read(dir,enrollment ? "listener.blob":"device.blob",blob,sizeof(blob));
    int p = pqc_read(dir,enrollment ? "listener.crt.pem":"device.crt.pem",pem,sizeof(pem));
    close(dir);
    int ca_len = pqc_anchor(ca,sizeof(ca));
    if (p <= 0 || b <= 0 || ca_len <= 0 ||
        pqc_identity_open(&tls->identity,enrollment ? "PQC_LISTENER_AUTH":"PQC_DEVICE_AUTH",blob,b))
        return -1;
    int n = wc_CertPemToDer(pem,p,der,sizeof(der),CERT_TYPE);
    WOLFTPM2_KEY *key = (WOLFTPM2_KEY *)&tls->identity.blob;
    if (n <= 0 || pqc_verify_peer(ca,ca_len,der,n,
        enrollment ? PQC_LISTENER : "127.0.0.1",key,time(NULL)))
        return -1;
    tls->callback.mldsaKey = key;
    const byte key_id[] = "tpm-sign";
    if (wolfTPM2_SetCryptoDevCb(&tls->identity.dev,sign_tls,&tls->callback,
        &tls->callback_id))
        return -1;
    wolfSSL_CTX_SetDevId(tls->ctx,tls->callback_id);
    wolfSSL_CTX_set_verify(tls->ctx,WOLFSSL_VERIFY_NONE,NULL);
    return wolfSSL_CTX_use_certificate_buffer(tls->ctx,der,n,WOLFSSL_FILETYPE_ASN1)
        == WOLFSSL_SUCCESS && wolfSSL_CTX_use_PrivateKey_Id(tls->ctx,key_id,
        sizeof(key_id)-1,tls->callback_id) == WOLFSSL_SUCCESS ? 0 : -1;
}

static int negotiated(PqcTls *tls, int group)
{
    const char *curve = wolfSSL_get_curve_name(tls->ssl);
    fprintf(stderr, "%s group=%s suite=%s CertificateVerify=ML-DSA-44 %s\n",
        wolfSSL_get_version(tls->ssl), curve ? curve : "unknown",
        wolfSSL_get_cipher(tls->ssl), tls->signs ? "TPM sign succeeded" : "peer verified");
    return curve && !strcmp(curve, group == WOLFSSL_ML_KEM_512 ? "ML_KEM_512" : "SECP256R1");
}

int pqc_accept(PqcTls *tls, int server, int enrollment, int group)
{
    *tls = (PqcTls){.fd=-1,.callback_id=INVALID_DEVID};
    tls->ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!tls->ctx || wolfSSL_CTX_set_groups(tls->ctx,&group,1) != WOLFSSL_SUCCESS)
        goto fail;
    if (server_identity(tls,enrollment)) {
        pqc_tls_close(tls);
        if (enrollment || pqc_enroll(0))
            return -1;
        tls->ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
        if (!tls->ctx || wolfSSL_CTX_set_groups(tls->ctx,&group,1) != WOLFSSL_SUCCESS ||
            server_identity(tls,0))
            goto fail;
    }
    if (!(tls->ssl = wolfSSL_new(tls->ctx)))
        goto fail;
    puts("Listening on loopback");
    fflush(stdout);
    tls->fd = accept(server,NULL,NULL);
    if (!attach(tls))
        goto fail;
    int rc = wolfSSL_accept(tls->ssl);
    if (rc == WOLFSSL_SUCCESS && tls->signs == 1 && negotiated(tls,group))
        return 0;
    fprintf(stderr,"TLS accept error %d, TPM signatures %u\n",
        wolfSSL_get_error(tls->ssl,rc),tls->signs);
fail:
    pqc_tls_close(tls);
    return -1;
}

int pqc_connect(PqcTls *tls, unsigned port, const char *name, int group)
{
    *tls = (PqcTls){.fd=-1,.callback_id=INVALID_DEVID};
    byte ca[PQC_CERT_MAX_DER];
    int n = pqc_anchor(ca,sizeof(ca));
    tls->ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (!tls->ctx || n <= 0 || wolfSSL_CTX_load_verify_buffer(tls->ctx,ca,n,
        WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS)
        goto fail;
    wolfSSL_CTX_set_verify(tls->ctx,WOLFSSL_VERIFY_PEER,NULL);
    tls->ssl = wolfSSL_new(tls->ctx);
    struct sockaddr_in address = loopback(port);
    if (!tls->ssl || wolfSSL_set_groups(tls->ssl,&group,1) != WOLFSSL_SUCCESS ||
        wolfSSL_UseKeyShare(tls->ssl,group) != WOLFSSL_SUCCESS ||
        (!strcmp(name,"127.0.0.1") ? wolfSSL_check_ip_address(tls->ssl,name) :
        wolfSSL_check_domain_name(tls->ssl,name)) != WOLFSSL_SUCCESS)
        goto fail;
    tls->fd = socket(AF_INET,SOCK_STREAM,0);
    if (!attach(tls) || connect(tls->fd,(struct sockaddr *)&address,sizeof(address)))
        goto fail;
    int rc = wolfSSL_connect(tls->ssl);
    if (rc != WOLFSSL_SUCCESS) {
        fprintf(stderr,"TLS connect error %d\n",wolfSSL_get_error(tls->ssl,rc));
        goto fail;
    }
    WOLFSSL_X509_CHAIN *chain = wolfSSL_get_peer_chain(tls->ssl);
    if (chain && wolfSSL_get_chain_count(chain) > 0 &&
        !pqc_verify_peer(ca,n,wolfSSL_get_chain_cert(chain,0),
            wolfSSL_get_chain_length(chain,0),name,NULL,time(NULL)) && negotiated(tls,group))
        return 0;
fail:
    pqc_tls_close(tls);
    return -1;
}

int pqc_send(WOLFSSL *ssl, const byte *data, size_t length)
{
    while (length) {
        int n = wolfSSL_write(ssl,data,(int)length);
        if (n <= 0)
            return -1;
        data += n;
        length -= (size_t)n;
    }
    return 0;
}

size_t pqc_receive(void *ssl, byte *data, size_t capacity)
{
    int n = wolfSSL_read(ssl,data,(int)capacity);
    return n > 0 ? (size_t)n : 0;
}
