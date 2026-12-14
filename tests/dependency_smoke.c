#include <stdio.h>
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolftpm/tpm2.h>
#include <wolftpm/version.h>
#include <nanopb/pb_encode.h>
#if defined(WOLFTPM_LINUX_DEV) || !defined(WOLFTPM_FWTPM_HAL) || !defined(WOLFTPM_V185)
#error Expected fwTPM v1.85 shared memory only
#endif

static int check_group(WOLFSSL_CTX *ctx, int group)
{
    WOLFSSL *ssl = wolfSSL_new(ctx);
    int ok = ssl && wolfSSL_UseKeyShare(ssl, group) == WOLFSSL_SUCCESS;
    wolfSSL_free(ssl);
    printf("TLS 1.3 key share %d: %s\n", group, ok ? "available" : "failed");
    return ok;
}

int main(void)
{
    pb_encode_ctx_t pb;
    unsigned char buf[1];
    pb_init_encode_ctx_for_buffer(&pb, buf, sizeof(buf));
    if (!pb_encode_varint(&pb, 42) || buf[0] != 42 ||
        wolfSSL_Init() != WOLFSSL_SUCCESS)
        return 1;
    printf("%s, wolfTPM %s (%s), wolfSSL %s\n", NANOPB_VERSION,
        LIBWOLFTPM_VERSION_STRING, TPM2_GetRCString(0), wolfSSL_lib_version());
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    int ok = ctx && check_group(ctx, WOLFSSL_ML_KEM_512) &&
        check_group(ctx, WOLFSSL_ECC_SECP256R1);
    wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    return ok ? 0 : 1;
}
