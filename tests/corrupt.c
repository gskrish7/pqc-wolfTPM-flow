#include <wolftpm/tpm2_wrap.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <stdio.h>

int __real_wolfTPM2_CryptoDevCb(int id, wc_CryptoInfo *info, void *ctx);

/* Test-only link wrapper. Corrupt a real signature after TPM completion. */
int __wrap_wolfTPM2_CryptoDevCb(int id, wc_CryptoInfo *info, void *ctx)
{
    int rc = __real_wolfTPM2_CryptoDevCb(id,info,ctx);
    if (!rc && info->algo_type == WC_ALGO_TYPE_PK &&
        info->pk.type == WC_PK_TYPE_PQC_SIG_SIGN && *info->pk.pqc_sign.outlen) {
        info->pk.pqc_sign.out[0] ^= 1;
        fputs("Test altered TPM signature\n",stderr);
    }
    return rc;
}
