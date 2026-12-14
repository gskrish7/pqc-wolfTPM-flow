#include "pqc/root.h"
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <string.h>

typedef struct {
    TpmCryptoDevCtx tpm;
    unsigned signatures;
} PqcSigner;

static int sign_callback(int id, wc_CryptoInfo *info, void *context)
{
    PqcSigner *signer = context;
    if (info->algo_type != WC_ALGO_TYPE_PK ||
        info->pk.type != WC_PK_TYPE_PQC_SIG_SIGN ||
        info->pk.pqc_sign.type != WC_PQC_SIG_TYPE_MLDSA)
        return CRYPTOCB_UNAVAILABLE;
    int rc = wolfTPM2_CryptoDevCb(id, info, &signer->tpm);
    if (rc)
        return WC_HW_E;
    signer->signatures++;
    return 0;
}

static int import_public(wc_MlDsaKey *key, const TPMT_PUBLIC *pub)
{
    if (pub->type != TPM_ALG_MLDSA ||
        pub->parameters.mldsaDetail.parameterSet != TPM_MLDSA_44 ||
        pub->unique.mldsa.size != 1312)
        return -1;
    int rc = wc_MlDsaKey_SetParams(key, WC_ML_DSA_44);
    if (!rc)
        rc = wc_MlDsaKey_ImportPubRaw(key, pub->unique.mldsa.buffer,
            pub->unique.mldsa.size);
    return rc;
}

int pqc_verify_root(const WOLFTPM2_KEY *root, const byte *der, word32 length)
{
    if (!root || !der || !length)
        return -1;
    DecodedCert parsed;
    wc_MlDsaKey key;
    int valid = 0;
    wc_InitDecodedCert(&parsed, der, length, NULL);
    int rc = wc_ParseCert(&parsed, CA_TYPE, NO_VERIFY, NULL);
    if (!rc && parsed.isCA && parsed.selfSigned &&
        parsed.signatureOID == CTC_ML_DSA_44 && parsed.keyOID == ML_DSA_44k &&
        parsed.extKeyUsage == KEYUSE_KEY_CERT_SIGN &&
        parsed.pubKeySize == root->pub.publicArea.unique.mldsa.size &&
        parsed.pubKeySize == 1312 &&
        !memcmp(parsed.publicKey, root->pub.publicArea.unique.mldsa.buffer, 1312) &&
        parsed.certBegin < parsed.sigIndex && parsed.sigIndex < length &&
        !wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID)) {
        rc = import_public(&key, &root->pub.publicArea);
        if (!rc)
            rc = wc_MlDsaKey_VerifyCtx(&key, parsed.signature, parsed.sigLength,
                NULL, 0, der + parsed.certBegin, parsed.sigIndex - parsed.certBegin,
                &valid);
        wc_MlDsaKey_Free(&key);
    }
    wc_FreeDecodedCert(&parsed);
    return !rc && valid == 1 ? 0 : -1;
}

int pqc_root_der(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *root, byte *der, word32 capacity)
{
    PqcSigner signer = {0};
    WC_RNG rng;
    wc_MlDsaKey key;
    Cert cert;
    int id = INVALID_DEVID, result = -1;
    if (!dev || !root || !der || !capacity || wc_InitRng(&rng))
        return -1;
    signer.tpm.mldsaKey = root;
    if (wolfTPM2_SetCryptoDevCb(dev, sign_callback, &signer.tpm, &id))
        goto done;
    if (wc_MlDsaKey_Init(&key, NULL, id))
        goto unregister;
    if (import_public(&key, &root->pub.publicArea) || wc_InitCert(&cert) ||
        wc_SetKeyUsage(&cert, "keyCertSign"))
        goto free_key;
    cert.sigType = CTC_ML_DSA_44;
    cert.selfSigned = 1;
    cert.isCA = 1;
    cert.daysValid = 365;
    strcpy(cert.subject.commonName, "PQC Demo Root CA");
    cert.issuer = cert.subject;
    int n = wc_MakeCert_ex(&cert, der, capacity, ML_DSA_44_TYPE, &key, &rng);
    if (n > 0)
        n = wc_SignCert_ex(n, cert.sigType, der, capacity, ML_DSA_44_TYPE, &key, &rng);
    if (n > 0 && signer.signatures == 1 && !pqc_verify_root(root, der, (word32)n))
        result = n;
free_key:
    wc_MlDsaKey_Free(&key);
unregister:
    if (wolfTPM2_ClearCryptoDevCb(dev, id))
        result = -1;
done:
    wc_FreeRng(&rng);
    return result;
}
