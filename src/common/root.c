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

static int device_names(const DecodedCert *parsed)
{
    int dns = 0, ip = 0;
    if (!parsed->subjectCN || parsed->subjectCNLen != 9 ||
        memcmp(parsed->subjectCN, "server-01", 9))
        return 0;
    for (DNS_entry *entry = parsed->altNames; entry; entry = entry->next) {
        if (entry->type == ASN_DNS_TYPE && entry->len == 9 &&
            !memcmp(entry->name, "localhost", 9))
            ++dns;
        else if (entry->type == ASN_IP_TYPE && entry->len == 4 &&
            !memcmp(entry->name, "\x7f\x00\x00\x01", 4))
            ++ip;
        else
            return 0;
    }
    return dns == 1 && ip == 1;
}

static int verify_signed(const WOLFTPM2_KEY *root, const byte *der, word32 length,
    int request)
{
    if (!root || !der || !length)
        return -1;
    DecodedCert parsed;
    wc_MlDsaKey key;
    int valid = 0;
    wc_InitDecodedCert(&parsed, der, length, NULL);
    int rc = wc_ParseCert(&parsed, request ? CERTREQ_TYPE : CA_TYPE, NO_VERIFY, NULL);
    if (!rc && (request ? (!parsed.isCA && device_names(&parsed)) :
            (parsed.isCA && parsed.selfSigned && parsed.extKeyUsage == KEYUSE_KEY_CERT_SIGN)) &&
        parsed.signature && parsed.signature + parsed.sigLength == der + length &&
        parsed.signatureOID == CTC_ML_DSA_44 && parsed.keyOID == ML_DSA_44k &&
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

int pqc_verify_root(const WOLFTPM2_KEY *key, const byte *der, word32 length)
{
    return verify_signed(key, der, length, 0);
}

int pqc_verify_csr(const WOLFTPM2_KEY *key, const byte *der, word32 length)
{
    return verify_signed(key, der, length, 1);
}

static int make_signed(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *root, byte *der,
    word32 capacity, int request)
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
    if (import_public(&key, &root->pub.publicArea) || wc_InitCert(&cert))
        goto free_key;
    cert.sigType = CTC_ML_DSA_44;
    int n;
    if (request) {
        DNS_entry ip = {.type = ASN_IP_TYPE, .len = 4, .name = "\x7f\x00\x00\x01"};
        DNS_entry dns = {.type = ASN_DNS_TYPE, .len = 9, .name = "localhost", .next = &ip};
        cert.version = 0;
        strcpy(cert.subject.commonName, "server-01");
        if (wc_SetAltNamesFromList(&cert, &dns))
            goto free_key;
        n = wc_MakeCertReq_ex(&cert, der, capacity, ML_DSA_44_TYPE, &key);
    }
    else {
        if (wc_SetKeyUsage(&cert, "keyCertSign"))
            goto free_key;
        cert.selfSigned = 1;
        cert.isCA = 1;
        cert.daysValid = 365;
        strcpy(cert.subject.commonName, "PQC Demo Root CA");
        cert.issuer = cert.subject;
        n = wc_MakeCert_ex(&cert, der, capacity, ML_DSA_44_TYPE, &key, &rng);
    }
    if (n > 0)
        n = wc_SignCert_ex(n, cert.sigType, der, capacity, ML_DSA_44_TYPE, &key, &rng);
    if (n > 0 && signer.signatures == 1 && !verify_signed(root, der, (word32)n, request))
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

int pqc_root_der(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *key, byte *der, word32 capacity)
{
    return make_signed(dev, key, der, capacity, 0);
}

int pqc_csr_der(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *key, byte *der, word32 capacity)
{
    return make_signed(dev, key, der, capacity, 1);
}
