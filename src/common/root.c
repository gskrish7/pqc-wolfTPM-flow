#include "pqc/root.h"
#include "pqc/enrollment_wire.h"
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <string.h>
#include "pqc/api_trace.h"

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

static int set_device(Cert *cert)
{
    DNS_entry ip = {.type = ASN_IP_TYPE, .len = 4, .name = "\x7f\x00\x00\x01"};
    DNS_entry dns = {.type = ASN_DNS_TYPE, .len = 9, .name = "localhost", .next = &ip};
    strcpy(cert->subject.commonName, "server-01");
    return wc_SetAltNamesFromList(cert, &dns);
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
        cert.version = 0;
        if (set_device(&cert))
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

/* A single fixed demo account permits exactly one request profile. Rebuild
 * CertificationRequestInfo so even unparsed attributes cannot slip through. */
static int accept_request(const byte *csr, word32 len, wc_MlDsaKey *subject)
{
    DecodedCert parsed;
    Cert expected;
    byte body[PQC_CSR_MAX_DER];
    int valid = 0;
    wc_InitDecodedCert(&parsed, csr, len, NULL);
    if (wc_ParseCert(&parsed, CERTREQ_TYPE, NO_VERIFY, NULL) ||
        parsed.signatureOID != CTC_ML_DSA_44 || parsed.keyOID != ML_DSA_44k ||
        parsed.pubKeySize != 1312 || !parsed.publicKey || !parsed.signature ||
        parsed.signature + parsed.sigLength != csr + len ||
        parsed.certBegin >= parsed.sigIndex || parsed.sigIndex >= len ||
        parsed.isCA || !device_names(&parsed) ||
        wc_MlDsaKey_SetParams(subject, WC_ML_DSA_44) ||
        wc_MlDsaKey_ImportPubRaw(subject, parsed.publicKey, parsed.pubKeySize) ||
        wc_InitCert(&expected))
        goto done;
    expected.version = 0;
    expected.sigType = CTC_ML_DSA_44;
    if (set_device(&expected))
        goto done;
    int n = wc_MakeCertReq_ex(&expected, body, sizeof(body), ML_DSA_44_TYPE, subject);
    if (n <= 0 || (word32)n != parsed.sigIndex - parsed.certBegin ||
        memcmp(body, csr + parsed.certBegin, n))
        goto done;
    if (wc_MlDsaKey_VerifyCtx(subject, parsed.signature, parsed.sigLength, NULL,
            0, csr + parsed.certBegin, (word32)n, &valid))
        valid = 0;
done:
    wc_FreeDecodedCert(&parsed);
    return valid == 1;
}

static int issue_leaf(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *key,
    const byte *ca, int ca_len, const byte *csr, word32 csr_len,
    byte *out, word32 capacity, const WOLFTPM2_KEY *listener)
{
    wc_MlDsaKey subject, signer_key;
    PqcSigner signer = {0};
    WC_RNG rng;
    Cert leaf;
    int result = -1, id = INVALID_DEVID;
    if ((!listener && (!csr || !csr_len || csr_len > PQC_CSR_MAX_DER)) ||
        wc_MlDsaKey_Init(&subject, NULL, INVALID_DEVID))
        return 0;
    if (listener) {
        if (import_public(&subject, &listener->pub.publicArea))
            goto done;
    }
    else if (!accept_request(csr, csr_len, &subject)) {
        result = 0;
        goto done;
    }
    if (wc_InitRng(&rng))
        goto done;
    if (wc_InitCert(&leaf) ||
        wc_SetIssuerBuffer(&leaf, ca, ca_len) ||
        wc_SetKeyUsage(&leaf, "digitalSignature") ||
        wc_SetExtKeyUsage(&leaf, "serverAuth"))
        goto free_rng;
    if (listener) {
        DNS_entry dns = {.type=ASN_DNS_TYPE, .len=15, .name="enrollment.test"};
        strcpy(leaf.subject.commonName, dns.name);
        if (wc_SetAltNamesFromList(&leaf, &dns))
            goto free_rng;
    }
    else if (set_device(&leaf))
        goto free_rng;
    leaf.sigType = CTC_ML_DSA_44;
    leaf.daysValid = 30;
    leaf.isCA = 0;
    leaf.basicConstSet = 1;
    leaf.basicConstCrit = 1;
    int n = wc_MakeCert_ex(&leaf, out, capacity, ML_DSA_44_TYPE, &subject, &rng);
    signer.tpm.mldsaKey = key;
    if (n <= 0 || wolfTPM2_SetCryptoDevCb(dev, sign_callback, &signer.tpm, &id))
        goto free_rng;
    if (!wc_MlDsaKey_Init(&signer_key, NULL, id)) {
        if (!import_public(&signer_key, &key->pub.publicArea)) {
            n = wc_SignCert_ex(n, leaf.sigType, out, capacity, ML_DSA_44_TYPE,
                &signer_key, &rng);
            if (n > 0 && signer.signatures == 1)
                result = n;
        }
        wc_MlDsaKey_Free(&signer_key);
    }
    if (wolfTPM2_ClearCryptoDevCb(dev, id))
        result = -1;
free_rng:
    wc_FreeRng(&rng);
done:
    wc_MlDsaKey_Free(&subject);
    return result;
}

int pqc_issue_device(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *key,
    const byte *ca, int ca_len, const byte *csr, word32 csr_len,
    byte *out, word32 capacity)
{
    return issue_leaf(dev, key, ca, ca_len, csr, csr_len, out, capacity, NULL);
}

int pqc_issue_listener(WOLFTPM2_DEV *dev, WOLFTPM2_KEY *key,
    const byte *ca, int ca_len, WOLFTPM2_KEY *listener, byte *out, word32 capacity)
{
    return issue_leaf(dev, key, ca, ca_len, NULL, 0, out, capacity, listener);
}
