#include "pqc/peer.h"
#include "pqc/enrollment_wire.h"
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <arpa/inet.h>
#include <string.h>
#include "pqc/api_trace.h"

static int read_time(const byte *data, int length, time_t *out)
{
    const byte *date;
    byte format;
    int len;
    struct tm calendar = {0};
    if (!data || length <= 0 || wc_GetDateInfo(data, length, &date, &format, &len) ||
        wc_GetDateAsCalendarTime(date, len, format, &calendar))
        return -1;
    *out = timegm(&calendar);
    return *out == (time_t)-1 ? -1 : 0;
}

static int profile(const byte *der, int length, int ca, const char *name,
    const WOLFTPM2_KEY *expected, time_t now)
{
    DecodedCert cert;
    time_t start, end;
    int valid = 0;
    wc_InitDecodedCert(&cert, der, length, NULL);
    if (wc_ParseCert(&cert, ca ? CA_TYPE : CERT_TYPE, NO_VERIFY, NULL) ||
        !cert.signature || cert.signature + cert.sigLength != der + length ||
        cert.signatureOID != CTC_ML_DSA_44 || cert.keyOID != ML_DSA_44k ||
        !cert.publicKey || cert.pubKeySize != 1312 || !cert.extBasicConstSet ||
        !cert.extKeyUsageSet || read_time(cert.beforeDate, cert.beforeDateLen, &start) ||
        read_time(cert.afterDate, cert.afterDateLen, &end) || now < start || now > end)
        goto done;
    if (ca) {
        valid = cert.isCA && cert.selfSigned && cert.extKeyUsage == KEYUSE_KEY_CERT_SIGN;
        goto done;
    }
    if (cert.isCA || cert.extKeyUsage != KEYUSE_DIGITAL_SIG ||
        cert.extExtKeyUsage != EXTKEYUSE_SERVER_AUTH ||
        (expected && (expected->pub.publicArea.type != TPM_ALG_MLDSA ||
         expected->pub.publicArea.parameters.mldsaDetail.parameterSet != TPM_MLDSA_44 ||
         expected->pub.publicArea.unique.mldsa.size != cert.pubKeySize ||
         memcmp(expected->pub.publicArea.unique.mldsa.buffer, cert.publicKey, cert.pubKeySize))))
        goto done;
    byte ip[4];
    int numeric = inet_pton(AF_INET, name, ip) == 1;
    for (const DNS_entry *san = cert.altNames; san; san = san->next) {
        if (numeric && san->type == ASN_IP_TYPE && san->len == 4 &&
            !memcmp(ip, san->name, 4))
            valid = 1;
        if (!numeric && san->type == ASN_DNS_TYPE && san->len > 0 &&
            (size_t)san->len == strlen(name) && !memcmp(name, san->name, san->len))
            valid = 1;
    }
done:
    wc_FreeDecodedCert(&cert);
    return valid ? 0 : -1;
}

int pqc_verify_peer(const byte *anchor, int anchor_len, const byte *leaf, int leaf_len,
    const char *name, const WOLFTPM2_KEY *expected, time_t now)
{
    if (!anchor || anchor_len <= 0 || anchor_len > (int)PQC_CERT_MAX_DER ||
        !leaf || leaf_len <= 0 || leaf_len > (int)PQC_CERT_MAX_DER || !name || !*name ||
        profile(anchor, anchor_len, 1, NULL, NULL, now))
        return -1;
    WOLFSSL_CERT_MANAGER *cm = wolfSSL_CertManagerNew();
    if (!cm)
        return -1;
    int ok = wolfSSL_CertManagerLoadCABuffer(cm, anchor, anchor_len,
        WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS &&
        wolfSSL_CertManagerVerifyBuffer(cm, leaf, leaf_len, WOLFSSL_FILETYPE_ASN1)
            == WOLFSSL_SUCCESS && !profile(leaf, leaf_len, 0, name, expected, now);
    wolfSSL_CertManagerFree(cm);
    return ok ? 0 : -1;
}
