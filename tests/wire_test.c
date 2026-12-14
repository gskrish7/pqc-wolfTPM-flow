#include "pqc/enrollment_wire.h"
#include <stdio.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s\n", __LINE__, #x); return 1; } } while (0)
#define REQ(...) pqc_enrollment_request_decode((uint8_t[]){__VA_ARGS__}, \
    sizeof((uint8_t[]){__VA_ARGS__}), &req)
#define RES(...) pqc_enrollment_response_decode((uint8_t[]){__VA_ARGS__}, \
    sizeof((uint8_t[]){__VA_ARGS__}), &res)

typedef struct { const uint8_t *next; size_t left; } Stream;

static size_t one_byte(void *ctx, uint8_t *dst, size_t remaining)
{
    Stream *s = ctx;
    if (!s->left || !remaining)
        return 0;
    *dst = *s->next++;
    --s->left;
    return 1;
}

int main(void)
{
    const uint8_t request[] = {8,1,18,1,42,26,1,97,34,1,98};
    const uint8_t response[] = {8,1,16,0,26,0,34,1,42};
    PqcEnrollmentRequest req;
    PqcEnrollmentResponse res;
    uint8_t buf[PQC_ENROLLMENT_MAX_FRAME], frame[sizeof(buf)+4];
    size_t n, len;
    CHECK(pqc_enrollment_request_decode(request, sizeof(request), &req));
    CHECK(req.csr_der_len == 1 && req.csr_der[0] == 42 &&
          !strcmp(req.username,"a") && !strcmp(req.password,"b"));
    CHECK(pqc_enrollment_request_encode(&req,buf,sizeof(buf),&n));
    CHECK(n == sizeof(request) && !memcmp(request,buf,n));
    for (size_t i=0; i<n; ++i)
        CHECK(!pqc_enrollment_request_decode(request,i,&req));
    CHECK(!REQ(8,1,18,1,42,26,1,0,34,1,98));
    CHECK(!REQ(8,1,18,1,42,26,1,97,34,1,98,8,1));
    CHECK(!REQ(8,2,18,1,42,26,1,97,34,1,98));
    CHECK(!REQ(8,1,18,1,42,26,1,97,34,1,98,0,1));
    CHECK(REQ(8,1,18,1,42,26,1,97,34,1,98,40,1));
    memset(req.csr_der,42,sizeof(req.csr_der));
    req.csr_der_len = sizeof(req.csr_der);
    memset(req.username,'a',PQC_USERNAME_MAX);
    memset(req.password,'b',PQC_PASSWORD_MAX);
    CHECK(pqc_enrollment_request_encode(&req,buf,sizeof(buf),&n));
    CHECK(pqc_enrollment_request_decode(buf,n,&req));
    CHECK(req.csr_der_len == PQC_CSR_MAX_DER);
    req.csr_der_len++;
    CHECK(!pqc_enrollment_request_encode(&req,buf,sizeof(buf),&n));

    CHECK(RES(8,1,34,1,42));
    CHECK(pqc_enrollment_response_encode(&res,buf,sizeof(buf),&n));
    CHECK(n == sizeof(response) && !memcmp(buf,response,n));
    CHECK(pqc_enrollment_response_decode(response,n,&res));
    CHECK(!RES(8,1,16,0));
    CHECK(!RES(8,1,16,1,34,1,42));
    CHECK(!RES(8,1,16,4));
    CHECK(!RES(8,1,16,128,128,128,128,16));
    CHECK(!RES(8,1,34,255,255,255,255,127));
    CHECK(RES(8,1,16,2));
    res.certificate_der_len = 1;
    CHECK(!pqc_enrollment_response_encode(&res,buf,sizeof(buf),&n));
    res.result_code = PQC_RESULT_OK;
    res.certificate_der_len = PQC_CERT_MAX_DER;
    memset(res.diagnostic,'x',PQC_DIAGNOSTIC_MAX);
    CHECK(pqc_enrollment_response_encode(&res,buf,sizeof(buf),&n));
    CHECK(pqc_enrollment_response_decode(buf,n,&res));
    CHECK(res.certificate_der_len == PQC_CERT_MAX_DER);

    memset(buf,42,sizeof(buf));
    CHECK(pqc_frame_encode(buf,sizeof(buf),frame,sizeof(frame),&n));
    CHECK(n == sizeof(frame) && !memcmp(frame,(uint8_t[]){0,0,128,0},4));
    Stream s = {frame,n};
    CHECK(pqc_frame_read(one_byte,&s,buf,sizeof(buf),&len));
    CHECK(len == sizeof(buf) && !memcmp(buf,frame+4,len));
    for (size_t i=0; i<5; ++i) {
        s = (Stream){frame,i};
        CHECK(!pqc_frame_read(one_byte,&s,buf,sizeof(buf),&len));
    }
    CHECK(!pqc_frame_decode_header((uint8_t[]){0,0,0,0},&len));
    CHECK(!pqc_frame_decode_header((uint8_t[]){0,0,128,1},&len));
    CHECK(!pqc_frame_encode(buf,sizeof(buf),frame,sizeof(frame)-1,&n));
    return 0;
}
