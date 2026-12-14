#ifndef PQC_ENROLLMENT_WIRE_H
#define PQC_ENROLLMENT_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum PqcResult {
    PQC_RESULT_OK = 0,
    PQC_RESULT_INVALID = 1,
    PQC_RESULT_DENIED = 2,
    PQC_RESULT_INTERNAL = 3
};

#define PQC_ENROLLMENT_VERSION 1u
#define PQC_ENROLLMENT_MAX_FRAME 32768u
#define PQC_CSR_MAX_DER 8192u
#define PQC_CERT_MAX_DER 16384u
#define PQC_USERNAME_MAX 64u
#define PQC_PASSWORD_MAX 128u
#define PQC_DIAGNOSTIC_MAX 256u

typedef struct {
    uint32_t protocol_version;
    uint8_t csr_der[PQC_CSR_MAX_DER];
    size_t csr_der_len;
    char username[PQC_USERNAME_MAX + 1u];
    char password[PQC_PASSWORD_MAX + 1u];
} PqcEnrollmentRequest;

typedef struct {
    uint32_t protocol_version;
    uint32_t result_code;
    char diagnostic[PQC_DIAGNOSTIC_MAX + 1u];
    uint8_t certificate_der[PQC_CERT_MAX_DER];
    size_t certificate_der_len;
} PqcEnrollmentResponse;

bool pqc_enrollment_request_encode(const PqcEnrollmentRequest *message,
    uint8_t *out, size_t out_cap, size_t *out_len);
bool pqc_enrollment_request_decode(const uint8_t *data, size_t data_len,
    PqcEnrollmentRequest *message);
bool pqc_enrollment_response_encode(const PqcEnrollmentResponse *message,
    uint8_t *out, size_t out_cap, size_t *out_len);
bool pqc_enrollment_response_decode(const uint8_t *data, size_t data_len,
    PqcEnrollmentResponse *message);

bool pqc_frame_encode(const uint8_t *message, size_t message_len,
    uint8_t *out, size_t out_cap, size_t *out_len);
bool pqc_frame_decode_header(const uint8_t header[4], size_t *message_len);

/* Reader returns bytes transferred, zero on EOF or error. */
typedef size_t (*PqcReader)(void *ctx, uint8_t *dst, size_t remaining);
bool pqc_frame_read(PqcReader reader, void *ctx, uint8_t *out,
    size_t capacity, size_t *length);

#endif
