#ifndef PQC_TPM_TRACE_H
#define PQC_TPM_TRACE_H
#include <wolftpm/tpm2_wrap.h>
#include <wolftpm/tpm2_packet.h>

typedef struct {
    const char *role;
    byte header[TPM2_HEADER_SIZE];
    unsigned used;
    int reading;
    word32 command;
} PqcTpmTrace;

int pqc_tpm_init(WOLFTPM2_DEV *dev, PqcTpmTrace *trace, const char *role);
#endif
