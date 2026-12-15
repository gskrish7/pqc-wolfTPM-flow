#include "pqc/tpm_trace.h"
#include <hal/tpm_io.h>
#include <wolftpm/tpm2_tis.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "pqc/api_trace.h"

static const char *command_name(word32 command)
{
    switch (command) {
        case TPM_CC_Startup: return "TPM2_Startup";
        case TPM_CC_Shutdown: return "TPM2_Shutdown";
        case TPM_CC_SelfTest: return "TPM2_SelfTest";
        case TPM_CC_GetCapability: return "TPM2_GetCapability";
        case TPM_CC_GetRandom: return "TPM2_GetRandom";
        case TPM_CC_CreatePrimary: return "TPM2_CreatePrimary";
        case TPM_CC_Create: return "TPM2_Create";
        case TPM_CC_Load: return "TPM2_Load";
        case TPM_CC_ReadPublic: return "TPM2_ReadPublic";
        case TPM_CC_FlushContext: return "TPM2_FlushContext";
        case TPM_CC_SignSequenceStart: return "TPM2_SignSequenceStart";
        case TPM_CC_SequenceUpdate: return "TPM2_SequenceUpdate";
        case TPM_CC_SignSequenceComplete: return "TPM2_SignSequenceComplete";
        default: return "TPM2_other";
    }
}

static word32 read_u32(const byte *p)
{
    return (word32)p[0] << 24 | (word32)p[1] << 16 | (word32)p[2] << 8 | p[3];
}

/* Observe the existing fwTPM HAL. FIFO bursts may split the header, or
 * contain both header and payload. Never copy or print payload bytes. */
static int trace_io(TPM2_CTX *ctx, INT32 read_op, UINT32 addr, BYTE *buf,
                    UINT16 size, void *user)
{
    PqcTpmTrace *trace = user;
    int rc = TPM2_IoCb(ctx, read_op, addr, buf, size, NULL);
    if (rc) {
        fprintf(stderr,"[TPM 2.0 native pid=%ld %s] transport error rc=%d\n",
            (long)getpid(),trace->role,rc);
        return rc;
    }
    if ((addr & 0xfffu) != TPM_TIS_DATA_FIFO_OFFSET)
        return rc;
    if (trace->reading != !!read_op) {
        trace->reading = !!read_op;
        trace->used = 0;
    }
    unsigned left = sizeof(trace->header) - trace->used;
    if (!left)
        return rc;
    unsigned count = size < left ? size : left;
    memcpy(trace->header + trace->used, buf, count);
    trace->used += count;
    if (trace->used == sizeof(trace->header)) {
        unsigned length = read_u32(trace->header + 2);
        unsigned code = read_u32(trace->header + 6);
        if (!read_op) {
            trace->command = code;
            fprintf(stderr,"[TPM 2.0 native pid=%ld %s] REQUEST %s cc=0x%08x bytes=%u\n",
                (long)getpid(),trace->role,command_name(code),code,length);
        }
        else {
            fprintf(stderr,"[TPM 2.0 native pid=%ld %s] RESPONSE %s rc=0x%08x (%s) bytes=%u\n",
                (long)getpid(),trace->role,command_name(trace->command),
                code,TPM2_GetRCString((int)code),length);
        }
    }
    return rc;
}

int pqc_tpm_init(WOLFTPM2_DEV *dev, PqcTpmTrace *trace, const char *role)
{
    if (!pqc_trace_enabled())
        return wolfTPM2_Init(dev,TPM2_IoCb,NULL);
    *trace = (PqcTpmTrace){.role=role};
    return wolfTPM2_Init(dev,trace_io,trace);
}
