#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "pqc/api_trace.h"

int pqc_trace_enabled(void)
{
    const char *value = getenv("PQC_CRYPTO_TRACE");
    return value && !strcmp(value, "1");
}

/* Do not log arguments, object addresses, key bytes or TLS buffers. */
void pqc_trace_event(const char *family, const char *name, const char *caller,
    const char *phase, const char *detail)
{
    int saved = errno;
    fprintf(stderr, "[%s pid=%ld %s] %s %s%s\n", family, (long)getpid(),
        caller, phase, name, detail);
    errno = saved;
}

int pqc_trace_int(const char *family, const char *name, const char *caller, int value)
{
    char detail[48];
    if (!strcmp(name, "wc_ConstantCompare"))
        strcpy(detail, value ? " different" : " equal");
    else
        snprintf(detail, sizeof(detail), " return=%d", value);
    pqc_trace_event(family, name, caller, "RESPONSE", detail);
    return value;
}

void *pqc_trace_pointer(const char *family, const char *name, const char *caller, void *ptr)
{
    pqc_trace_event(family, name, caller, "RESPONSE", ptr ? " non-null" : " null");
    return ptr;
}

const char *pqc_trace_string(const char *family, const char *name,
    const char *caller, const char *value)
{
    pqc_trace_event(family, name, caller, "RESPONSE", value ? " non-null" : " null");
    return value;
}
