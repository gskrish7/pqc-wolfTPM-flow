#ifndef PQC_LIFECYCLE_H
#define PQC_LIFECYCLE_H
#include <stdbool.h>

/* Single-owner supervisor. No PID or state path is accepted from a client. */
int pqc_claim(void);
int pqc_clean(void);
int pqc_start(bool reset);
int pqc_stop(void);
void pqc_release(void);
#endif
