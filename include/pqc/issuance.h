#ifndef PQC_ISSUANCE_H
#define PQC_ISSUANCE_H
#include "pqc/enrollment_wire.h"
#include "pqc/identity.h"

typedef struct {
    PqcIdentity root;
    byte der[PQC_CERT_MAX_DER];
    int length;
} PqcIssuer;

int pqc_issuer_open(PqcIssuer *issuer);
int pqc_credentials(PqcEnrollmentRequest *request);
void pqc_issue(PqcIssuer *issuer, const PqcEnrollmentRequest *request,
    PqcEnrollmentResponse *response);
#endif
