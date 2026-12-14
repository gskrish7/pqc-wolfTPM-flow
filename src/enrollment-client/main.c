#include "pqc/enroll.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "--csr-only"))) {
        fprintf(stderr, "usage: enrollment-client [--csr-only]\n");
        return 2;
    }
    if (pqc_enroll(argc == 2)) {
        fprintf(stderr, "Device provisioning failed\n");
        return 1;
    }
    puts(argc == 2 ? "Verified TPM-backed ML-DSA-44 CSR" : "Verified enrolled device certificate");
    return 0;
}
