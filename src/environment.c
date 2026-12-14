#include "pqc/lifecycle.h"
#include <stdio.h>
#include <signal.h>
#include <string.h>

static volatile sig_atomic_t interrupted;

static void on_signal(int signum)
{
    interrupted = signum;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "--clean-artifacts") &&
        strcmp(argv[1], "--reset-fwtpm") && strcmp(argv[1], "--start"))) {
        fprintf(stderr, "usage: pqc-env --clean-artifacts|--reset-fwtpm|--start\n");
        return 2;
    }
    struct sigaction action = {0};
    action.sa_handler = on_signal;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL))
        return 1;
    if (pqc_claim()) {
        fprintf(stderr, "Unsafe or busy fwTPM directory\n");
        return 1;
    }
    int rc;
    if (!strcmp(argv[1], "--clean-artifacts"))
        rc = pqc_clean();
    else {
        rc = pqc_start(!strcmp(argv[1], "--reset-fwtpm"));
        if (!rc) {
            puts("fwTPM ready. Enter --reset-fwtpm, --clean-artifacts or quit.");
            fflush(stdout);
            char line[64];
            while (!interrupted && fgets(line, sizeof(line), stdin) && strcmp(line, "quit\n")) {
                if (!strcmp(line, "--reset-fwtpm\n"))
                    rc = pqc_start(true);
                else if (!strcmp(line, "--clean-artifacts\n"))
                    rc = pqc_clean();
                else
                    rc = -1;
                if (rc)
                    break;
            }
            if (pqc_stop())
                rc = -1;
        }
    }
    pqc_release();
    if (rc)
        fprintf(stderr, "Operation failed or state ownership could not be verified\n");
    return rc != 0;
}
