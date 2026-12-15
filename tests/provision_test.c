#include "pqc/lifecycle.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"%d: %s\n",__LINE__,#x); return 1; } } while (0)
static const char *app;
static const char *role;

static int invoke(const char *parent, const char *child)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (!pid) {
        if (unsetenv("PQC_PARENT_AUTH") || unsetenv(role) ||
            (parent && setenv("PQC_PARENT_AUTH", parent, 1)) ||
            (child && setenv(role, child, 1)))
            _exit(126);
        if (!strcmp(role, "PQC_DEVICE_AUTH")) {
            execl(app, app, "--csr-only", (char *)NULL);
            _exit(127);
        }
        execl(app, app, (char *)NULL);
        _exit(127);
    }
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

static int run(const char *blob, const char *public_path)
{
    char secrets[3][65];
    unsigned char bytes[32];
    for (int i = 0; i < 3; i++) {
        CHECK(getrandom(bytes, sizeof(bytes), 0) == sizeof(bytes));
        for (int j = 0; j < 32; j++)
            snprintf(secrets[i]+2*j, 3, "%02x", bytes[j]);
    }
    const char *parent = secrets[0], *child = secrets[1], *other = secrets[2];
    CHECK(!pqc_clean() && !pqc_start(true));
    CHECK(invoke(NULL, child) == 1);
    CHECK(invoke(parent, NULL) == 1);
    CHECK(invoke(parent, "short") == 1);
    CHECK(invoke(parent, parent) == 1);
    CHECK(access(blob, F_OK) && errno == ENOENT);
    FILE *partial = fopen(blob, "wx");
    CHECK(partial && !fclose(partial));
    CHECK(invoke(parent, child) == 1);
    CHECK(access(public_path, F_OK) && errno == ENOENT);
    CHECK(!unlink(blob));
    char pending[128];
    snprintf(pending,sizeof(pending),"%s/.pending",
        !strcmp(role,"PQC_DEVICE_AUTH") ? "enrollment-client" : "pki-root");
    partial = fopen(pending,"wx");
    CHECK(partial && !fclose(partial));
    CHECK(invoke(parent,child) == 1);
    CHECK(access(public_path,F_OK) && errno == ENOENT);
    CHECK(!unlink(pending));
    CHECK(!invoke(parent, child));
    struct stat a,b;
    CHECK(!stat(blob, &a) && (a.st_mode & 0777) == 0600);
    CHECK(!pqc_stop() && !pqc_start(false));
    CHECK(!invoke(parent, child));
    CHECK(invoke(other, child) == 1);
    CHECK(invoke(parent, other) == 1);
    CHECK(!invoke(parent, child));
    CHECK(!stat(blob, &b) && a.st_ino == b.st_ino && a.st_size == b.st_size);
    FILE *f = fopen(public_path, "ab");
    CHECK(f && fputc('!',f) != EOF && !fclose(f));
    CHECK(invoke(parent, child) == 1);
    CHECK(!pqc_clean());
    CHECK(!invoke(parent, child));
    CHECK(!pqc_start(true));
    CHECK(invoke(parent, child) == 1);
    CHECK(!pqc_clean());
    return 0;
}

int main(int argc, char **argv)
{
    CHECK(argc == 5 && !pqc_claim());
    app = argv[1];
    role = argv[2];
    int rc = run(argv[3], argv[4]);
    pqc_release();
    return rc;
}
