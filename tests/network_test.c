#include "pqc/tls.h"
#include "pqc/enroll.h"
#include "pqc/lifecycle.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"%d: %s\n",__LINE__,#x); return 1; } } while (0)

static int finish(pid_t pid)
{
    int status;
    return pid > 0 && waitpid(pid,&status,0) == pid && WIFEXITED(status) ?
        WEXITSTATUS(status) : -1;
}

static int call(const char *app, const char *arg, const char *mode)
{
    pid_t child = fork();
    if (!child) {
        execl(app,app,arg,mode,(char *)NULL);
        _exit(127);
    }
    return finish(child);
}

static pid_t start_server(const char *path, const char *mode)
{
    int fds[2];
    if (pipe(fds))
        return -1;
    pid_t pid = fork();
    if (!pid) {
        close(fds[0]);
        if (dup2(fds[1],1) < 0)
            _exit(127);
        close(fds[1]);
        execl(path,path,mode ? "--key-exchange" : NULL,mode,(char *)NULL);
        _exit(127);
    }
    close(fds[1]);
    FILE *reader = fdopen(fds[0],"r");
    char line[128];
    int ready = reader && fgets(line,sizeof(line),reader) &&
        !strcmp(line,"Listening on loopback\n");
    if (reader)
        fclose(reader);
    if (!ready) {
        finish(pid);
        return -1;
    }
    return pid;
}

static int setup(char **argv)
{
    const char *names[] = {"PQC_PARENT_AUTH","PQC_ROOT_AUTH",
        "PQC_DEVICE_AUTH","PQC_LISTENER_AUTH"};
    for (int i=0; i<4; ++i) {
        byte random[32];
        char value[65];
        CHECK(getrandom(random,sizeof(random),0) == sizeof(random));
        for (int j=0; j<32; ++j)
            snprintf(value+2*j,3,"%02x",random[j]);
        CHECK(!setenv(names[i],value,1));
    }
    CHECK(!setenv("PQC_DEMO_USER","device-account",1));
    CHECK(!setenv("PQC_DEMO_PASSWORD","fixture-only",1));
    CHECK(!pqc_clean() && !pqc_start(true));
    CHECK(!call(argv[1],NULL,NULL));
    CHECK(!call(argv[1],"--listener",NULL));
    return 0;
}

static int test_exchange(char **argv)
{
    const char *path = "enrollment-client/device.crt.pem";
    struct stat before, after;
    pid_t server = start_server(argv[2],NULL);
    CHECK(server > 0 && !call(argv[3],NULL,NULL) && !finish(server));
    CHECK(!stat(path,&before));
    server = start_server(argv[2],NULL);
    CHECK(server > 0 && !setenv("PQC_DEMO_PASSWORD","incorrect",1));
    CHECK(call(argv[3],NULL,NULL) == 1 && !finish(server));
    CHECK(!setenv("PQC_DEMO_PASSWORD","fixture-only",1));
    server = start_server(argv[2],NULL);
    CHECK(server > 0);
    PqcTls tls;
    CHECK(!pqc_connect(&tls,PQC_ENROLL_PORT,PQC_LISTENER,WOLFSSL_ECC_SECP256R1));
    CHECK(!pqc_send(tls.ssl,(const byte[]){0,0,0,5,8},5));
    pqc_tls_close(&tls);
    CHECK(finish(server) == 1);
    server = start_server(argv[2],NULL);
    CHECK(server > 0);
    CHECK(pqc_connect(&tls,PQC_ENROLL_PORT,"localhost",WOLFSSL_ECC_SECP256R1) != 0);
    CHECK(finish(server) == 1);
    /* Change the trusted root only after the listener loaded its identity. */
    server = start_server(argv[2],NULL);
    CHECK(server > 0);
    CHECK(!rename("pki-root","old-root"));
    CHECK(!call(argv[1],NULL,NULL));
    CHECK(call(argv[3],NULL,NULL) == 1 && finish(server) == 1);
    CHECK(!stat(path,&after) && before.st_ino == after.st_ino);
    CHECK(!pqc_clean() && !rmdir("pki-root") && !rename("old-root","pki-root"));
    return 0;
}

int main(int argc, char **argv)
{
    CHECK(argc == 4 && !pqc_claim());
    int rc = setup(argv) || test_exchange(argv);
    if (pqc_clean())
        rc = 1;
    pqc_release();
    return rc;
}
