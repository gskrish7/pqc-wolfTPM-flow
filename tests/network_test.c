#include "pqc/tls.h"
#include "pqc/enroll.h"
#include "pqc/lifecycle.h"
#include <stdio.h>
#include <signal.h>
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

static int https(char **argv)
{
    CHECK(!setenv("PQC_HTTPS_PORT","18444",1));
    pid_t enrollment = start_server(argv[2],NULL);
    CHECK(enrollment > 0);
    const char *modes[] = {"ecdhe","ml-kem-512"};
    for (int i=0; i<2; ++i) {
        pid_t server = start_server(argv[4],modes[i]);
        CHECK(server > 0);
        if (!i)
            CHECK(!finish(enrollment));
        CHECK(!call(argv[5],"--key-exchange",modes[i]));
        CHECK(!finish(server));
    }
    pid_t server = start_server(argv[4],modes[0]);
    CHECK(server > 0 && call(argv[5],"--key-exchange",modes[1]) == 1);
    CHECK(finish(server) == 1);
    server = start_server(argv[6],modes[0]);
    CHECK(server > 0 && call(argv[5],"--key-exchange",modes[0]) == 1);
    CHECK(finish(server) == 1);
    CHECK(!pqc_stop());
    CHECK(call(argv[4],"--key-exchange",modes[0]) == 1);
    return 0;
}

static int curl_run(const char *curl, const char *server_path, const char *mode, int direct, int force)
{
    pid_t server = start_server(server_path,mode);
    CHECK(server > 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        char *args[20] = {"curl","-q","-v","--noproxy","*","--max-time","5",
            "--cacert","pki-root/root-ca.crt.pem"};
        int i = 9;
        if (!direct) {
            args[i++] = "--connect-to";
            args[i++] = "127.0.0.1:443:127.0.0.1:18444";
        }
        if (force) {
            args[i++] = "--curves";
            args[i++] = "MLKEM512";
        }
        args[i++] = "https://127.0.0.1/index.html";
        args[i] = NULL;
        unsetenv("PQC_PARENT_AUTH");
        unsetenv("PQC_LISTENER_AUTH");
        unsetenv("PQC_ROOT_AUTH");
        unsetenv("PQC_DEVICE_AUTH");
        unsetenv("PQC_DEMO_PASSWORD");
        execv(curl,args);
        _exit(127);
    }
    int result = finish(pid);
    /* curl may exit on a TLS alert before the server flushes its TPM key.
     * Give the server time to unwind. A client-side option failure can also
     * leave it blocked in accept without any connection. */
    int status;
    if (result) {
        pid_t ended = 0;
        for (int i=0; i<100 && !ended; ++i) {
            ended = waitpid(server,&status,WNOHANG);
            if (!ended)
                usleep(10000);
        }
        if (ended == server)
            status = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        else {
            CHECK(ended == 0);
            kill(server,SIGTERM);
            status = finish(server);
        }
    }
    else
        status = finish(server);
    fprintf(stderr,"curl %s port=%d force=%d exit=%d server=%d\n",
        mode,direct ? 443 : 18444,force,result,status);
    CHECK(result != 127 && result >= 0 && (result || status == 0));
    return 0;
}

static int integration(char **argv, int curl_enabled)
{
    const char *path = "enrollment-client/device.crt.pem";
    const char *modes[] = {"ecdhe","ml-kem-512"};
    CHECK(!setenv("PQC_HTTPS_PORT","18444",1));
    for (int run=0; run<2; run++) {
        if (run)
            CHECK(!setup(argv));
        pid_t enrollment = start_server(argv[2],NULL);
        CHECK(enrollment > 0);
        struct stat first, second;
        for (int i=0; i<2; ++i) {
            pid_t server = start_server(argv[4],modes[i]);
            CHECK(server > 0);
            if (!i)
                CHECK(!finish(enrollment));
            CHECK(!call(argv[5],"--key-exchange",modes[i]) && !finish(server));
            CHECK(!stat(path,i ? &second : &first));
            if (!i)
                CHECK(!pqc_stop() && !pqc_start(false));
        }
        CHECK(first.st_ino == second.st_ino);
    }
    /* A valid certificate for the wrong key and purpose must not be used. */
    FILE *from = fopen("enrollment-server/listener.crt.pem","rb");
    FILE *to = fopen(path,"wb");
    CHECK(from && to);
    int c;
    while ((c = fgetc(from)) != EOF)
        CHECK(fputc(c,to) != EOF);
    CHECK(!fclose(from) && !fclose(to));
    CHECK(call(argv[4],"--key-exchange",modes[0]) == 1);
    pid_t enrollment = start_server(argv[2],NULL);
    CHECK(enrollment > 0);
    pid_t server = start_server(argv[4],modes[0]);
    CHECK(server > 0 && !finish(enrollment));
    CHECK(!call(argv[5],"--key-exchange",modes[0]) && !finish(server));
    if (curl_enabled) {
        CHECK(!call(argv[7],"-V",NULL));
        int fd = pqc_listen(443);
        if (fd >= 0) {
            close(fd);
            CHECK(!setenv("PQC_HTTPS_PORT","443",1));
        }
        CHECK(!curl_run(argv[7],argv[4],modes[0],fd >= 0,0));
        CHECK(!curl_run(argv[7],argv[4],modes[1],fd >= 0,0));
        CHECK(!curl_run(argv[7],argv[4],modes[1],fd >= 0,1));
    }
    return 0;
}

int timing(const char *, pid_t (*)(const char *,const char *), int (*)(pid_t));

static int benchmark(char **argv)
{
    CHECK(!setenv("PQC_HTTPS_PORT","18444",1));
    pid_t server = start_server(argv[2],NULL);
    CHECK(server > 0 && !call(argv[3],NULL,NULL) && !finish(server));
    return timing(argv[4],start_server,finish);
}

int main(int argc, char **argv)
{
    CHECK((argc == 4 || argc == 7 || argc == 8) && !pqc_claim());
    int rc = setup(argv) || (argc == 4 ? test_exchange(argv) :
        argc == 7 ? https(argv) : !strcmp(argv[7],"timing") ? benchmark(argv) :
        integration(argv,strcmp(argv[7],"no-curl")));
    if (pqc_clean())
        rc = 1;
    pqc_release();
    return rc;
}
