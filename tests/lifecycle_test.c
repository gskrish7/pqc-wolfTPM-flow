#include "pqc/lifecycle.h"
#include "pqc/root.h"
#include <wolftpm/tpm2_wrap.h>
#include <hal/tpm_io.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"%d: %s\n",__LINE__,#x); return 1; } } while (0)
#define TPM(x) do { int r = (x); if (r) { fprintf(stderr,"%s: %x %s\n",#x,r,TPM2_GetRCString(r)); return 1; } } while (0)

enum phase { CREATE, RELOAD, INVALIDATED };
static int test_signature, test_csr;

static int exercise(enum phase phase, WOLFTPM2_KEYBLOB *blob, byte auth[64])
{
    WOLFTPM2_DEV dev = {0};
    WOLFTPM2_KEY parent = {0};
    TPMT_PUBLIC t = {0};
    TPM(wolfTPM2_Init(&dev, TPM2_IoCb, NULL));
    if (phase == CREATE)
        TPM(wolfTPM2_GetRandom(&dev, auth, 64));
    TPM(wolfTPM2_GetKeyTemplate_ECC_SRK(&t));
    TPM(wolfTPM2_CreatePrimaryKey(&dev, &parent, TPM_RH_OWNER, &t, auth, 32));
    if (phase == CREATE) {
        TPM(wolfTPM2_GetKeyTemplate_MLDSA(&t, TPMA_OBJECT_sign |
            TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
            TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
            TPMA_OBJECT_noDA, TPM_MLDSA_44, 0));
        TPM(wolfTPM2_CreateKey(&dev, blob, &parent.handle, &t, auth+32, 32));
        parent.handle.auth.buffer[0] ^= 1;
        int rc = wolfTPM2_LoadKey(&dev, blob, &parent.handle);
        parent.handle.auth.buffer[0] ^= 1;
        printf("Wrong parent authorization: %x\n", rc);
        CHECK((rc & 0xbf) == TPM_RC_BAD_AUTH || (rc & 0xbf) == TPM_RC_AUTH_FAIL);
    }
    int rc = wolfTPM2_LoadKey(&dev, blob, &parent.handle);
    if (phase == INVALIDATED) {
        printf("Stale blob: %x %s\n", rc, TPM2_GetRCString(rc));
        CHECK((rc & 0xbf) == TPM_RC_INTEGRITY);
    }
    else {
        TPM(rc);
        CHECK(blob->pub.publicArea.unique.mldsa.size == 1312);
        if (test_signature && phase == RELOAD) {
            byte der[8192];
            WOLFTPM2_KEY *key = (WOLFTPM2_KEY *)blob;
            int (*generate)(WOLFTPM2_DEV *, WOLFTPM2_KEY *, byte *, word32) =
                test_csr ? pqc_csr_der : pqc_root_der;
            int (*verify)(const WOLFTPM2_KEY *, const byte *, word32) =
                test_csr ? pqc_verify_csr : pqc_verify_root;
            int n = generate(&dev, key, der, sizeof(der));
            CHECK(n > 0);
            printf("Verified TPM %s DER: %d bytes\n", test_csr ? "CSR" : "root", n);
            key->pub.publicArea.unique.mldsa.buffer[0] ^= 1;
            CHECK(verify(key, der, n) != 0);
            key->pub.publicArea.unique.mldsa.buffer[0] ^= 1;
            der[n-1] ^= 1;
            CHECK(verify(key, der, n) != 0);
            TPM(wolfTPM2_UnloadHandle(&dev, &blob->handle));
            CHECK(generate(&dev, key, der, sizeof(der)) < 0);
        }
        else
            TPM(wolfTPM2_UnloadHandle(&dev, &blob->handle));
    }
    TPM(wolfTPM2_UnloadHandle(&dev, &parent.handle));
    TPM(wolfTPM2_Cleanup_ex(&dev, 0));
    return 0;
}

typedef struct {
    WOLFTPM2_KEYBLOB blob;
    byte auth[64];
} Fixture;

static int session(enum phase phase, Fixture *fixture)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        int rc = exercise(phase, &fixture->blob, fixture->auth);
        fflush(stdout);
        _exit(rc);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
    return WEXITSTATUS(status);
}

static int run(const char *program, Fixture *fixture)
{
    CHECK(!pqc_start(true));
    pid_t other = fork();
    CHECK(other >= 0);
    if (!other) {
        execl(program, program, "--reset-fwtpm", (char *)NULL);
        _exit(127);
    }
    int status;
    CHECK(waitpid(other,&status,0) == other && WIFEXITED(status) && WEXITSTATUS(status)==1);
    /* Even a PID file pointing at a live foreign process must be ignored. */
    pid_t foreign = fork();
    CHECK(foreign >= 0);
    if (!foreign) {
        sleep(1);
        _exit(0);
    }
    FILE *pidfile = fopen("fwtpm/foreign.pid", "wx");
    CHECK(pidfile);
    fprintf(pidfile, "%ld\n", (long)foreign);
    CHECK(!fclose(pidfile));
    CHECK(!session(CREATE, fixture));
    if (test_signature) {
        byte encoded[sizeof(WOLFTPM2_KEYBLOB) + 8];
        int size = wolfTPM2_GetKeyBlobAsBuffer(encoded, sizeof(encoded), &fixture->blob);
        CHECK(size > 0 && (size_t)size <= sizeof(encoded));
        memset(&fixture->blob, 0, sizeof(fixture->blob));
        CHECK(wolfTPM2_SetKeyBlobFromBuffer(&fixture->blob, encoded, size - 1) != 0);
        TPM(wolfTPM2_SetKeyBlobFromBuffer(&fixture->blob, encoded, size));
        CHECK(fixture->blob.handle.auth.size == 0);
        fixture->blob.handle.auth.size = 32;
        memcpy(fixture->blob.handle.auth.buffer, fixture->auth + 32, 32);
    }
    CHECK(!mkdir("logs",0700) || errno == EEXIST);
    char sentinel[] = "unrelated-XXXXXX";
    int fd = mkstemp(sentinel);
    CHECK(fd >= 0);
    close(fd);
    CHECK(!pqc_stop());
    CHECK(!symlink("../fwtpm/fwtpm_nv.bin", "fwtpm/fwtpm_nv.bin.new"));
    CHECK(pqc_start(true) != 0);
    CHECK(!unlink("fwtpm/fwtpm_nv.bin.new"));
    CHECK(!symlink("../fwtpm/fwtpm_nv.bin", "logs/enrollment.log"));
    CHECK(pqc_clean() != 0);
    CHECK(!unlink("logs/enrollment.log"));
    FILE *log = fopen("logs/enrollment.log","wx");
    CHECK(log && !fclose(log));
    CHECK(!pqc_clean() && access("logs/enrollment.log",F_OK) && errno==ENOENT);
    CHECK(!pqc_start(false));
    CHECK(!session(RELOAD, fixture));
    CHECK(!pqc_start(true));
    CHECK(!session(INVALIDATED, fixture));
    CHECK(waitpid(foreign, &status, 0) == foreign && WIFEXITED(status) &&
          WEXITSTATUS(status) == 0);
    CHECK(!unlink("fwtpm/foreign.pid"));
    CHECK(!access(sentinel,F_OK) && !unlink(sentinel));
    CHECK(!pqc_stop());
    return 0;
}

int main(int argc, char **argv)
{
    test_signature = argc == 3;
    test_csr = test_signature && !strcmp(argv[2], "csr");
    CHECK((argc == 2 || test_signature) && !pqc_claim());
    Fixture *fixture = mmap(NULL, sizeof(*fixture), PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(fixture != MAP_FAILED);
    int rc = run(argv[1], fixture);
    munmap(fixture, sizeof(*fixture));
    pqc_release();
    return rc;
}
