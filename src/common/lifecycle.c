#include "pqc/lifecycle.h"
#include <wolftpm/tpm2_wrap.h>
#include "pqc/tpm_trace.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "pqc/api_trace.h"

static int owner = -1;
static pid_t child = -1;

static int owned_dir(const char *path)
{
    char *resolved = realpath(path, NULL);
    int fd = -1;
    if (resolved && !strcmp(path, resolved)) {
        struct stat st;
        fd = open(path, O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
        if (fd >= 0 && (fstat(fd, &st) || st.st_uid != geteuid() ||
                        (st.st_mode & 0022))) {
            close(fd);
            fd = -1;
        }
    }
    free(resolved);
    return fd;
}

int pqc_claim(void)
{
    if (owner >= 0)
        return -1;
    int fd = owned_dir(POC_STATE);
    if (fd < 0)
        return -1;
    if (flock(fd, LOCK_EX | LOCK_NB)) {
        close(fd);
        return -1;
    }
    owner = fd;
    return 0;
}

static int check_file(int dir, const char *name)
{
    struct stat st;
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT ? 0 : -1;
    return S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1 ? 1 : -1;
}

static int remove_file(int dir, const char *name)
{
    int exists = check_file(dir, name);
    return exists == 1 ? unlinkat(dir, name, 0) : exists;
}

int pqc_clean(void)
{
    static const struct { const char *role, *file; } files[] = {
        {"pki-root", ".pending"},
        {"pki-root", "root-ca.crt.pem"}, {"pki-root", "root.blob"},
        {"enrollment-server", ".pending"},
        {"enrollment-server", "listener.crt.pem"}, {"enrollment-server", "listener.blob"},
        {"enrollment-client", ".pending"},
        {"enrollment-client", "device.csr.der"}, {"enrollment-client", "device.blob"},
        {"enrollment-client", "device.crt.pem"}, {"logs", "enrollment.log"}
    };
    if (owner < 0)
        return -1;
    int root = owned_dir(POC_ARTIFACTS);
    if (root < 0)
        return -1;
    int rc = 0;
    for (size_t i = 0; i < sizeof(files)/sizeof(*files); ++i) {
        int dir = openat(root, files[i].role, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dir < 0 && errno == ENOENT)
            continue;
        struct stat st;
        if (dir < 0 || fstat(dir, &st) || st.st_uid != geteuid() ||
            (st.st_mode & 0022) || remove_file(dir, files[i].file))
            rc = -1;
        if (dir >= 0)
            close(dir);
        if (rc)
            break;
    }
    close(root);
    return rc;
}

static pid_t reap(int flags)
{
    pid_t result;
    do {
        result = waitpid(child, NULL, flags);
    } while (result < 0 && errno == EINTR);
    if (result != 0)
        child = -1;
    return result;
}

int pqc_stop(void)
{
    if (child < 0)
        return 0;
    if (reap(WNOHANG) != 0)
        return -1;
    if (kill(child, SIGTERM))
        return -1;
    return reap(0) > 0 ? 0 : -1;
}

int pqc_start(bool reset)
{
    static const char *nv[] = {"fwtpm_nv.bin", "fwtpm_nv.bin.key",
        "fwtpm_nv.bin.new", "fwtpm_nv.bin.key.new"};
    if (owner < 0 || (child > 0 && (!reset || pqc_stop())))
        return -1;
    int dir = owned_dir(POC_STATE);
    struct stat a, b;
    if (dir < 0)
        return -1;
    int mismatch = fstat(owner, &a) || fstat(dir, &b) ||
        a.st_dev != b.st_dev || a.st_ino != b.st_ino;
    close(dir);
    if (mismatch || check_file(owner, "fwtpm.shm") != 0)
        return -1;
    for (size_t i = 0; i < sizeof(nv)/sizeof(*nv); ++i)
        if (check_file(owner, nv[i]) < 0)
            return -1;
    if (reset)
        for (size_t i = 0; i < sizeof(nv)/sizeof(*nv); ++i)
            if (remove_file(owner, nv[i]))
                return -1;
    child = fork();
    if (child < 0)
        return -1;
    if (child == 0) {
        umask(0077);
        char *const clean_env[] = {NULL};
        execle(POC_SERVER, POC_SERVER, (char *)NULL, clean_env);
        _exit(127);
    }
    for (int i = 0; i < 250; ++i) {
        nanosleep(&(struct timespec){0, 20000000}, NULL);
        if (reap(WNOHANG) != 0)
            return -1;
        if (check_file(owner, "fwtpm.shm") == 1) {
            /* The HAL caches its mapping for process lifetime. Never map
             * the simulator in a supervisor that can restart it. */
            pid_t probe = fork();
            if (probe < 0)
                break;
            if (!probe) {
                WOLFTPM2_DEV dev = {0};
                PqcTpmTrace trace;
                int rc = pqc_tpm_init(&dev, &trace, "probe");
                if (!rc)
                    rc = wolfTPM2_Cleanup_ex(&dev, 0);
                _exit(rc != 0);
            }
            int status;
            pid_t done;
            do {
                done = waitpid(probe, &status, 0);
            } while (done < 0 && errno == EINTR);
            if (done == probe && WIFEXITED(status) && !WEXITSTATUS(status))
                return 0;
        }
    }
    pqc_stop();
    return -1;
}

void pqc_release(void)
{
    pqc_stop();
    if (owner >= 0)
        close(owner);
    owner = -1;
}
