#include "pqc/identity.h"
#include <wolfssl/wolfcrypt/hmac.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include "pqc/api_trace.h"

static int secret(const char *name, byte out[32])
{
    const char *value = getenv(name);
    if (!value || strlen(value) != 64)
        return -1;
    for (int i = 0; i < 64; ++i) {
        const char *digits = "0123456789abcdef";
        const char *digit = strchr(digits, value[i]);
        if (!digit)
            return -1;
        out[i/2] = (byte)((i%2 ? out[i/2] << 4 : 0) | (digit - digits));
    }
    return 0;
}

void pqc_identity_close(PqcIdentity *id)
{
    if (id->loaded)
        wolfTPM2_UnloadHandle(&id->dev, &id->blob.handle);
    if (id->active)
        wolfTPM2_Cleanup_ex(&id->dev, 0);
    TPM2_ForceZero(id, sizeof(*id));
}

int pqc_identity_open(PqcIdentity *id, const char *role_env, byte *encoded, int size)
{
    WOLFTPM2_KEY parent = {0};
    TPMT_PUBLIC t = {0};
    byte secrets[64] = {0}, auth[32];
    int rc = -1;
    memset(id, 0, sizeof(*id));
    if (size < 0 || secret("PQC_PARENT_AUTH", secrets) ||
        secret(role_env, secrets + 32) || !memcmp(secrets, secrets+32, 32))
        goto done;
    const char *role = !strcmp(role_env, "PQC_ROOT_AUTH") ? "root" :
        !strcmp(role_env, "PQC_LISTENER_AUTH") ? "listener" : "device";
    if (pqc_tpm_init(&id->dev, &id->trace, role))
        goto done;
    id->active = 1;
    /* A recreated primary can be given new auth. Bind both inputs to the
     * child authorization so changing either secret prevents private use. */
    if (wc_HKDF(WC_SHA256, secrets, sizeof(secrets), NULL, 0,
                (const byte *)role_env, (word32)strlen(role_env), auth, sizeof(auth)) ||
        wolfTPM2_GetKeyTemplate_ECC_SRK(&t) ||
        wolfTPM2_CreatePrimaryKey(&id->dev, &parent, TPM_RH_OWNER, &t, secrets, 32))
        goto done;
    if (size) {
        if (wolfTPM2_SetKeyBlobFromBuffer(&id->blob, encoded, size) ||
            wolfTPM2_GetKeyBlobAsBuffer(NULL, 0, &id->blob) != size ||
            id->blob.pub.publicArea.type != TPM_ALG_MLDSA ||
            id->blob.pub.publicArea.parameters.mldsaDetail.parameterSet != TPM_MLDSA_44)
            goto unload;
    }
    else if (wolfTPM2_GetKeyTemplate_MLDSA(&t, TPMA_OBJECT_sign |
        TPMA_OBJECT_fixedTPM | TPMA_OBJECT_fixedParent |
        TPMA_OBJECT_sensitiveDataOrigin | TPMA_OBJECT_userWithAuth |
        TPMA_OBJECT_noDA, TPM_MLDSA_44, 0) ||
        wolfTPM2_CreateKey(&id->dev, &id->blob, &parent.handle, &t, auth, 32))
        goto unload;
    memcpy(id->blob.handle.auth.buffer, auth, 32);
    id->blob.handle.auth.size = 32;
    if (wolfTPM2_LoadKey(&id->dev, &id->blob, &parent.handle))
        goto unload;
    id->loaded = 1;
    rc = 0;
unload:
    if (wolfTPM2_UnloadHandle(&id->dev, &parent.handle))
        rc = -1;
done:
    TPM2_ForceZero(&parent, sizeof(parent));
    TPM2_ForceZero(secrets, sizeof(secrets));
    TPM2_ForceZero(auth, sizeof(auth));
    if (rc)
        pqc_identity_close(id);
    return rc;
}

int pqc_role_dir(const char *role)
{
    if (!*role || strchr(role, '/') || *role == '.')
        return -1;
    char *path = realpath(POC_ARTIFACTS, NULL);
    int root = path && !strcmp(path, POC_ARTIFACTS) ?
        open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    free(path);
    if (root < 0)
        return -1;
    struct stat st;
    int dir = -1;
    if (!fstat(root, &st) && st.st_uid == geteuid() && !(st.st_mode & 0022) &&
        (!mkdirat(root, role, 0700) || errno == EEXIST))
        dir = openat(root, role, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(root);
    if (dir >= 0 && (fstat(dir, &st) || st.st_uid != geteuid() ||
        (st.st_mode & 0077) || flock(dir, LOCK_EX | LOCK_NB))) {
        close(dir);
        return -1;
    }
    return dir;
}

/* Zero denotes absence only. Existing empty or truncated files fail closed. */
int pqc_read(int dir, const char *name, byte *data, size_t capacity)
{
    int fd = openat(dir, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    struct stat st;
    int size = -1;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
        st.st_uid == geteuid() && st.st_size > 0 && (size_t)st.st_size <= capacity &&
        read(fd, data, capacity) == st.st_size)
        size = (int)st.st_size;
    close(fd);
    return size;
}

static int save(int dir, const char *name, const byte *data, size_t size)
{
    int fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    int failed = write(fd, data, size) != (ssize_t)size || fsync(fd);
    if (close(fd) || failed) {
        unlinkat(dir, name, 0);
        return -1;
    }
    return 0;
}

int pqc_publish(int dir, const char *blob_name, const char *public_name,
    PqcIdentity *id, const byte *data, size_t size)
{
    byte encoded[sizeof(id->blob) + 8];
    int n = wolfTPM2_GetKeyBlobAsBuffer(encoded, sizeof(encoded), &id->blob);
    if (n <= 0 || save(dir, blob_name, encoded, n))
        return -1;
    /* Publish the public file only after both writes complete. Never
     * overwrite an existing identity, including one left by a crash. */
    if (!pqc_write_public(dir, public_name, data, size, 0))
        return 0;
    unlinkat(dir, blob_name, 0);
    return -1;
}

int pqc_prove_auth(PqcIdentity *id)
{
    WOLFTPM2_KEY *key = (WOLFTPM2_KEY *)&id->blob;
    int rc = -1;
    byte challenge[32], signature[2500];
    int len = sizeof(signature);
    TPM_HANDLE sequence = 0;
    if (!wolfTPM2_GetRandom(&id->dev, challenge, sizeof(challenge)) &&
        !wolfTPM2_SignSequenceStart(&id->dev, key, NULL, 0, &sequence) &&
        !wolfTPM2_SignSequenceComplete(&id->dev, sequence, key, challenge,
            sizeof(challenge), signature, &len))
        rc = 0;
    else if (sequence) {
        WOLFTPM2_HANDLE h = {0};
        h.hndl = sequence;
        wolfTPM2_UnloadHandle(&id->dev, &h);
    }
    return rc;
}

int pqc_write_public(int dir, const char *name, const byte *data, size_t size, int replace)
{
    if (save(dir, ".pending", data, size))
        return -1;
    int rc = replace ? renameat(dir, ".pending", dir, name) :
        linkat(dir, ".pending", dir, name, 0);
    if ((!replace || rc) && unlinkat(dir, ".pending", 0))
        return -1;
    if (rc || fsync(dir))
        return -1;
    return 0;
}
