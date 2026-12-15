# Test report

## Documentation refresh · 2026-12-15

Local Markdown targets and anchors passed validation. The README filter
matched 12 key creation records in the saved demo log across the three roles.
No application code changed. The runtime results below are from the prior run.

## API logging · 2026-12-15 · 20e1003

An initial 13/14 run exposed a curl retry race during server cleanup.
With bounded shutdown waiting, M8 passed four consecutive runs.
After buffering curl diagnostics, `./tests/run_demo.sh --tests` passed
14/14 and exited 0. In logs/20261215T013139.028687703Z.log, counts
matched by trace prefix and operation for 1,114 requests and responses.
Checks found no CMake progress, PRIVATE KEY, fixture-only or _AUTH= markers.
These checks cover this run only.

## M0 baseline, 2026-12-14

Inspection of the working tree on a4e6e04 with staged pins and untracked
application files. No state reset, certificate issuance or TLS handshake.

| Check | Observed |
|---|---|
| git submodule status, rev-parse, reflog and rev-list --count HEAD | PASS. Three shallow checkouts, one visible commit each, matching local refs and index. No live upstream comparison. |
| cmake -S . -B build/review | FAIL. Root CMakeLists.txt:66 references absent tests/. src/CMakeLists.txt also names missing enrollment_policy.c, tpm_identity.c and five application main.c files by inspection. |
| C11 syntax with -Wall -Wextra -Wpedantic | PASS for enrollment_wire.c. |
| Standalone nanopb fixture below | PASS. Both byte sequences round-trip exactly. Truncated request and length 32769 rejected. Opaque 0x2a is a wire fixture only. |
| curl -V | curl 8.18.0, OpenSSL 3.5.5. No connection attempted. |

Reproduce the temporary harness from the repository root after creating
build/review. This bypasses the incomplete CMake graph for diagnosis only.

```sh
mkdir -p build/review
cat >build/review/check.c <<'END_C'
#include "pqc/enrollment_wire.h"
#include <assert.h>
#include <string.h>
int main(void){
 unsigned char r[]={8,1,18,1,42,26,1,97,34,1,98}, s[]={8,1,16,0,26,0,34,1,42}, b[100];
 PqcEnrollmentRequest req;
 PqcEnrollmentResponse res;
 size_t n;
 assert(pqc_enrollment_request_decode(r,sizeof r,&req));
 assert(pqc_enrollment_request_encode(&req,b,sizeof b,&n)&&n==sizeof r&&!memcmp(r,b,n));
 assert(!pqc_enrollment_request_decode(r,sizeof r-1,&req));
 assert(pqc_enrollment_response_decode(s,sizeof s,&res));
 assert(pqc_enrollment_response_encode(&res,b,sizeof b,&n)&&n==sizeof s&&!memcmp(s,b,n));
 assert(!pqc_frame_decode_header((unsigned char[]){0,0,128,1},&n));
}
END_C
cc -std=c11 -Iinclude -Iexternal/nanopb/include build/review/check.c src/common/enrollment_wire.c external/nanopb/src/pb_common.c external/nanopb/src/pb_decode.c external/nanopb/src/pb_encode.c -o build/review/check && build/review/check
```

No CTest suite exists yet. Existing NV files and build caches have unknown
provenance. All cryptographic acceptance tests remain unrun.

## M1a · 2026-12-14

CMake 4.2, Linux. Debug and Release built fwtpm_server and all current
targets. Targeted M1a and full POC CTest each passed 2/2 in both builds.
dependencies reported nanopb 1.0.0-dev, wolfTPM 4.2.0 and wolfSSL 5.9.4.
wolfSSL_UseKeyShare succeeded for groups 512 and 23. missing_dependency
verified actionable failure in an isolated configure. No handshake yet.

Initial failures resolved by enabling POSIX declarations for gmtime_r,
isolating generated wolfTPM options per binary tree and excluding two
unbuilt upstream tests from default CTest. Both upstream tests remain
disabled by default. Auto-selected DEVTPM was replaced with the fwTPM
HAL before simulator use. Compile guard checks the transport.

## M1b · 2026-12-14

Targeted enrollment_wire passed. Debug and Release POC regressions passed
3/3 each. tests/wire_test.c covers golden vectors, maximum fields, one-byte
reads, truncation, unknown and duplicate tags, overflow, embedded NUL,
version rejection, proto3 defaults and inconsistent certificate results.
No TLS or cryptographic identity was simulated.

## M2 · 2026-12-14

Linux, real local fwTPM. Initial restart test failed because the HAL retained
the old mapping and the server cleaned a test sidecar on exit. Moved the
symlink fixture after shutdown and used fresh client processes. Targeted
lifecycle passed, then the isolated suite passed 4/4 and ordinary Debug and
Release passed 3/3 each. CLI --start with --clean-artifacts, --reset-fwtpm
and quit on stdin passed. Original artifacts/fwtpm was never used.

The test created an authorized ECC storage parent and ML-DSA-44 child with a
1312-byte public key, rejected wrong parent auth (0x9a2), unloaded handles,
preserved the blob through cleanup and restart, and rejected it after reset
(0x9f TPM_RC_INTEGRITY). It checks competing ownership, foreign process
survival, symlink rejection, cleanup allowlisting and unrelated file survival.
No root signing or persistent role authorization was tested.

## M3 partial · 2026-12-14

Isolated root_callback passed with a real authorized fwTPM child after a
normal restart and wolfTPM blob serialization round trip. The decoded blob
did not carry the handle auth. The test restored it from volatile fixture
memory. A truncated blob failed. wc_MakeCert_ex and wc_SignCert_ex produced a
3940-byte DER root with one successful TPM ML-DSA callback. C verification
checked CA, keyCertSign, subject public key and signature over the encoded
TBS. Tampered signature, mismatched public key and unloaded signer failed.
Isolated regressions passed 5/5. Ordinary Debug and Release passed 3/3 each
and do not register destructive fixtures.

An earlier temporary probe in build/lifecycle produced a separate 3908-byte
certificate without the final usage extension. OpenSSL x509 reported
ML-DSA-44 and CA:TRUE. Running openssl verify -check_ss_sig -CAfile probe.pem
probe.pem there returned OK. This external check applies only to that probe.
No persistent CA was provisioned. No CSR or TLS handshake tested.

## M3 completion · 2026-12-14

Isolated M3 passed 2/2 and full isolated suite 6/6. Debug and Release passed
3/3 each. root_files used fresh random secrets and separate pki-root processes.
Restart and reload succeeded. Missing, malformed, identical, wrong parent or
wrong role secrets, an empty partial blob, modified PEM and stale state after
reset failed. Verified mode 0600 and unchanged blob inode on reuse.
Independent OpenSSL verify -check_ss_sig on the actual persisted certificate
passed after two CLI invocations. x509 reported ML-DSA-44, CA:TRUE and
Certificate Sign. Temporary inputs were discarded and test artifacts cleaned.

## M4 · 2026-12-14

M4 passed 2/2. Isolated regression passed 8/8. Debug and Release passed 3/3
each. Release emits an upstream unused variable warning in nanopb
pb_decode.c:1808. No submodule edits. device_files exercised creation with
no CA, restart, wrong/missing authorization, partial files, modified CSR and
reset. csr_callback verified the exact signed request bytes, rejected a
different public key, modified signature and unloaded TPM key. External
openssl req -inform DER -verify -noout -text decoded a 3852-byte request
with ML-DSA-44, CN=server-01, DNS localhost and IP 127.0.0.1.

## M5a · 2026-12-14

issuance passed 1/1. Isolated suite 9/9, Debug and Release 3/3 each.
Two issues with a TPM device CSR and TPM CA passed wolfSSL certificate
manager verification and had different serials, non-CA status, digitalSignature
and serverAuth. A wrong password and a changed signature were denied.
Real software-generated negative CSRs requested server-02, an extra DNS
name, CA privileges or ML-DSA-65. All four were denied with no certificate.
Only rejection fixtures used external software signing. No network involved.

## M6 · 2026-12-14

peers passed 1/1. Isolated suite 10/10, ordinary Debug and Release 3/3.
A fresh leaf verified for localhost and 127.0.0.1 with a matching device
public key. A second real TPM root with the same CN failed as an anchor.
Wrong IP, CN-only name, swapped public key and modified signature failed.
The additional validity check rejected the leaf with a test clock 40 days
ahead. The OS clock was unchanged. TLS transcript checks still pending.

## M5b · 2026-12-14

The sandbox refused socket creation. On permitted loopback, enrollment
passed 1/1, isolated 11/11, Debug and Release 3/3. Manual OpenSSL checks
verified the separate enrollment.test listener and enrolled device chain.
The network test rejects a wrong password and truncated frame, fails TLS for
wrong DNS identity or a replaced trust root and checks that the prior leaf
inode survives. Credentials are constructed only after peer verification.

## M7 · 2026-12-14

https passed 1/1. Isolated 12/12, ordinary Debug/Release 3/3.
Automatic enrollment on first run and reuse on the second served the exact
index page. Both peers reported TLSv1.3 and TLS_AES_256_GCM_SHA384 with
SECP256R1 then ML_KEM_512. Exactly one successful TPM ML-DSA signing callback
per full handshake checked the TLS server CertificateVerify context. The
client accepted the transcript with the verified ML-DSA-44 leaf. A test-only
link wrapper flipped one bit after real TPM signing. The client rejected
that handshake (-229). Disjoint groups failed before signing. With fwTPM
stopped the server failed closed. No cross-process attestation is implied.

## M8 · 2026-12-14

Integration passed 1/1. Isolated 13/13, ordinary Debug/Release 3/3.
Two clean runs served the same page in each mode, preserving the leaf inode
across a simulator restart. A swapped listener certificate failed to start
without enrollment, then was replaced successfully when enrollment returned.

curl 8.18.0 uses OpenSSL 3.5.5. The host denied binding 443. The runner
preserved the URL and IP verification with --connect-to 127.0.0.1:443:127.0.0.1:18444
and --cacert pki-root/root-ca.crt.pem from the fixture state directory.

| HTTPS server | curl option | Result |
|---|---|---|
| ecdhe | default groups | HTTP 200, secp256r1 |
| ml-kem-512 | default groups | exit 35, handshake failure, server -503 before TPM sign |
| ml-kem-512 | --curves MLKEM512 | HTTP 200, MLKEM512 |

Both successes reported verified TLSv1.3, TLS_AES_256_GCM_SHA384 and
id-ml-dsa-44 with corresponding TPM callback evidence. Default group
selection is the limitation. The installed backend supports both modes
explicitly. A custom wolfSSL curl build was unnecessary and was not attempted.

## M9 · 2026-12-15

Linux x86_64 WSL2, Ryzen AI 7 350, Debug, pinned local fwTPM. The timing
fixture uses CLOCK_MONOTONIC and 20 observations per operation. Median is
the midpoint of observations 10 and 11. The nearest-rank p95 is observation
19 after sorting. M8 covers clean resets and warm reuse. These timings
use a running simulator and fresh full handshakes without resumption.

| Operation | Median ms | p95 ms |
|---|---:|---:|
| TPM open, storage parent, ML-DSA-44 child creation and load | 14.812 | 15.974 |
| Account policy, proof verification and TPM issuance | 14.472 | 15.565 |
| P-256 client connect, TLS and peer checks | 16.309 | 17.173 |
| Standalone ML-KEM-512 client connect, TLS and peer checks | 11.890 | 13.039 |

After repeated issuance and 40 HTTPS handshakes, wolfTPM2_GetHandles
returned zero transient handles. The sanitizer build instrumented the
application and dependency builds with ASan and UBSan. All 14 tests passed.
No sanitizer diagnostics or fixture password or username appeared in its
CTest log. Negative checks include truncated DER, interrupted .pending files,
credential errors, oversized frames, stale keys and corrupted signatures.
Hardware performance and production assurance cannot be inferred.

## M10 · 2026-12-15

Reproduced from an empty local checkout at 97fe554 using the M10 presets
and all three recorded gitlinks from local Git objects. No dependency
downloads. Linux WSL2, GCC 15.2.0, CMake 4.2.3, GNU Make. Debug and Release
each passed 3/3 and isolated passed 14/14 with the two upstream tests
intentionally excluded. The fresh build repeated the M8 curl matrix,
including default ML-KEM selection failure and explicit MLKEM512 success.
The selected wolfSSL TLS, callback, certificate, PQC and wolfTPM feature
cache entries matched the development tree. The missing-dependency check
and lifecycle sentinel tests passed. All three submodules and the fresh
checkout were clean after moving the supplied preset copy into ignored
build output. This proves reproducibility from available Git objects.
Remote branch advertisements at original clone time remain unverified.

## Demo runner · 2026-12-15

Both ./tests/run_demo.sh and ./tests/run_demo.sh --tests completed successfully.
The second invocation passed 14/14 CTest cases and generated a different
root certificate. OpenSSL verified the CA, listener, CSR and IP-bound leaf.
Both clients retrieved the expected page with ML-KEM-512 and ECDHE P-256.
The original artifacts/fwtpm NV checksum stayed unchanged across the rerun.
The demo simulator exited with rc=0, released shared memory and left no
running fwTPM process. Bash syntax, help and invalid-argument checks passed.

## Timestamped demo logs · 2026-12-15

The relocated tests/run_demo.sh --tests passed 14/14 followed by the live
reference and curl checks in both modes. Compared the transcript with
OpenSSL -noout -text for all three X.509 certificates, the DER CSR and
the four standalone public key displays. All matched. The log was mode
0600, ignored by Git and contained the supervisor shutdown and exit status
0. No private-key PEM markers or secret environment assignments were found.
