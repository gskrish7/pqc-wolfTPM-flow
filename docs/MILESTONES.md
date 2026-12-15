# Implementation plan

Estimates are focused engineering hours for one developer, including tests
and documentation. Exclude approval delays and upstream fixes. Follow table
order by default, one row at a time. Dependencies allow M4 to proceed if M3
stalls after M2. M1b can proceed independently of TPM work if nanopb stands.
M6 precedes M5b so credentials never depend on unverified transport.

| ID | Requires | Outcome | Hours |
|---|---|---|---|
| M0 | Local sources | Reviewed requirements and architecture | 4–8 |
| M1a | M0 build constraints | Reproducible dependency build | 4–8 |
| M1b | M1a, protocol decision | Tested bounded codec | 3–6 |
| M2 | M1a | Isolated lifecycle | 8–16 |
| M3 | M2 | Root CA | 12–24 |
| M4 | M2 | Device CSR | 8–16 |
| M5a | M3, M4 | Offline authorized issuance | 8–16 |
| M6 | M5a | Reusable peer checks | 6–12 |
| M5b | M1b, M6, bootstrap decision | Online enrollment | 12–24 |
| M7 | M5b | Authenticated HTTPS in two modes | 12–24 |
| M8 | M7 | Full demonstration and curl matrix | 6–12 |
| M9 | M8 | Adversarial and timing report | 8–16 |
| M10 | M9 | Reproducible handoff | 4–8 |

## Execution contract

M0 runs the local checks in [feasibility](../FEASIBILITY_REPORT.md), the
baseline configure and fixture checks in [test report](TEST_REPORT.md).
For every later entry substitute its ID in the commands below. Until a milestone lands these are
planned CTest labels and harness contracts, not claims of existing targets.
Add the named tests with each increment. Build only present targets. No
placeholder applications. Each harness creates its own fixtures from shared
C code under an isolated workspace directory, checks expected failure codes
and cleans up only its own resources. Use real fwTPM and wolfSSL for all
cryptographic fixtures. Never depend on a previous test's state.

```sh
id=M1a
cmake -S . -B build/Debug -DCMAKE_BUILD_TYPE=Debug -DPOC_BUILD_TESTS=ON
cmake --build build/Debug --parallel 4 --target fwtpm_server all
ctest --test-dir build/Debug -L "^$id$" --output-on-failure --no-tests=error
# At the boundary
ctest --test-dir build/Debug --output-on-failure --no-tests=error
```

Reuse the cache unless inputs change. During iteration build the affected
target with --target and select individual tests with -R. At each boundary
require both positive and negative outcomes below, passing regression tests,
updated evidence and a scoped local commit. Investigate failures before
advancing. Report optional interoperability failures separately. Do not push.

## M0 · Requirements and feasibility

Trace requirements §§1–15 to the capability matrix and decisions. Deliver the
six engineering documents, project index and feasibility report. Check local
pin equality and a known wire vector. Detect missing sources and conflicting
protocol descriptions. Accept when every capability has evidence or an
explicit gap and material decisions are resolved. Source review cannot prove
runtime behavior. Historical ref evidence is limited.

## M1a · Build foundation

Reuse the staged gitlinks and existing CMake tree. Remove premature source
references until targets land. Guard missing inputs, confine paths, ignore
generated outputs and provide Debug and Release builds. Deliver a C smoke
test linking the three libraries, reporting versions and checking real
wolfCrypt initialization and group availability. Build fwtpm_server too.
Repeat the execution contract in build/Release with Release. Require both
configurations to run, and an isolated missing dependency fixture to fail
with recovery instructions. No simulator lifecycle claims here.

## M1b · Wire compatibility

Retain the schema, codec and header. Deliver CTest golden byte vectors for
both directions and fragmented length reads. Specify version, result values,
unknown fields and proto3 defaults. Require exact encoding, maximum valid
sizes and safe rejection of duplicates, overflow, embedded NUL in credentials,
truncation, unsupported versions and inconsistent result/certificate pairs.
Opaque byte vectors test framing only. TLS belongs to M5b.

## M2 · fwTPM lifecycle

Deliver common C lifecycle helpers and a test runner for --clean-artifacts
and --reset-fwtpm. Validate owned paths, lock the instance, isolate IPC,
start, probe v1.85 algorithms, create, reload and flush authorized objects.
Verify restart retains a key, cleanup preserves NV, reset invalidates the old
blob and a new instance works. Reject wrong auth, foreign PID, symlink escape
and competing ownership. Verify sentinel files survive. Document removal
inventory. Never target hardware. Child key support needs runtime proof.

## M3 · Root CA

Build pki-root and a public-only wolfCrypt key bound to the TPM signer.
Generate ML-DSA-44, construct CA constraints and key usage, self-sign, persist
root-ca.crt.pem and protected metadata. Require independent signature and CA
checks after reload plus observed TPM signing. Disable the signer and require
failure with no certificate or private export. Callback routing remains
experimental until this passes. Stop for approval if an alternate path is needed.

## M4 · Device possession

Deliver a reusable device key and DER PKCS#10 builder with server-01,
localhost and 127.0.0.1. Run without a CA. Verify exact request signature,
SPKI against reloaded TPM public key, SAN types and sign trace. Reject a
modified request, wrong key and disconnected signer. Possession grants no
issuance rights. Check DER size against the codec limit.

## M5a · Policy and offline issuance

Deliver shared account policy and CA issuer with a local M3/M4 fixture.
Authenticate demo accounts, verify CSR signature and algorithm, restrict
subject and SAN, rebuild leaf extensions and issue with TPM root. Require
unique serials, bounded validity, serverAuth, CA=false and a verifiable leaf.
Reject bad password, forged signature, other algorithms, extra SAN and CA
requests before signing. Audit without secrets. This harness tests no network.

## M6 · Chain and identity

Deliver the common verifier using freshly issued M5a chains. Validate anchor,
time, constraints, usage, DNS/IP SAN and ML-DSA-44 SPKI. Require valid DNS
and IP cases and local key matching before storage. Reject expired, untrusted,
wrong-name and swapped-key leaves. Test with a second real CA. TLS transcript
verification and TPM provenance still require live M7 evidence.

## M5b · Enrollment transport

Deliver enrollment-server and enrollment-client using approved bootstrap,
verified TLS, bounded I/O, environment credential overrides and safe audit
records. Run a loopback listener on a test port. Require a single successful
exchange, verified leaf and atomic storage under artifacts/enrollment-client.
Wrong trust or SAN must send zero application credentials or CSR. Reject
partial frames and bad accounts without issuing or replacing identity.
Bootstrap and protocol choices gate this work. Defaults are demo-only.

## M7 · Authenticated exchange

Deliver https-server, https-client and www/index.html. Provision missing
or invalid identities through M5b. Run the loopback pair twice with matching
--key-exchange ml-kem-512 and --key-exchange ecdhe. Pin one group per run
(proposed ECDHE P-256). Require TLS 1.3, exact group, suite, validated leaf,
verified ML-DSA-44 CertificateVerify, correlated TPM sign success and correct
page. Reject disjoint groups, bad signature and unavailable TPM with no
fallback. Local traces provide POC evidence only, never remote attestation.

## M8 · Integration and interoperability

Deliver a fresh-state runner and result matrix. Exercise reset through GET
twice, then restart with a valid identity and prove no reissuance. Corrupt
the association and require reprovisioning or safe failure when enrollment
is down. Run curl -V and the exact §9 curl command for both listeners when
port 443 is available. Record port, backend, errors and negotiated facts
separately. Require both reference runs. Diagnose curl limitations and
assess wolfSSL-backed curl feasibility without building it.

## M9 · Security and performance

Deliver threat review, sanitizer test configuration and timing harness.
Run the contract in build/sanitize with compiler address and undefined
behavior sanitizers enabled. Repeat clean and warm runs for both groups,
record host, sample count, median and p95 for keygen, issuance and handshake.
Require successful normal runs, rejection of malformed DER, stale blobs,
interrupted writes and oversized frames, no leaked credentials, handles or
sanitizer findings. Document residual risks. Simulator timings cannot
predict hardware performance.

## M10 · Reproduction

Deliver README, build presets, cleanup inventory and reconciled evidence.
In a separate empty workspace reproduce committed pins using local Git
objects where available. Repeat M1a Debug/Release and the full suite through
M9. Require identical feature selection, working demo and clean Git status.
Verify missing pins fail clearly and cleanup preserves an unrelated file.
Document platform, curl and unresolved upstream limits without broadening scope.

With CMake 3.22–3.27 run CTest under build/Debug/tests (or Release/tests)
to exclude automatically registered upstream tests. CMake 3.28+ supports
disabling them from the parent directory.

### M2 isolated regression commands

The destructive test is registered only when the artifact and fwTPM paths
match the dedicated binary-tree fixture. Use an exclusive workspace for it.

```sh
cmake -S . -B build/lifecycle -DCMAKE_BUILD_TYPE=Debug -DPOC_ARTIFACT_DIR="$PWD/build/lifecycle/state"
cmake --build build/lifecycle --parallel 6
ctest --test-dir build/lifecycle -L M2 --no-tests=error --output-on-failure
ctest --test-dir build/lifecycle --no-tests=error --output-on-failure
```

## Demo trace regression

Completed after M10 in `20e1003`. Recheck after changes to crypto call sites,
the TPM transport or the runner. Allow 0.5–1 hour for a manual review.

1. With pinned dependencies and loopback available, run
   `./tests/run_demo.sh --tests`. Require all 14 tests and a successful demo.
2. Inspect the reported log. Match REQUEST and RESPONSE counts by process,
   family and operation. Check wrapper and native results separately.
   Verify public OpenSSL text and the final exit status. Counts can vary.
3. Check for split records, successful build chatter, private key headers
   and credential assignments. Treat a match as a review failure.
4. Run `./tests/run_demo.sh --no-curl` when changing tool selection.
   Expect no live curl records. The optional test suite has its own curl check.

The fixture uses fwTPM. These checks cannot establish hardware behavior or
coverage inside external libraries.
