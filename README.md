# pqc-wolfTPM-flow

A Linux C11 demonstration of TPM-backed ML-DSA-44 PKI, nanopb enrollment
over TLS and HTTPS with either standalone ML-KEM-512 or ECDHE P-256.
The TPM is wolfTPM's local software fwTPM. All servers bind to IPv4 loopback.
No physical TPM, EST service, protobuf compiler or C++ build is required.

## One-command demo

With the pinned submodules initialized, run the [Bash demo](tests/run_demo.sh)
from the project root. Use OpenSSL 3.5 or newer with ML-DSA support, flock,
the build tools below and free loopback ports 18443 and 18444.

```sh
./tests/run_demo.sh
```

Each invocation prints verbose progress to the terminal and writes a
private, Git-ignored `logs/<UTC timestamp>.log`. The transcript includes
API requests and responses, TLS and curl diagnostics, the supervisor shutdown and exit
status. OpenSSL displays the root, listener and device certificates, the
device CSR and their public keys in `-noout -text` format. The runner
does not export private keys or print authorization values.

The runner suppresses successful build output and shows diagnostics on failure.
It enables `PQC_CRYPTO_TRACE=1` for the live demo. Standalone apps default
to tracing off. Look for wolfTPM wrapper and utility calls, wolfCrypt,
wolfSSL TLS and X.509, and TPM 2.0 native commands. For example, a
`wolfTPM2_CreateKey` call can enclose a native `TPM2_Create` exchange.
Native entries report command codes, sizes and response status only.
Application calls report return values or status without argument data.
OpenSSL and curl entries describe CLI invocations and exit codes.
The trace cannot see internal library calls such as EVP calls inside OpenSSL.

Add `--tests` to run the 14 POC tests first. Use `--no-curl` to skip the
live curl comparison. The test suite has its own curl check. The runner
builds the binaries, creates a fresh fwTPM and CA, enrolls the device,
verifies both HTTPS modes and stops the processes it launched. A curl
failure is reported separately from the mandatory wolfSSL client checks.

**Each run replaces the demo identities and TPM state in build/run-demo/state.**
The script leaves public certificates and protected blobs there for inspection.
It discards its randomly generated authorization secrets when it exits.
Use the manual flow below to reuse an identity. The demo never resets artifacts/.

## Build and run the full demonstration

Use Git, a C11 compiler, GNU Make and CMake 3.28 or newer for the commands
below. The validated environment used GCC 15.2 and CMake 4.2.3 on Linux
x86_64 under WSL2. The installed curl is optional for interoperability.
No installed wolfSSL or wolfTPM is needed.

Run from the repository root. Initialize missing submodules once. Omit the
first command when the recorded commits are already present.

```sh
git submodule update --init --depth 1
git submodule status
cmake --preset isolated
cmake --build --preset isolated
ctest --preset isolated
```

**The isolated suite resets its own build/lifecycle/state directory.**
Reserve it exclusively for the tests. It generates temporary authorizations,
starts and stops fwTPM, creates two kinds of server identity, enrolls a
device, verifies GET /index.html, tries both key exchanges, exercises failures
and measures timing. Allow local sockets on 18443 and 18444. Run suites
serially. Two unbuilt upstream tests are disabled by design. A successful
POC run has 14 passing tests. To see handshake and curl evidence use
`ctest --preset isolated -V -L M8`. The curl matrix records unsupported
combinations separately from the mandatory wolfSSL client assertions.

[Build inputs and exact pins](FEASIBILITY_REPORT.md) record all three
master URLs, SHAs and provenance checks. Reuse the binary directory for
incremental builds. Change the preset in all three commands together.

| Preset | Directory | Coverage |
|---|---|---|
| debug | build/Debug | Development binaries and three non-destructive checks |
| release | build/Release | Optimized binaries and the same three checks |
| isolated | build/lifecycle | Full 14-test suite, dedicated disposable state |
| sanitize | build/sanitize | Same suite with AddressSanitizer and UBSan, separate state |

## Manual run

Use a fresh checkout or an unused artifact directory. Debug and Release
share artifacts/ by default. Never start them against a simulator that
someone else owns. For a dedicated manual workspace, configure once using

```sh
cmake -S . -B build/demo -DCMAKE_BUILD_TYPE=Debug -DPOC_ARTIFACT_DIR="$PWD/build/demo/manual"
cmake --build build/demo -j6
build/demo/src/pqc-env --start
```

Keep this terminal open. In another Bash terminal at the repository root,
load four distinct random 32-byte secrets as 64 lowercase hex characters
from a trusted source. For a disposable session, OpenSSL CLI can generate
them in shell memory. Keep the same shell for both exchanges. Losing the
values prevents reuse of the generated keys. Disable shell tracing.

```bash
set +x
parent=$(openssl rand -hex 32)
root=$(openssl rand -hex 32)
listener=$(openssl rand -hex 32)
device=$(openssl rand -hex 32)
bin=build/demo/src
export PQC_HTTPS_PORT=18444

PQC_PARENT_AUTH=$parent PQC_ROOT_AUTH=$root "$bin/pki-root"
PQC_PARENT_AUTH=$parent PQC_ROOT_AUTH=$root PQC_LISTENER_AUTH=$listener \
  "$bin/pki-root" --listener
PQC_PARENT_AUTH=$parent PQC_ROOT_AUTH=$root PQC_LISTENER_AUTH=$listener \
  "$bin/enrollment-server" &
```

Wait for “Listening on loopback”. The next command invokes enrollment if
needed. Wait for the HTTPS listener before running the client.

```bash
PQC_PARENT_AUTH=$parent PQC_DEVICE_AUTH=$device \
  "$bin/https-server" --key-exchange ml-kem-512 &
```

```bash
"$bin/https-client" --key-exchange ml-kem-512
wait
```

Repeat the last server/client pair with ecdhe to reuse the identity.
Each server exits after one connection. To enroll explicitly, run
`PQC_PARENT_AUTH=$parent PQC_DEVICE_AUTH=$device "$bin/enrollment-client"`
against a fresh enrollment listener. Add --csr-only to prepare the
device without networking. Override PQC_DEMO_USER and PQC_DEMO_PASSWORD
on enrollment peers together. Defaults server-01 and demo-only are public.
The local public root is installed by pki-root in build/demo/manual/pki-root.
The enrollment listener is checked as enrollment.test, separate from
the device names localhost and 127.0.0.1.

### curl

Start a fresh ML-KEM-512 HTTPS server before this request. For the ECDHE
server omit --curves MLKEM512. The URL stays on the standard HTTPS port
while --connect-to selects the unprivileged loopback listener.

```sh
curl -V
curl -q -v --noproxy '*' --cacert build/demo/manual/pki-root/root-ca.crt.pem \
  --connect-to 127.0.0.1:443:127.0.0.1:18444 --curves MLKEM512 \
  https://127.0.0.1/index.html
```

On the tested host curl's default group offer fails against the standalone
ML-KEM-only listener. Explicit MLKEM512 works. See [actual results](docs/TEST_REPORT.md).

## Cleanup and recovery

Stop clients first. At the supervisor prompt, --clean-artifacts removes
the generated identity files and preserves TPM NV state. --reset-fwtpm
destroys project TPM state, invalidating all previous blobs, then starts
a fresh simulator. Use both for a new PKI only when destruction is intended.
Enter quit to stop without deleting state. Discard disposable shell values
with `unset parent root listener device`. The [architecture](docs/ARCHITECTURE.md)
lists exact cleanup paths, state ownership and security limitations.

For engineering work, start with [session status](docs/PROGRESS.md),
[requirements](docs/REQUIREMENTS.md), [milestones](docs/MILESTONES.md)
and [decisions](docs/DECISIONS.md). Keep generated keys, NV and logs out
of commits. This single-host demo has no hardware isolation or remote
attestation and keeps the issuing root online.

## Inspect a demo trace

Use the log path printed by the runner. For example, from the repository root
in Bash, select the latest timestamped log and follow key creation.

```bash
logs=(logs/*.log)
grep -E ' (REQUEST|RESPONSE) (wolfTPM2_CreateKey|TPM2_Create)( |$)' "${logs[-1]}"
```

See [trace boundaries](docs/ARCHITECTURE.md#demo-trace-boundaries) for
return codes and [regression checks](docs/MILESTONES.md#demo-trace-regression)
for validation.
