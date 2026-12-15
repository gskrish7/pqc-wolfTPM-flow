# Architecture

The five C applications share TPM, PKI, enrollment and TLS code. The following flow uses the approved local bootstrap.

1. CMake builds pinned wolfSSL including wolfCrypt, wolfTPM, the separate
   fwTPM process and nanopb C runtime. Shared C code owns TPM sessions,
   identities, certificate handling, framing, policy and TLS. Five thin
   executables select roles. Never connect to a physical TPM.
2. pki-root creates a protected ML-DSA-44 CA through wolfTPM over project
   TIS shared memory. Approved bootstrap uses a separate CA-issued listener
   key and certificate. Install the public root through trusted local setup
   before any connection. Never learn trust from an enrollment response.
3. enrollment-server needs separate listener and CA signing contexts.
   enrollment-client generates a device key and signed CSR. Authenticate
   the listener chain and SAN before sending credentials and CSR. Authenticate
   the account separately from CSR proof and enforce its identity policy.
4. Under proto/enrollment.proto v1 a four-byte big-endian length precedes
   each protobuf payload. One request and one response then close. Limit
   payload to 32768 bytes, CSR to 8192, certificate to 16384, username to
   64, password to 128 and diagnostic to 256. See proto/enrollment.proto for result codes and
   default-field semantics. Fail closed on malformed input.
5. Validate the issued leaf and match its public key to the TPM object
   before publishing the pair. https-server reuses this provisioning code
   if identity is absent or invalid. https-client trusts the installed root
   and checks IP SAN. TLS verifies the transcript signature using the leaf
   key. Correlate each full handshake with a successful TPM signing operation
   on the server. A remote client alone cannot establish key residence.

## State ownership

Keep NV journal, companion key, temporary journal and shared memory under
artifacts/fwtpm. Protect state and authorization material against other local
users. A software TPM offers no hardware isolation. Never log secrets.
The proposed cleanup manifest covers generated certificates, blobs, CSRs,
metadata and logs under the role directories in requirements §3. Preserve
source, configuration, build tree, dependencies, unrelated files and live NV.
Reset separately verifies ownership, stops only this simulator, recreates its
state and checks readiness. Old blobs become unusable. Reject paths outside
the workspace and isolate semaphore names per instance before enabling reset.

## M2 supervisor (Linux)

Run build/lifecycle/src/pqc-env --start in a terminal for the isolated
build described in MILESTONES. It owns the directory lock and only signals
the child it started. Enter --clean-artifacts or --reset-fwtpm in that
terminal, then quit or EOF to stop. With no supervisor running, the same
options work as command-line arguments. Reset starts a fresh foreground
session. Standalone cleanup exits immediately. A busy lock or preexisting
shared memory path blocks startup. Never run an unmanaged simulator against
the same directory. Stop clients before reset and restart them afterwards.
A crashed supervisor can leave stale IPC requiring manual inspection.

The current cleanup allowlist relative to POC_ARTIFACT_DIR is
pki-root/{root-ca.crt.pem,root.blob}, enrollment-server/{listener.crt.pem,
listener.blob}, enrollment-client/{device.csr.der,device.blob,device.crt.pem}
and logs/enrollment.log. Extend it when introducing new generated files.
Unknown files stay intact. Reset separately removes fwtpm_nv.bin and its
.key, .new and .key.new companions under POC_FWTPM_DIR after shutdown.
The server manages fwtpm.shm and per-directory semaphores. Reset destroys
all simulator objects and seeds, invalidating external blobs. Use only a
dedicated project directory owned by the current user. No PID file is read.

## M3 root operation

Start src/pqc-env --start in the configured binary tree in a separate
terminal. Supply PQC_PARENT_AUTH and PQC_ROOT_AUTH as described in
DECISIONS.md to src/pki-root. The first run creates the CA. Further runs
verify the same canonical PEM and public key and require a live authorized
sign operation. Preserve the same inputs outside the repository for reuse.
No secret is passed to the simulator via its exec environment.

The private role directory is mode 0700. Files are 0600. Only the protected
wolfTPM blob and public certificate are stored. A .pending entry stages
the public file. A crash may leave a partial pair, which fails closed.
The cleanup manifest also removes pki-root/.pending. Never use cleanup
as a recovery action unless destroying the identity is intended.

## M4 device proof

With the supervisor running, pass PQC_PARENT_AUTH and PQC_DEVICE_AUTH to
src/enrollment-client --csr-only. No CA or network is required. The device
role uses enrollment-client/device.blob and device.csr.der. The same
.pending staging rule applies. Existing credentials must authorize the
reloaded key and its CSR must verify. The fixed profile requests server-01,
DNS localhost and IPv4 loopback. No certificate is issued by this command.

## M5a authorized offline issuance

The single demo account defaults to server-01 and demo-only. Configure
PQC_DEMO_USER and PQC_DEMO_PASSWORD on both peers. Never use these defaults
for real credentials. The account permits only the M4 profile. The issuer
reconstructs CertificationRequestInfo with the supplied ML-DSA-44 public
key, compares exact DER and verifies the original signed bytes. It rebuilds
a 30-day non-CA serverAuth leaf with digitalSignature and signs using the
authorized TPM root. Only result numbers enter the audit stream on stderr.
No listener is started by this milestone.

## M6 peer verifier

pqc_verify_peer accepts a trusted DER root, a directly issued DER leaf and
an exact DNS or IPv4 SAN. It checks the configured ML-DSA-44 profile, time,
chain signature, CA flags, signing usage and serverAuth. Pass a loaded key
for local association checks. The POC does not support intermediate CAs,
wildcards, IPv6, revocation or general-purpose trust stores.

## M5b online enrollment

After root creation run src/pki-root --listener with parent, root and
listener authorization. This creates a separate TPM child for enrollment.test.
Start src/enrollment-server with those three inputs, then src/enrollment-client
with parent and device authorization. Both use the same optional demo account
overrides. Use the same protected local public root file as the trust anchor.
The server handles one connection on 127.0.0.1 port 18443 then exits.
The client validates enrollment.test before encoding credentials. The server
releases its TLS signing slot before loading the CA for issuance. The client
validates the response before atomically replacing the certificate. Cleanup
also covers enrollment-server/.pending.

## M7 HTTPS

Run src/https-server and src/https-client with matching --key-exchange
ecdhe or --key-exchange ml-kem-512. Each handles one connection. Port 443
is the default. Override both with PQC_HTTPS_PORT for unprivileged use.
If the leaf is missing or invalid, the server invokes common enrollment
before accepting a connection. Start the enrollment listener first.
The HTTP demo handles only GET /index.html and the reference client compares
the response to the local page. The server reports the actual signing
callback and the client checks the handshake and the negotiated group.

## M9 security review

The POC trusts its host, local provisioning channel, executable paths,
dependency pins, environment and dedicated working directories. A privileged
or same-user adversary can inspect process memory or simulator storage.
Neither fwTPM nor local callback logs establish hardware protection. A
compromised enrollment process has online root signing authority. A real
deployment would need separate issuer controls, audit protection and key
rotation. Default demo passwords are public. Restrict the listeners to
loopback and change demo credentials outside tests.

Treat certs, frames, CSRs, service names and passwords as untrusted inputs.
Bounds, SAN checks, exact request policy, TPM authorization and signature
checks cover the tested negative cases. Access to a valid account permits
repeat issuance for its assigned profile. There is no revocation, throttling,
replay database, multi-user isolation or continuous monitoring. Single-use
listeners have limited availability and socket timeouts do not impose a
whole-session deadline. The supervisor assumes cooperating local clients.
Quiesce clients before cleanup or reset. A crash can leave files requiring
inspection. Never point an isolated test configuration at live identities.

## Demo trace boundaries

The runner enables `PQC_CRYPTO_TRACE=1` after optional CTest execution.
The application hooks in `include/pqc/api_trace.h` and `src/common/api_trace.c`
record family, process, caller, function and result. Return conventions vary
by function. A positive result can represent a byte count or success.

The observer in `src/common/tpm_trace.c` follows the fwTPM TIS FIFO through
the existing I/O callback. It assembles the ten-byte TPM headers across
transfers. A wolfTPM wrapper can issue several native commands. For example,
an already initialized TPM may return `0x100` to Startup while wrapper
initialization succeeds. Follow the process and role when reading interleaved
exchanges. OpenSSL and curl run separately. Their exit codes describe the
tool invocation. The runner buffers curl diagnostics to preserve line boundaries.
