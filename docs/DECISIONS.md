# Decision register

[Requirements §15](REQUIREMENTS.md) records earlier approvals. Pending
recommendations authorize no changes.

| Requirement and status | Concern and consequence | Action and approval |
|---|---|---|
| Enrollment, agreed | Suggested M5 says EST. Existing §§5 and 15 explicitly rule out HTTP and EST. Wire contracts differ. | User confirmed nanopb over TLS. EST is excluded. |
| Listener trust, agreed | Enrolling its own first certificate creates a cycle. Unverified TLS exposes credentials. | User approved pki-root issuing a distinct TPM listener identity and trusted local root installation. |
| C-only build, agreed | Missing test and future source paths break configuration. | Add targets with their real sources. Keep CMake, C runtime and fixed fixtures. No approval. |
| TPM lifecycle, agreed | Fixed semaphore names can collide across checkouts. Arbitrary cache paths risk data loss. | Scope IPC to workspace and enforce path and ownership checks. No hardware clear. No approval. |
| Protected signing, required | Example CA is software and primary recreation risks identity reuse. Wrong callback may bypass TPM. | Test protected, authorized per-role objects and fail closed. Ask before any workaround. |
| Enrollment policy, required | A valid CSR can request somebody else's SAN. Demo credentials may be known. | Restrict accounts to allowed names, reject escalation, override demo secrets via environment and redact logs. No approval. |
| Bounded protobuf, codec tested | Original decoder required explicit zero result and empty diagnostic even though proto3 encoders may omit defaults. Failure responses could carry certificate bytes. | M1b accepts omitted proto3 defaults and rejects contradictory results. See schema. No protocol expansion. |
| Independent exchanges, required | Hybrid negotiation or an ordinary certificate can create false positives. | Test standalone group 512 and ECDHE separately with ML-DSA-44. P-256 selected for ECDHE. Algorithm changes require approval. |
| Installed curl, agreed | Backend capability and trust errors can differ. | Capture actual errors and use wolfSSL client as reference. Custom curl needs approval. |

## M2 lifecycle

wolfTPM hal/tpm_io_fwtpm.c caches its shared-memory mapping globally until
process exit. Keeping a client alive across reset caused readiness failure.
Run each readiness probe and test client in a fresh process. The supervisor
retains an exclusive directory lock and direct child ownership. Never use
PID-file discovery to kill another process.

## M3 authorization · approved option A

Supply distinct random 32-byte values as 64 lowercase hexadecimal characters
via PQC_PARENT_AUTH and a role variable (PQC_ROOT_AUTH, PQC_DEVICE_AUTH or
PQC_LISTENER_AUTH). No defaults or local secret files. The parent uses its
decoded auth directly. A deterministic primary can be recreated with changed
auth, so the child uses HKDF-SHA256 over parent then role bytes with empty
salt and the role variable name as context. Changing either input prevents
signing. Environment access by privileged or same-user processes remains
a demo limitation. Restrict each process to required credentials.

## M4 SAN support

The pinned build provides WOLFSSL_IP_ALT_NAME but no individual CMake
option for WOLFSSL_ALT_NAMES. Enable the latter for all compilation units
and restore it after the generated options header in pqc/wolf_options.h
for consumers. The Cert layout must agree across the library boundary.
Use wc_SetAltNamesFromList with typed entries. Keep upstream sources intact.

## M5a issuance policy

Accept only the pinned device CSR encoding including attribute order and SAN
order. This narrow demo profile rejects otherwise valid third-party CSRs
with different encodings. It excludes unrecognized attributes and extensions.
The authorized account name can be overridden without changing its one allowed
device profile. The signed leaf never copies extensions from untrusted data.

## M5b bootstrap

The listener SAN is enrollment.test, checked separately from the loopback
socket address. Device localhost certificates cannot authenticate this service.
TLS 1.3 uses P-256 and TPM ML-DSA-44 on this hop. SESSION_CERTS exposes the
actual peer DER for M6 checks. A single local account runs this POC and owns
the private directories. This setup does not isolate roles at the OS level.

## Demo tracing at application and TPM boundaries · 20e1003

Use opt-in call tracing and native TPM headers to distinguish wrapper
results from device responses. Raw packet dumps risk exposing authorization
data. Instrumenting vendored libraries would complicate pin updates.
Keep the hooks in project code and identify command-line tools separately.
When adding a crypto call, check its return convention and extend coverage
without evaluating arguments twice or exposing buffers.
